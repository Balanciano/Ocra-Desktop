#include "VaultBrokerServer.hpp"
#include <QScopedValueRollback>
#include "VaultBrokerFrameCodec.hpp"

#include "NativeVaultOperations.hpp"
#include "PostCompromiseRatchet.hpp"

#include "SecureMemory.hpp"
#include "VaultSandbox.hpp"
#include "VaultWindowsPipe.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QDateTime>
#include <QFileInfo>
#include <QFile>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QHash>
#include <QSet>
#include <QTextStream>
#include <QtEndian>
#include <QtGlobal>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <oqs/oqs.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <unistd.h>
#endif

#ifndef OQS_KEM_alg_ml_kem_768
#define OQS_KEM_alg_ml_kem_768 OQS_KEM_alg_kyber_768
#endif

namespace {
constexpr quint32 MaximumFrameBytes = 4U * 1024U * 1024U;
constexpr std::uint32_t MaximumRequestsPerMinute = 512;
constexpr std::uint32_t MaximumExpensiveRequestsPerMinute = 32;
constexpr std::uint32_t MaximumStateProtectionRequestsPerMinute = 512;
constexpr std::uint32_t MaximumRatchetCheckpointRequestsPerMinute = 4096;
constexpr std::uint64_t MaximumBytesPerMinute = 48ULL * 1024ULL * 1024ULL;
constexpr int BrokerWriteTimeoutMs = 15000;

QString base64Url(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QByteArray decodeBase64Url(const QString& value, int maximum = static_cast<int>(MaximumFrameBytes)) {
    const QByteArray encoded = value.toLatin1();
    QByteArray result = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (result.size() > maximum || result.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encoded) {
        if (!result.isEmpty()) OPENSSL_cleanse(result.data(), static_cast<std::size_t>(result.size()));
        return {};
    }
    return result;
}

QByteArray randomBytes(int size) {
    QByteArray value(size, '\0');
    if (size <= 0 || RAND_bytes(reinterpret_cast<unsigned char*>(value.data()), size) != 1) {
        if (!value.isEmpty()) OPENSSL_cleanse(value.data(), static_cast<std::size_t>(value.size()));
        return {};
    }
    return value;
}

QByteArray hmac(const QByteArray& key, const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(value.constData()), static_cast<std::size_t>(value.size()), reinterpret_cast<unsigned char*>(output.data()), &size)) return {};
    output.resize(static_cast<int>(size));
    return output;
}

bool fixedEqual(const QByteArray& left, const QByteArray& right) {
    return left.size() == right.size() && !left.isEmpty() && CRYPTO_memcmp(left.constData(), right.constData(), static_cast<std::size_t>(left.size())) == 0;
}

#ifdef _WIN32
QString normalizedCanonicalPath(const QString& value, bool directory) {
    const QFileInfo info(value);
    QString canonical = directory ? info.canonicalFilePath() : QString();
    if (canonical.isEmpty() && directory) canonical = QDir(value).canonicalPath();
    if (canonical.isEmpty()) canonical = info.absoluteFilePath();
    return QDir::fromNativeSeparators(QDir::cleanPath(canonical));
}

bool pathInsideDeclaredSandbox(const QString& storagePath) {
    const QString declaredRoot = qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed();
    if (declaredRoot.isEmpty()) return false;

    // QFileInfo::canonicalFilePath() requires the target to exist. The vault file may
    // not exist on first launch, so canonicalize its existing parent directory and
    // append only the final filename. Normalize both values to '/' before containment
    // comparison; QDir::cleanPath() and QDir::separator() otherwise produce a mixed
    // slash/backslash prefix on Windows and can reject a valid ClientA/ClientB path.
    const QString root = normalizedCanonicalPath(declaredRoot, true);
    const QFileInfo storageInfo(storagePath);
    const QString parent = normalizedCanonicalPath(storageInfo.absolutePath(), true);
    const QString storage = QDir::fromNativeSeparators(QDir::cleanPath(QDir(parent).filePath(storageInfo.fileName())));
    if (root.isEmpty() || parent.isEmpty() || storage.isEmpty()) return false;
    if (storage.compare(root, Qt::CaseInsensitive) == 0) return true;
    const QString prefix = root.endsWith(QStringLiteral("/")) ? root : root + QStringLiteral("/");
    return storage.startsWith(prefix, Qt::CaseInsensitive);
}

bool autonomousDirectTestVaultRequested() {
    return qEnvironmentVariableIntValue("GPQ_VAULT_TEST_DIRECT") == 1 &&
           qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1 &&
           !qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed().isEmpty();
}
#endif

QJsonObject lifetime(const QJsonObject& payload) {
    return {{"purpose", payload.value("purpose")}, {"persistent", payload.value("persistent")}, {"expiresAt", payload.value("expiresAt")}, {"maxUses", payload.value("maxUses")}, {"label", payload.value("label")}};
}


QByteArray sha256(const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) return {};
    const bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(context, value.constData(), static_cast<std::size_t>(value.size())) == 1 &&
                    EVP_DigestFinal_ex(context, reinterpret_cast<unsigned char*>(output.data()), &length) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) return {};
    output.resize(static_cast<int>(length));
    return output;
}

QString ratchetRollbackName(const QString& label) {
    return QStringLiteral("ratchet-") + QString::fromLatin1(sha256(label.toUtf8()).toHex().left(48));
}


struct RatchetPrekeyMaterial {
    bool oneTime = false;
    qint64 expiresAt = 0;
    QByteArray publicKey;
    QByteArray secretKey;
};

QByteArray encodeRatchetPrekey(const RatchetPrekeyMaterial& material) {
    QByteArray value("RPK1", 4);
    value.append(static_cast<char>(material.oneTime ? 1 : 0));
    QByteArray numbers(16, '\0');
    qToBigEndian<quint64>(static_cast<quint64>(material.expiresAt), reinterpret_cast<uchar*>(numbers.data()));
    qToBigEndian<quint32>(static_cast<quint32>(material.publicKey.size()), reinterpret_cast<uchar*>(numbers.data() + 8));
    qToBigEndian<quint32>(static_cast<quint32>(material.secretKey.size()), reinterpret_cast<uchar*>(numbers.data() + 12));
    value.append(numbers);
    value.append(material.publicKey);
    value.append(material.secretKey);
    return value;
}

bool decodeRatchetPrekey(const std::uint8_t* data, std::size_t size, RatchetPrekeyMaterial* material) {
    if (!data || !material || size < 21 || std::memcmp(data, "RPK1", 4) != 0 || (data[4] != 0 && data[4] != 1)) return false;
    const quint64 expiresAt = qFromBigEndian<quint64>(data + 5);
    const quint32 publicBytes = qFromBigEndian<quint32>(data + 13);
    const quint32 secretBytes = qFromBigEndian<quint32>(data + 17);
    if (expiresAt > static_cast<quint64>(std::numeric_limits<qint64>::max()) || publicBytes == 0 || secretBytes == 0 || static_cast<std::uint64_t>(21) + publicBytes + secretBytes != size) return false;
    material->oneTime = data[4] == 1;
    material->expiresAt = static_cast<qint64>(expiresAt);
    material->publicKey = QByteArray(reinterpret_cast<const char*>(data + 21), static_cast<int>(publicBytes));
    material->secretKey = QByteArray(reinterpret_cast<const char*>(data + 21 + publicBytes), static_cast<int>(secretBytes));
    return true;
}

void cleanseRatchetPrekey(RatchetPrekeyMaterial* material) {
    if (!material) return;
    SecureMemory::cleanse(material->publicKey.data(), static_cast<std::size_t>(material->publicKey.size()));
    SecureMemory::cleanse(material->secretKey.data(), static_cast<std::size_t>(material->secretKey.size()));
    material->publicKey.clear();
    material->secretKey.clear();
}

struct LoadedRatchetState {
    std::unique_ptr<PostCompromiseRatchet> ratchet;
    std::uint64_t sequence = 0;
    QString commitHash;
};

bool loadRatchetState(SecureKeyVault& vault, const QString& label, LoadedRatchetState* loaded, QString* error) {
    if (!loaded || label.isEmpty()) {
        if (error) *error = "The asynchronous-ratchet state label is invalid";
        return false;
    }
    const QJsonObject protectedValue = vault.antiRollbackGet(ratchetRollbackName(label), error);
    if (error && !error->isEmpty()) return false;
    const std::uint64_t sequence = protectedValue.value("sequence").toVariant().toULongLong();
    const QString commitHash = protectedValue.value("commitHash").toString().toLower();
    const QString handle = vault.findHandle("ratchet-state", label);
    if (handle.isEmpty() || sequence == 0 || commitHash.size() != 64) {
        if (error) *error = "The asynchronous-ratchet state is unavailable or diverged from its protected sequence";
        return false;
    }
    QByteArray state;
    if (!vault.inspectSecret(handle, [&](const std::uint8_t* data, std::size_t size) {
        if (!data || size == 0 || size > 512 * 1024) return false;
        state = QByteArray(reinterpret_cast<const char*>(data), static_cast<int>(size));
        return true;
    }, error)) return false;
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(state, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        SecureMemory::cleanse(state.data(), static_cast<std::size_t>(state.size()));
        if (error) *error = "The encrypted asynchronous-ratchet state is malformed";
        return false;
    }
    const QJsonObject object = document.object();
    const QString roleValue = object.value("role").toString();
    const QByteArray sessionTag = decodeBase64Url(object.value("sessionTag").toString(), 32);
    if ((roleValue != "host" && roleValue != "joiner") || sessionTag.size() != 32 || object.value("sequence").toVariant().toULongLong() != sequence || object.value("commitHash").toString().toLower() != commitHash) {
        SecureMemory::cleanse(state.data(), static_cast<std::size_t>(state.size()));
        if (error) *error = "The encrypted asynchronous-ratchet state does not match its protected metadata";
        return false;
    }
    auto ratchet = std::make_unique<PostCompromiseRatchet>();
    const QByteArray dummyMaster(32, static_cast<char>(0x00));
    QString restoreError;
    if (!ratchet->initialize(dummyMaster, sessionTag, roleValue == "host" ? PostCompromiseRatchet::Role::Host : PostCompromiseRatchet::Role::Joiner, &restoreError) || !ratchet->restore(state, sequence, commitHash, nullptr, &restoreError)) {
        SecureMemory::cleanse(state.data(), static_cast<std::size_t>(state.size()));
        if (error) *error = restoreError.isEmpty() ? "The asynchronous-ratchet state could not be restored" : restoreError;
        return false;
    }
    SecureMemory::cleanse(state.data(), static_cast<std::size_t>(state.size()));
    loaded->ratchet = std::move(ratchet);
    loaded->sequence = sequence;
    loaded->commitHash = commitHash;
    return true;
}

bool commitRatchetState(SecureKeyVault& vault, const QString& label, PostCompromiseRatchet& ratchet, std::uint64_t expectedSequence, const QString& expectedCommitHash, QJsonObject* result, QString* error) {
    QString nextCommitHash;
    QByteArray state = ratchet.checkpoint(expectedSequence + 1, expectedCommitHash, &nextCommitHash, error);
    if (state.isEmpty()) return false;
    const QString handle = vault.commitPersistentState("ratchet-state", label, state, ratchetRollbackName(label), expectedSequence, expectedCommitHash, expectedSequence + 1, nextCommitHash, error);
    if (handle.isEmpty()) return false;
    if (result) {
        *result = ratchet.status();
        result->insert("handle", handle);
        result->insert("sequence", QString::number(expectedSequence + 1));
        result->insert("commitHash", nextCommitHash);
    }
    return true;
}

bool parentAlive(qint64 pid) {
    if (pid <= 0) return false;
#ifdef _WIN32
    HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!process) return false;
    const DWORD status = WaitForSingleObject(process, 0);
    CloseHandle(process);
    return status == WAIT_TIMEOUT;
#else
    return kill(static_cast<pid_t>(pid), 0) == 0 || errno == EPERM;
#endif
}
}

VaultBrokerServer::VaultBrokerServer(QString socketName, QString storagePath, qint64 parentPid, QByteArray launchToken, bool connectBack, QObject* parent)
    : QObject(parent), socketName_(std::move(socketName)), storagePath_(std::move(storagePath)), parentPid_(parentPid), launchToken_(std::move(launchToken)), vault_(storagePath_), connectBack_(connectBack) {
    connect(&server_, &QLocalServer::newConnection, this, &VaultBrokerServer::acceptConnection);
    connect(&parentTimer_, &QTimer::timeout, this, &VaultBrokerServer::checkParent);
    parentTimer_.setInterval(500);
    writeTimer_.setSingleShot(true);
    writeTimer_.setInterval(BrokerWriteTimeoutMs);
    connect(&writeTimer_, &QTimer::timeout, this, [this] {
        if (socket_ && socket_->bytesToWrite() > 0) terminateClient();
    });
    if (qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1) {
        diagnosticTimer_.setInterval(100);
        connect(&diagnosticTimer_, &QTimer::timeout, this, [this] {
            QFile file(storagePath_ + ".ipc-diagnostic");
            if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) file.write(lastDiagnostic_);
        });
        diagnosticTimer_.start();
    }
}

bool VaultBrokerServer::start(QString* error) {
#ifdef _WIN32
    const bool autonomousDirectRequested = autonomousDirectTestVaultRequested();
    const bool endpointBound = socketName_.startsWith(QStringLiteral("gpq-vault-test-"));
    const bool storageBound = pathInsideDeclaredSandbox(storagePath_);
    const bool autonomousDirectTestVault = autonomousDirectRequested && endpointBound && storageBound;
    if (autonomousDirectRequested && !autonomousDirectTestVault) {
        if (error) {
            *error = QStringLiteral("The autonomous sandbox vault test profile binding failed (endpointBound=%1 storageBound=%2 sandboxRoot=%3 storagePath=%4 endpoint=%5)")
                .arg(endpointBound ? 1 : 0)
                .arg(storageBound ? 1 : 0)
                .arg(QDir::fromNativeSeparators(qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed()))
                .arg(QDir::fromNativeSeparators(storagePath_))
                .arg(socketName_);
        }
        return false;
    }
#else
    const bool autonomousDirectTestVault = false;
#endif
    if (socketName_.isEmpty() || launchToken_.size() != 32 || parentPid_ <= 0 || !QFileInfo(storagePath_).isAbsolute()) {
        if (error) *error = "The vault broker launch parameters are invalid";
        return false;
    }
#ifndef _WIN32
    // Non-Windows isolation currently installs Landlock/seccomp in start(), so the
    // vault master must be loaded before those restrictions are applied. Windows
    // connect-back does the opposite: establish and authenticate IPC first, then
    // initialize through the authenticated "initialize" RPC. This prevents DPAPI
    // or persistent-store startup from blocking the child before it can connect.
    QString initializationError;
    if (!vault_.initialize(&initializationError)) {
        if (error) *error = initializationError;
        return false;
    }
#endif
#ifdef _WIN32
    if (connectBack_) {
        // The backend owns the random named-pipe server. Production vaults connect
        // outward from AppContainer; the explicitly-gated autonomous test vault is a
        // normal same-user process and uses the identical authenticated connect-back
        // protocol without claiming production OS isolation.
        sandboxState_ = applyVaultSandbox(storagePath_);
        const bool productionSandbox = sandboxState_.value("networkSocketsBlocked").toBool() && sandboxState_.value("filesystemIsolation").toBool();
        const bool autonomousSandboxRestricted =
            qEnvironmentVariableIntValue("GPQ_VAULT_TEST_RESTRICTED") == 1 &&
            qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1 &&
            !qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed().isEmpty() &&
            sandboxState_.value("restrictedToken").toBool();
        if (autonomousDirectTestVault) {
            sandboxState_.insert("autonomousSandboxDirectTransport", true);
            sandboxState_.insert("testOnlyIsolationCompatibility", true);
            sandboxState_.insert("sandboxStorageBound", true);
            sandboxState_.insert("productionIsolationBypass", true);
            sandboxState_.insert("parentOwnedEndpoint", true);
        } else if (!productionSandbox && !autonomousSandboxRestricted) {
            vault_.lock();
            if (error) *error = "The vault broker sandbox could not be enforced";
            return false;
        }
        sandboxState_.insert("autonomousSandboxCompatibility", autonomousSandboxRestricted);
        QString pipeError;
        bool pipeConnected = false;
        const QByteArray inheritedPipeValue = qgetenv("GPQ_VAULT_PIPE_HANDLE");
        if (!inheritedPipeValue.isEmpty()) {
            bool parsed = false;
            const qulonglong rawHandle = inheritedPipeValue.toULongLong(&parsed, 10);
            qunsetenv("GPQ_VAULT_PIPE_HANDLE");
            if (!parsed || rawHandle == 0 || rawHandle > static_cast<qulonglong>(std::numeric_limits<quintptr>::max())) {
                pipeError = "The inherited vault pipe handle value is invalid";
            } else {
                rawPipe_ = reinterpret_cast<HANDLE>(static_cast<quintptr>(rawHandle));
                pipeConnected = true;
            }
        } else {
            rawPipe_ = openVaultWindowsPipeHandle(socketName_, 15000, false, &pipeError);
            pipeConnected = rawPipe_ != INVALID_HANDLE_VALUE;
        }
        if (!pipeConnected) {
            vault_.lock();
            if (error) *error = pipeError;
            return false;
        }
        quotaWindowStartedAt_ = QDateTime::currentMSecsSinceEpoch();
        return true;
    }
    // Legacy/non-connect-back Windows server mode still initializes before listen.
    QString initializationError;
    if (!vault_.initialize(&initializationError)) {
        if (error) *error = initializationError;
        return false;
    }
#endif
    QLocalServer::removeServer(socketName_);
    server_.setSocketOptions(QLocalServer::UserAccessOption);
    if (!server_.listen(socketName_)) {
        if (error) *error = server_.errorString();
        return false;
    }
    sandboxState_ = applyVaultSandbox(storagePath_);
    if (autonomousDirectTestVault) {
        sandboxState_.insert("autonomousSandboxDirectTransport", true);
        sandboxState_.insert("testOnlyIsolationCompatibility", true);
        sandboxState_.insert("sandboxStorageBound", true);
        sandboxState_.insert("productionIsolationBypass", true);
    } else if (!sandboxState_.value("networkSocketsBlocked").toBool() || !sandboxState_.value("filesystemIsolation").toBool()) {
        server_.close();
        QLocalServer::removeServer(socketName_);
        vault_.lock();
        if (error) *error = "The vault broker sandbox could not be enforced";
        return false;
    }
    quotaWindowStartedAt_ = QDateTime::currentMSecsSinceEpoch();
    parentTimer_.start();
    return true;
}

void VaultBrokerServer::acceptConnection() {
    if (socket_) {
        while (server_.hasPendingConnections()) {
            QLocalSocket* rejected = server_.nextPendingConnection();
            rejected->disconnectFromServer();
            rejected->deleteLater();
        }
        return;
    }
    socket_ = server_.nextPendingConnection();
    if (!socket_) return;
    socket_->setReadBufferSize(MaximumFrameBytes + 4);
    connect(socket_, &QLocalSocket::readyRead, this, &VaultBrokerServer::readAvailable, Qt::QueuedConnection);
    connect(socket_, &QLocalSocket::disconnected, this, &VaultBrokerServer::terminateClient);
        connect(socket_, &QLocalSocket::bytesWritten, this, [this] {
            if (socket_ && socket_->bytesToWrite() == 0) writeTimer_.stop();
        });
}

int VaultBrokerServer::serve() {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) {
        while (rawPipe_ != INVALID_HANDLE_VALUE) {
            QString error;
            const QByteArray frame = readVaultWindowsFrame(rawPipe_, BrokerWriteTimeoutMs, &error, true);
            if (frame.isEmpty()) { terminateClient(); break; }
            processFrame(frame);
        }
        return 0;
    }
#endif
    return QCoreApplication::exec();
}

void VaultBrokerServer::readAvailable() {
    if (!socket_ || processingInput_) return;
    QScopedValueRollback<bool> processing(processingInput_, true);
    // Synchronous pipe writes can dispatch socket notifications. Do not let a
    // second request overtake the response/authentication currently in progress.
    do {
        input_.append(socket_->readAll());
        QList<QByteArray> frames;
        QString error;
        if (!extractVaultLengthPrefixedFrames(&input_, MaximumFrameBytes, &frames, &error)) {
            QTextStream(stderr) << "Vault request framing rejected: " << error << Qt::endl;
            terminateClient();
            return;
        }
        for (const QByteArray& frame : frames) {
            processFrame(frame);
            if (!socket_) return;
        }
    } while (socket_ && socket_->bytesAvailable() > 0);
}

void VaultBrokerServer::processFrame(const QByteArray& frame) {
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(frame, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        QTextStream(stderr) << "Vault request JSON rejected" << Qt::endl;
        terminateClient();
        return;
    }
    if (!authenticated_) processHello(document.object());
    else processRequest(document.object());
}

void VaultBrokerServer::processHello(const QJsonObject& object) {
    if (object.value("type").toString() != "hello" || object.value("pid").toVariant().toLongLong() != parentPid_) {
        QTextStream(stderr) << "Vault hello identity rejected" << Qt::endl;
        terminateClient();
        return;
    }
    QByteArray clientNonce = decodeBase64Url(object.value("clientNonce").toString(), 32);
    QByteArray proof = decodeBase64Url(object.value("proof").toString(), 32);
    const QByteArray proofInput = QByteArray("GooglePQShare/VaultBroker/Hello/v1\0", static_cast<int>(sizeof("GooglePQShare/VaultBroker/Hello/v1\0") - 1)) + socketName_.toUtf8() + '\0' + QByteArray::number(parentPid_) + '\0' + clientNonce;
    QByteArray expected = hmac(launchToken_, proofInput);
    if (clientNonce.size() != 32 || proof.size() != 32 || expected.size() != 32 || !fixedEqual(proof, expected)) {
        QTextStream(stderr) << "Vault hello proof rejected" << Qt::endl;
        SecureMemory::cleanse(clientNonce.data(), static_cast<std::size_t>(clientNonce.size()));
        SecureMemory::cleanse(proof.data(), static_cast<std::size_t>(proof.size()));
        SecureMemory::cleanse(expected.data(), static_cast<std::size_t>(expected.size()));
        terminateClient();
        return;
    }
    QByteArray serverNonce = randomBytes(32);
    const QByteArray responseInput = QByteArray("GooglePQShare/VaultBroker/Welcome/v1\0", static_cast<int>(sizeof("GooglePQShare/VaultBroker/Welcome/v1\0") - 1)) + socketName_.toUtf8() + '\0' + clientNonce + serverNonce;
    QByteArray responseProof = hmac(launchToken_, responseInput);
    sessionKey_ = hmac(launchToken_, QByteArray("GooglePQShare/VaultBroker/Session/v1\0", static_cast<int>(sizeof("GooglePQShare/VaultBroker/Session/v1\0") - 1)) + clientNonce + serverNonce);
    if (serverNonce.size() != 32 || responseProof.size() != 32 || sessionKey_.size() != 32) {
        SecureMemory::cleanse(clientNonce.data(), static_cast<std::size_t>(clientNonce.size()));
        SecureMemory::cleanse(serverNonce.data(), static_cast<std::size_t>(serverNonce.size()));
        SecureMemory::cleanse(responseProof.data(), static_cast<std::size_t>(responseProof.size()));
        SecureMemory::cleanse(proof.data(), static_cast<std::size_t>(proof.size()));
        SecureMemory::cleanse(expected.data(), static_cast<std::size_t>(expected.size()));
        terminateClient();
        return;
    }
    if (!sendPlain({{"type", "welcome"}, {"serverNonce", base64Url(serverNonce)}, {"proof", base64Url(responseProof)}})) {
        QTextStream(stderr) << "Vault welcome write failed" << Qt::endl;
        SecureMemory::cleanse(clientNonce.data(), static_cast<std::size_t>(clientNonce.size()));
        SecureMemory::cleanse(serverNonce.data(), static_cast<std::size_t>(serverNonce.size()));
        SecureMemory::cleanse(responseProof.data(), static_cast<std::size_t>(responseProof.size()));
        SecureMemory::cleanse(proof.data(), static_cast<std::size_t>(proof.size()));
        SecureMemory::cleanse(expected.data(), static_cast<std::size_t>(expected.size()));
        terminateClient();
        return;
    }
    OPENSSL_cleanse(clientNonce.data(), static_cast<std::size_t>(clientNonce.size()));
    OPENSSL_cleanse(serverNonce.data(), static_cast<std::size_t>(serverNonce.size()));
    OPENSSL_cleanse(responseProof.data(), static_cast<std::size_t>(responseProof.size()));
    OPENSSL_cleanse(proof.data(), static_cast<std::size_t>(proof.size()));
    OPENSSL_cleanse(expected.data(), static_cast<std::size_t>(expected.size()));
    OPENSSL_cleanse(launchToken_.data(), static_cast<std::size_t>(launchToken_.size()));
    launchToken_.clear();
    authenticated_ = sessionKey_.size() == 32;
    server_.close();
    QLocalServer::removeServer(socketName_);
}

bool VaultBrokerServer::consumeQuota(const QString& command, qsizetype bytes, QString* error) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now - quotaWindowStartedAt_ >= 60000) {
        quotaWindowStartedAt_ = now;
        quotaRequests_ = 0;
        quotaExpensive_ = 0;
        quotaStateProtection_ = 0;
        quotaRatchetCheckpoints_ = 0;
        quotaBytes_ = 0;
    }
    const bool checkpoint = command == "ratchetSessionStatus" || command == "ratchetSendPrepare" || command == "ratchetSendCommit" || command == "ratchetSendAbort" || command == "ratchetReceivePrepare" || command == "ratchetReceiveCommit" || command == "ratchetReceiveAbort";
    const bool stateProtection = command == "seal" || command == "open" || command == "antiRollbackGet" || command == "antiRollbackAdvance";
    const bool expensive = command == "generate" || command == "migrateLegacy" || command == "derive" || command == "wrap" || command == "importWrapped" || command == "kemDecapsulate" || command == "ratchetGeneratePrekey" || command == "ratchetDecapsulate" || command == "ratchetSessionInitialize";
    const bool requestExceeded = checkpoint
        ? ++quotaRatchetCheckpoints_ > MaximumRatchetCheckpointRequestsPerMinute
        : stateProtection
            ? ++quotaStateProtection_ > MaximumStateProtectionRequestsPerMinute
            : ++quotaRequests_ > MaximumRequestsPerMinute;
    if (requestExceeded || quotaBytes_ + static_cast<std::uint64_t>(bytes) > MaximumBytesPerMinute || (expensive && ++quotaExpensive_ > MaximumExpensiveRequestsPerMinute)) {
        if (error) *error = "The vault broker client exceeded its request quota";
        return false;
    }
    quotaBytes_ += static_cast<std::uint64_t>(bytes);
    return true;
}

void VaultBrokerServer::processRequest(const QJsonObject& object) {
    VaultAuthenticatedRequest request;
    QString error;
    const QByteArray frame = QJsonDocument(object).toJson(QJsonDocument::Compact);
    if (!parseVaultAuthenticatedRequest(frame, sessionKey_, expectedSequence_, &request, &error)) {
        QTextStream(stderr) << "Vault authenticated request rejected at sequence " << expectedSequence_ << ": " << error << Qt::endl;
        terminateClient();
        return;
    }
    ++expectedSequence_;
    const auto trace = [&](const QByteArray& stage) {
        if (qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") != 1) return;
        lastDiagnostic_ = stage + " sequence=" + QByteArray::number(request.sequence) + " pending=" + QByteArray::number(socket_ ? socket_->bytesToWrite() : -1);
    };
    trace("dispatch");
    if (!consumeQuota(request.command, request.authenticatedBytes, &error)) {
        if (!sendAuthenticated(request.sequence, false, {}, error)) terminateClient();
        return;
    }
    const QJsonObject data = dispatch(request.command, request.payload, &error);
    if (!sendAuthenticated(request.sequence, error.isEmpty(), data, error)) {
        trace("write-failed");
        QTextStream(stderr) << "Vault response write failed at sequence " << request.sequence << " (state=" << (socket_ ? static_cast<int>(socket_->state()) : -1) << ", pending=" << (socket_ ? socket_->bytesToWrite() : -1) << ")" << Qt::endl;
        terminateClient();
    } else {
        trace("queued");
    }
}

bool VaultBrokerServer::allowed(const QString& handle, const QString& operation, QString* error) const {
    const QString purpose = vault_.purposeOf(handle);
    if (purpose.isEmpty()) {
        if (error) *error = "The secure key capability does not exist";
        return false;
    }
    static const QHash<QString, QSet<QString>> policies{
        {"kem-private", {"kemDecapsulate", "wrap", "digest", "destroy", "contains", "sealHandleForGroup", "exportGroupIntroduction", "wrapHandleForRecovery"}},
        {"offline-delivery", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "wrapHandleForRecovery"}},
        {"group-content", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "sealGroupPayload", "openGroupPayload", "sealHandleForGroup", "openHandleFromGroup", "exportGroupIntroduction", "rotateGroupKey", "deriveNostrSigner", "wrapHandleForRecovery"}},
        {"group-routing", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "deriveGroupTransport", "exportGroupIntroduction", "rotateGroupKey", "wrapHandleForRecovery"}},
        {"transfer-key", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "wrapHandleForRecovery"}},
        {"recovery-secret", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "wrapRecoveryRecord", "openRecoveryRecord", "wrapHandleForRecovery", "openHandleFromRecovery"}},
        {"mailbox-capability", {"hmac", "derive", "wrap", "digest", "destroy", "contains", "wrapHandleForRecovery"}},
        {"nostr-private", {"hmac", "derive", "wrap", "digest", "destroy", "contains", "nostrPublicKey", "nostrSign", "deriveNostrSigner", "nip44Encrypt", "nip44Decrypt", "openGroupKeyPackage", "wrapHandleForRecovery"}},
        {"dht-private", {"hmac", "derive", "wrap", "digest", "destroy", "contains", "dhtPublicKey", "dhtSign", "wrapHandleForRecovery"}},
        {"onion-credential", {"hmac", "derive", "wrap", "digest", "destroy", "contains", "onionCredential", "wrapHandleForRecovery"}},
        {"transparency-blinding", {"hmac", "digest", "destroy", "contains", "wrapHandleForRecovery"}},
        {"ratchet-prekey", {"ratchetDecapsulate", "destroy", "contains"}},
        {"ratchet-one-time-prekey", {"ratchetDecapsulate", "destroy", "contains"}},
        {"ratchet-state", {"destroy", "contains"}},
        {"derived", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "wrapHandleForRecovery"}},
        {"generic", {"seal", "open", "hmac", "derive", "wrap", "digest", "destroy", "contains", "wrapHandleForRecovery"}}
    };
    if (!policies.value(purpose).contains(operation)) {
        if (error) *error = "The capability handle is not authorized for this vault operation";
        return false;
    }
    return true;
}

QJsonObject VaultBrokerServer::dispatch(const QString& command, const QJsonObject& payload, QString* error) {
    if (command == "initialize") {
        const bool productionIsolation = sandboxState_.value("networkSocketsBlocked").toBool() && sandboxState_.value("filesystemIsolation").toBool();
        const bool autonomousTestIsolationProfile =
            sandboxState_.value("autonomousSandboxDirectTransport").toBool() &&
            sandboxState_.value("testOnlyIsolationCompatibility").toBool() &&
            sandboxState_.value("sandboxStorageBound").toBool();
        if (!productionIsolation && !autonomousTestIsolationProfile) {
            if (error) *error = "The vault broker platform sandbox could not establish its required network and filesystem isolation";
            return {};
        }
#ifdef _WIN32
        const bool testDirect = sandboxState_.value("autonomousSandboxDirectTransport").toBool();
        if (testDirect) QTextStream(stderr) << "gpq-vault-stage=initialize-rpc-start" << Qt::endl;
#endif
        if (!vault_.initialize(error)) return {};
#ifdef _WIN32
        if (testDirect) QTextStream(stderr) << "gpq-vault-stage=initialize-rpc-complete" << Qt::endl;
#endif
        return {{"initialized", true}, {"sandbox", sandboxState_}};
    }
    if (command == "status") {
        QJsonObject value = vault_.status();
        value.insert("brokerProcess", true);
        value.insert("authenticatedIpc", true);
        value.insert("requestLimitPerMinute", static_cast<int>(MaximumRequestsPerMinute));
        value.insert("stateProtectionLimitPerMinute", static_cast<int>(MaximumStateProtectionRequestsPerMinute));
        value.insert("ratchetCheckpointLimitPerMinute", static_cast<int>(MaximumRatchetCheckpointRequestsPerMinute));
        value.insert("maximumFrameBytes", static_cast<int>(MaximumFrameBytes));
        value.insert("sandbox", sandboxState_);
        return value;
    }
    if (command == "ratchetSessionInitialize") {
        const QString label = payload.value("label").toString().trimmed().left(96);
        const QString roleValue = payload.value("role").toString();
        QByteArray masterKey = decodeBase64Url(payload.value("masterKey").toString(), 32);
        QByteArray sessionTag = decodeBase64Url(payload.value("sessionTag").toString(), 32);
        if (label.isEmpty() || (roleValue != "host" && roleValue != "joiner") || masterKey.size() != 32 || sessionTag.size() != 32) {
            SecureMemory::cleanse(masterKey.data(), static_cast<std::size_t>(masterKey.size()));
            SecureMemory::cleanse(sessionTag.data(), static_cast<std::size_t>(sessionTag.size()));
            if (error) *error = "The asynchronous-ratchet session initialization is invalid";
            return {};
        }
        const QJsonObject protectedValue = vault_.antiRollbackGet(ratchetRollbackName(label), error);
        if (error && !error->isEmpty()) {
            SecureMemory::cleanse(masterKey.data(), static_cast<std::size_t>(masterKey.size()));
            SecureMemory::cleanse(sessionTag.data(), static_cast<std::size_t>(sessionTag.size()));
            return {};
        }
        const std::uint64_t protectedSequence = protectedValue.value("sequence").toVariant().toULongLong();
        QJsonObject result;
        if (protectedSequence > 0) {
            LoadedRatchetState loaded;
            if (!loadRatchetState(vault_, label, &loaded, error)) {
                SecureMemory::cleanse(masterKey.data(), static_cast<std::size_t>(masterKey.size()));
                SecureMemory::cleanse(sessionTag.data(), static_cast<std::size_t>(sessionTag.size()));
                return {};
            }
            result = loaded.ratchet->status();
            const QString expectedRole = roleValue;
            const QString expectedSessionTagDigest = QString::fromLatin1(sha256(sessionTag).toHex());
            if (result.value("role").toString() != expectedRole || result.value("sessionTagDigest").toString() != expectedSessionTagDigest) {
                SecureMemory::cleanse(masterKey.data(), static_cast<std::size_t>(masterKey.size()));
                SecureMemory::cleanse(sessionTag.data(), static_cast<std::size_t>(sessionTag.size()));
                if (error) *error = "The protected asynchronous-ratchet checkpoint belongs to a different session";
                return {};
            }
            result.insert("sequence", QString::number(loaded.sequence));
            result.insert("commitHash", loaded.commitHash);
            result.insert("restored", true);
        } else {
            PostCompromiseRatchet ratchet;
            if (!ratchet.initialize(masterKey, sessionTag, roleValue == "host" ? PostCompromiseRatchet::Role::Host : PostCompromiseRatchet::Role::Joiner, error) || !commitRatchetState(vault_, label, ratchet, 0, QString(), &result, error)) {
                SecureMemory::cleanse(masterKey.data(), static_cast<std::size_t>(masterKey.size()));
                SecureMemory::cleanse(sessionTag.data(), static_cast<std::size_t>(sessionTag.size()));
                return {};
            }
            result.insert("restored", false);
        }
        SecureMemory::cleanse(masterKey.data(), static_cast<std::size_t>(masterKey.size()));
        SecureMemory::cleanse(sessionTag.data(), static_cast<std::size_t>(sessionTag.size()));
        result.insert("vaultBrokerOwned", true);
        return result;
    }
    if (command == "ratchetSessionStatus") {
        const QString label = payload.value("label").toString().trimmed().left(96);
        LoadedRatchetState loaded;
        if (!loadRatchetState(vault_, label, &loaded, error)) return {};
        QJsonObject result = loaded.ratchet->status();
        result.insert("sequence", QString::number(loaded.sequence));
        result.insert("commitHash", loaded.commitHash);
        result.insert("vaultBrokerOwned", true);
        return result;
    }
    if (command == "ratchetSendPrepare") {
        purgePendingRatchetReceives();
        if (pendingRatchetReceives_.size() >= 64) {
            if (error) *error = "The vault broker has too many pending ratchet transitions";
            return {};
        }
        const QString label = payload.value("label").toString().trimmed().left(96);
        for (auto iterator = pendingRatchetReceives_.cbegin(); iterator != pendingRatchetReceives_.cend(); ++iterator) {
            if (iterator.value().label == label) {
                if (error) *error = "The asynchronous-ratchet session already has a pending transition";
                return {};
            }
        }
        QByteArray sharedSecret = decodeBase64Url(payload.value("sharedSecret").toString(), 32);
        const bool applyKem = !payload.value("sharedSecret").toString().isEmpty();
        if (label.isEmpty() || (applyKem && sharedSecret.size() != 32)) {
            SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
            if (error) *error = "The sending ratchet transition is invalid";
            return {};
        }
        LoadedRatchetState loaded;
        if (!loadRatchetState(vault_, label, &loaded, error)) {
            SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
            return {};
        }
        if (applyKem && !loaded.ratchet->applySendKem(sharedSecret, error)) {
            SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
            return {};
        }
        SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
        PostCompromiseRatchet::MessageKey message = loaded.ratchet->nextSendKey();
        if (!message.ok || message.key.size() != 32) {
            SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            if (error) *error = message.error.isEmpty() ? "The vault-owned sending ratchet could not derive a message key" : message.error;
            return {};
        }
        QString nextCommitHash;
        QByteArray candidateState = loaded.ratchet->checkpoint(loaded.sequence + 1, loaded.commitHash, &nextCommitHash, error);
        if (candidateState.isEmpty()) {
            SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            return {};
        }
        const QString transactionId = QString::fromLatin1(randomBytes(16).toHex());
        if (transactionId.size() != 32) {
            SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            SecureMemory::cleanse(candidateState.data(), static_cast<std::size_t>(candidateState.size()));
            if (error) *error = "The ratchet send transaction identifier could not be generated";
            return {};
        }
        PendingRatchetReceive pending;
        pending.label = label;
        pending.direction = QStringLiteral("send");
        pending.state = candidateState;
        pending.expectedSequence = loaded.sequence;
        pending.expectedCommitHash = loaded.commitHash;
        pending.nextSequence = loaded.sequence + 1;
        pending.nextCommitHash = nextCommitHash;
        pending.expiresAt = QDateTime::currentMSecsSinceEpoch() + 30000;
        pendingRatchetReceives_.insert(transactionId, pending);
        QJsonObject result = loaded.ratchet->status();
        result.insert("transactionId", transactionId);
        result.insert("messageKey", base64Url(message.key));
        result.insert("counter", QString::number(message.counter));
        result.insert("epoch", QString::number(message.epoch));
        result.insert("kemApplied", applyKem);
        result.insert("nextSequence", QString::number(pending.nextSequence));
        result.insert("nextCommitHash", pending.nextCommitHash);
        result.insert("vaultBrokerOwned", true);
        SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
        return result;
    }
    if (command == "ratchetSendCommit") {
        purgePendingRatchetReceives();
        const QString transactionId = payload.value("transactionId").toString().toLower();
        auto iterator = pendingRatchetReceives_.find(transactionId);
        if (iterator == pendingRatchetReceives_.end() || iterator->direction != "send") {
            if (error) *error = "The ratchet send transaction is unavailable or expired";
            return {};
        }
        PendingRatchetReceive pending = iterator.value();
        pendingRatchetReceives_.erase(iterator);
        const QString handle = vault_.commitPersistentState("ratchet-state", pending.label, pending.state, ratchetRollbackName(pending.label), pending.expectedSequence, pending.expectedCommitHash, pending.nextSequence, pending.nextCommitHash, error);
        SecureMemory::cleanse(pending.state.data(), static_cast<std::size_t>(pending.state.size()));
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"committed", true}, {"sequence", QString::number(pending.nextSequence)}, {"commitHash", pending.nextCommitHash}, {"handle", handle}};
    }
    if (command == "ratchetSendAbort") {
        purgePendingRatchetReceives();
        const QString transactionId = payload.value("transactionId").toString().toLower();
        auto iterator = pendingRatchetReceives_.find(transactionId);
        if (iterator == pendingRatchetReceives_.end() || iterator->direction != "send") return {{"aborted", false}};
        SecureMemory::cleanse(iterator->state.data(), static_cast<std::size_t>(iterator->state.size()));
        pendingRatchetReceives_.erase(iterator);
        return {{"aborted", true}};
    }
    if (command == "ratchetReceivePrepare") {
        purgePendingRatchetReceives();
        if (pendingRatchetReceives_.size() >= 64) {
            if (error) *error = "The vault broker has too many pending ratchet receive transactions";
            return {};
        }
        const QString label = payload.value("label").toString().trimmed().left(96);
        for (auto iterator = pendingRatchetReceives_.cbegin(); iterator != pendingRatchetReceives_.cend(); ++iterator) {
            if (iterator.value().label == label) {
                if (error) *error = "The asynchronous-ratchet session already has a pending transition";
                return {};
            }
        }
        const std::uint64_t epoch = payload.value("epoch").toVariant().toULongLong();
        const std::uint64_t counter = payload.value("counter").toVariant().toULongLong();
        QByteArray sharedSecret = decodeBase64Url(payload.value("sharedSecret").toString(), 32);
        const bool applyKem = !payload.value("sharedSecret").toString().isEmpty();
        const QString consumePrekeyHandle = payload.value("consumePrekeyHandle").toString();
        if (counter == 0 || (applyKem && sharedSecret.size() != 32) || (!consumePrekeyHandle.isEmpty() && !applyKem)) {
            SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
            if (error) *error = "The receiving ratchet transition is invalid";
            return {};
        }
        if (!consumePrekeyHandle.isEmpty() && (vault_.purposeOf(consumePrekeyHandle) != "ratchet-one-time-prekey" || !allowed(consumePrekeyHandle, "destroy", error))) {
            SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
            if (error && error->isEmpty()) *error = "The one-time ratchet prekey cannot be consumed by this transition";
            return {};
        }
        LoadedRatchetState loaded;
        if (!loadRatchetState(vault_, label, &loaded, error)) {
            SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
            return {};
        }
        PostCompromiseRatchet::MessageKey message = applyKem ? loaded.ratchet->receiveKeyAfterKem(epoch, counter, sharedSecret) : loaded.ratchet->receiveKey(epoch, counter);
        SecureMemory::cleanse(sharedSecret.data(), static_cast<std::size_t>(sharedSecret.size()));
        if (!message.ok || message.key.size() != 32) {
            SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            if (error) *error = message.error.isEmpty() ? "The vault-owned receiving ratchet rejected the frame" : message.error;
            return loaded.ratchet->status();
        }
        QString nextCommitHash;
        QByteArray candidateState = loaded.ratchet->checkpoint(loaded.sequence + 1, loaded.commitHash, &nextCommitHash, error);
        if (candidateState.isEmpty()) {
            SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            return {};
        }
        const QString transactionId = QString::fromLatin1(randomBytes(16).toHex());
        if (transactionId.size() != 32) {
            SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            SecureMemory::cleanse(candidateState.data(), static_cast<std::size_t>(candidateState.size()));
            if (error) *error = "The ratchet receive transaction identifier could not be generated";
            return {};
        }
        PendingRatchetReceive pending;
        pending.label = label;
        pending.direction = QStringLiteral("receive");
        pending.state = candidateState;
        pending.expectedSequence = loaded.sequence;
        pending.expectedCommitHash = loaded.commitHash;
        pending.nextSequence = loaded.sequence + 1;
        pending.nextCommitHash = nextCommitHash;
        pending.consumePrekeyHandle = consumePrekeyHandle;
        pending.expiresAt = QDateTime::currentMSecsSinceEpoch() + 30000;
        pendingRatchetReceives_.insert(transactionId, pending);
        QJsonObject result = loaded.ratchet->status();
        result.insert("transactionId", transactionId);
        result.insert("messageKey", base64Url(message.key));
        result.insert("counter", QString::number(message.counter));
        result.insert("epoch", QString::number(message.epoch));
        result.insert("skipped", message.skipped);
        result.insert("nextSequence", QString::number(pending.nextSequence));
        result.insert("nextCommitHash", pending.nextCommitHash);
        result.insert("vaultBrokerOwned", true);
        SecureMemory::cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
        return result;
    }
    if (command == "ratchetReceiveCommit") {
        purgePendingRatchetReceives();
        const QString transactionId = payload.value("transactionId").toString().toLower();
        auto iterator = pendingRatchetReceives_.find(transactionId);
        if (iterator == pendingRatchetReceives_.end() || iterator->direction != "receive") {
            if (error) *error = "The ratchet receive transaction is unavailable or expired";
            return {};
        }
        PendingRatchetReceive pending = iterator.value();
        pendingRatchetReceives_.erase(iterator);
        const QString handle = pending.consumePrekeyHandle.isEmpty()
            ? vault_.commitPersistentState("ratchet-state", pending.label, pending.state, ratchetRollbackName(pending.label), pending.expectedSequence, pending.expectedCommitHash, pending.nextSequence, pending.nextCommitHash, error)
            : vault_.commitPersistentStateAndDestroy("ratchet-state", pending.label, pending.state, ratchetRollbackName(pending.label), pending.expectedSequence, pending.expectedCommitHash, pending.nextSequence, pending.nextCommitHash, pending.consumePrekeyHandle, "ratchet-one-time-prekey", error);
        SecureMemory::cleanse(pending.state.data(), static_cast<std::size_t>(pending.state.size()));
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"committed", true}, {"sequence", QString::number(pending.nextSequence)}, {"commitHash", pending.nextCommitHash}, {"handle", handle}};
    }
    if (command == "ratchetReceiveAbort") {
        purgePendingRatchetReceives();
        const QString transactionId = payload.value("transactionId").toString().toLower();
        auto iterator = pendingRatchetReceives_.find(transactionId);
        if (iterator == pendingRatchetReceives_.end() || iterator->direction != "receive") return {{"aborted", false}};
        SecureMemory::cleanse(iterator->state.data(), static_cast<std::size_t>(iterator->state.size()));
        pendingRatchetReceives_.erase(iterator);
        return {{"aborted", true}};
    }
    if (command == "ratchetGeneratePrekey") {
        const QString label = payload.value("label").toString().trimmed().left(96);
        const bool oneTime = payload.value("oneTime").toBool();
        const qint64 expiresAt = payload.value("expiresAt").toVariant().toLongLong();
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (label.isEmpty() || expiresAt < now + 60000 || expiresAt > now + 30LL * 24LL * 60LL * 60LL * 1000LL) {
            if (error) *error = "The asynchronous-ratchet prekey lifetime is invalid";
            return {};
        }
        const QString purpose = oneTime ? QStringLiteral("ratchet-one-time-prekey") : QStringLiteral("ratchet-prekey");
        QString handle = vault_.findHandle(purpose, label);
        RatchetPrekeyMaterial material;
        bool reused = false;
        if (!handle.isEmpty()) {
            QString inspectError;
            reused = vault_.inspectSecret(handle, [&](const std::uint8_t* data, std::size_t size) {
                return decodeRatchetPrekey(data, size, &material) && material.oneTime == oneTime && material.expiresAt > now;
            }, &inspectError);
            if (!reused) {
                vault_.destroy(handle, nullptr);
                handle.clear();
                cleanseRatchetPrekey(&material);
            }
        }
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (!kem) {
            if (error) *error = "ML-KEM-768 is unavailable";
            return {};
        }
        if (!reused) {
            material.oneTime = oneTime;
            material.expiresAt = expiresAt;
            material.publicKey.resize(static_cast<int>(kem->length_public_key));
            material.secretKey.resize(static_cast<int>(kem->length_secret_key));
            if (OQS_KEM_keypair(kem, reinterpret_cast<std::uint8_t*>(material.publicKey.data()), reinterpret_cast<std::uint8_t*>(material.secretKey.data())) != OQS_SUCCESS) {
                OQS_KEM_free(kem);
                cleanseRatchetPrekey(&material);
                if (error) *error = "ML-KEM-768 prekey generation failed";
                return {};
            }
            QByteArray encoded = encodeRatchetPrekey(material);
            handle = vault_.migrateLegacy(purpose, encoded, true, material.expiresAt, 0, label, error);
            if (handle.isEmpty()) {
                OQS_KEM_free(kem);
                cleanseRatchetPrekey(&material);
                return {};
            }
        }
        const QString id = QString::fromLatin1(sha256(material.publicKey).toHex());
        const QString publicKey = base64Url(material.publicKey);
        const qint64 actualExpiresAt = material.expiresAt;
        OQS_KEM_free(kem);
        cleanseRatchetPrekey(&material);
        return {{"id", id}, {"publicKey", publicKey}, {"handle", handle}, {"oneTime", oneTime}, {"expiresAt", QString::number(actualExpiresAt)}, {"reused", reused}};
    }
    if (command == "ratchetDecapsulate") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (!kem) {
            if (error) *error = "ML-KEM-768 is unavailable";
            return {};
        }
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), static_cast<int>(kem->length_ciphertext));
        QByteArray shared(static_cast<int>(kem->length_shared_secret), '\0');
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        bool oneTime = false;
        const bool opened = ciphertext.size() == static_cast<int>(kem->length_ciphertext) && vault_.inspectSecret(handle, [&](const std::uint8_t* data, std::size_t size) {
            RatchetPrekeyMaterial material;
            const bool valid = decodeRatchetPrekey(data, size, &material) && material.expiresAt > now && material.publicKey.size() == static_cast<int>(kem->length_public_key) && material.secretKey.size() == static_cast<int>(kem->length_secret_key);
            if (!valid) {
                cleanseRatchetPrekey(&material);
                return false;
            }
            oneTime = material.oneTime;
            const bool ok = OQS_KEM_decaps(kem, reinterpret_cast<std::uint8_t*>(shared.data()), reinterpret_cast<const std::uint8_t*>(ciphertext.constData()), reinterpret_cast<const std::uint8_t*>(material.secretKey.constData())) == OQS_SUCCESS;
            cleanseRatchetPrekey(&material);
            return ok;
        }, error);
        OQS_KEM_free(kem);
        SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
        if (!opened) {
            SecureMemory::cleanse(shared.data(), static_cast<std::size_t>(shared.size()));
            return {};
        }
        if (payload.value("destroyAfterUse").toBool() && oneTime && !vault_.destroy(handle, error)) {
            SecureMemory::cleanse(shared.data(), static_cast<std::size_t>(shared.size()));
            return {};
        }
        const QString encoded = base64Url(shared);
        SecureMemory::cleanse(shared.data(), static_cast<std::size_t>(shared.size()));
        return {{"sharedSecret", encoded}, {"oneTime", oneTime}};
    }
    if (command == "generate") {
        const QString handle = vault_.generate(payload.value("purpose").toString(), std::clamp(payload.value("bytes").toInt(32), 16, 65536), payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("maxUses").toVariant().toULongLong(), payload.value("label").toString().left(128), error);
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"handle", handle}};
    }
    if (command == "migrateLegacy") {
        QByteArray secret = decodeBase64Url(payload.value("secret").toString(), 65536);
        if (secret.size() < 16) {
            SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
            if (error) *error = "The legacy secret is invalid";
            return {};
        }
        const QString handle = vault_.migrateLegacy(payload.value("purpose").toString(), secret, payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("maxUses").toVariant().toULongLong(), payload.value("label").toString().left(128), error);
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"handle", handle}};
    }
    if (command == "find") {
        const QString handle = vault_.findHandle(payload.value("purpose").toString(), payload.value("label").toString().left(128));
        return {{"handle", handle}, {"found", !handle.isEmpty()}};
    }
    if (command == "contains") return {{"exists", vault_.contains(payload.value("handle").toString())}};
    if (command == "derive") {
        const QString parent = payload.value("handle").toString();
        if (!allowed(parent, "derive", error)) return {};
        QByteArray context = decodeBase64Url(payload.value("context").toString(), 16384);
        const QString handle = vault_.derive(parent, payload.value("purpose").toString(), context, std::clamp(payload.value("bytes").toInt(32), 16, 65536), payload.value("persistent").toBool(false), payload.value("expiresAt").toVariant().toLongLong(), payload.value("maxUses").toVariant().toULongLong(), payload.value("label").toString().left(128), error);
        SecureMemory::cleanse(context.data(), static_cast<std::size_t>(context.size()));
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"handle", handle}};
    }
    if (command == "seal") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, "seal", error)) return {};
        QByteArray plain = decodeBase64Url(payload.value("plaintext").toString(), 3 * 1024 * 1024);
        QByteArray aad = decodeBase64Url(payload.value("aad").toString(), 64 * 1024);
        QJsonObject result = vault_.seal(handle, plain, aad, error);
        SecureMemory::cleanse(plain.data(), static_cast<std::size_t>(plain.size()));
        SecureMemory::cleanse(aad.data(), static_cast<std::size_t>(aad.size()));
        return result;
    }
    if (command == "open") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, "open", error)) return {};
        QByteArray nonce = decodeBase64Url(payload.value("nonce").toString(), 12);
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), 3 * 1024 * 1024);
        QByteArray tag = decodeBase64Url(payload.value("tag").toString(), 16);
        QByteArray aad = decodeBase64Url(payload.value("aad").toString(), 64 * 1024);
        QByteArray plain = vault_.open(handle, nonce, ciphertext, tag, aad, error);
        const QString encoded = base64Url(plain);
        SecureMemory::cleanse(plain.data(), static_cast<std::size_t>(plain.size()));
        return error && !error->isEmpty() ? QJsonObject{} : QJsonObject{{"plaintext", encoded}};
    }
    if (command == "wrap") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, "wrap", error)) return {};
        QByteArray key = decodeBase64Url(payload.value("wrappingKey").toString(), 32);
        QByteArray aad = decodeBase64Url(payload.value("aad").toString(), 64 * 1024);
        QJsonObject result = vault_.wrap(handle, key, aad, error);
        SecureMemory::cleanse(key.data(), static_cast<std::size_t>(key.size()));
        return result;
    }
    if (command == "importWrapped") {
        QByteArray key = decodeBase64Url(payload.value("wrappingKey").toString(), 32);
        QByteArray nonce = decodeBase64Url(payload.value("nonce").toString(), 12);
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), 65536);
        QByteArray tag = decodeBase64Url(payload.value("tag").toString(), 16);
        QByteArray aad = decodeBase64Url(payload.value("aad").toString(), 64 * 1024);
        const QString handle = vault_.importWrapped(payload.value("purpose").toString(), key, nonce, ciphertext, tag, aad, payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("maxUses").toVariant().toULongLong(), payload.value("label").toString().left(128), error);
        for (QByteArray* value : {&key, &nonce, &ciphertext, &tag, &aad}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"handle", handle}};
    }
    if (command == "hmac" || command == "digest") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray message = decodeBase64Url(payload.value(command == "hmac" ? "message" : "domain").toString(), 1024 * 1024);
        QByteArray digest = command == "hmac" ? vault_.hmacSha256(handle, message, error) : vault_.publicDigest(handle, message, error);
        SecureMemory::cleanse(message.data(), static_cast<std::size_t>(message.size()));
        const QString encoded = base64Url(digest);
        SecureMemory::cleanse(digest.data(), static_cast<std::size_t>(digest.size()));
        return encoded.isEmpty() ? QJsonObject{} : QJsonObject{{"digest", encoded}};
    }
    if (command == "nostrPublicKey") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        return NativeVaultOperations::nostrPublicKey(vault_, handle, error);
    }
    if (command == "nostrSign") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray digest = decodeBase64Url(payload.value("digest").toString(), 32);
        if (digest.size() != 32) { if (error) *error = "The Nostr event digest is invalid"; return {}; }
        QJsonObject result = NativeVaultOperations::nostrSign(vault_, handle, digest, error);
        SecureMemory::cleanse(digest.data(), static_cast<std::size_t>(digest.size()));
        return result;
    }
    if (command == "deriveNostrSigner") {
        const QString handle = payload.value("parentHandle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray context = decodeBase64Url(payload.value("context").toString(), 4096);
        const QJsonObject result = NativeVaultOperations::deriveNostrSigner(vault_, handle, context, payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("label").toString().left(96), error);
        SecureMemory::cleanse(context.data(), static_cast<std::size_t>(context.size()));
        return result;
    }
    if (command == "nip44Encrypt") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray plaintext = decodeBase64Url(payload.value("plaintext").toString(), 4 * 1024 * 1024);
        const QJsonObject result = NativeVaultOperations::nip44Encrypt(vault_, handle, payload.value("recipientPublicKey").toString(), plaintext, error);
        SecureMemory::cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        return result;
    }
    if (command == "nip44Decrypt") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray encrypted = payload.value("payload").toString().toLatin1();
        QByteArray plaintext = NativeVaultOperations::nip44Decrypt(vault_, handle, payload.value("senderPublicKey").toString(), encrypted, error);
        SecureMemory::cleanse(encrypted.data(), static_cast<std::size_t>(encrypted.size()));
        const QString encoded = base64Url(plaintext);
        SecureMemory::cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        return error && !error->isEmpty() ? QJsonObject{} : QJsonObject{{"plaintext", encoded}};
    }
    if (command == "dhtPublicKey") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray salt = decodeBase64Url(payload.value("salt").toString(), 64);
        QJsonObject result = NativeVaultOperations::dhtPublicKey(vault_, handle, salt, error);
        SecureMemory::cleanse(salt.data(), static_cast<std::size_t>(salt.size()));
        return result;
    }
    if (command == "dhtSign") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray value = decodeBase64Url(payload.value("value").toString(), 1000);
        QByteArray salt = decodeBase64Url(payload.value("salt").toString(), 64);
        QJsonObject result = NativeVaultOperations::dhtSign(vault_, handle, value, payload.value("sequence").toVariant().toULongLong(), salt, error);
        SecureMemory::cleanse(value.data(), static_cast<std::size_t>(value.size()));
        SecureMemory::cleanse(salt.data(), static_cast<std::size_t>(salt.size()));
        return result;
    }
    if (command == "deriveGroupTransport") {
        const QString contentParentHandle = payload.value("contentParentHandle").toString();
        const QString routingParentHandle = payload.value("routingParentHandle").toString();
        if (!allowed(contentParentHandle, "derive", error) || !allowed(routingParentHandle, "derive", error)) return {};
        QByteArray context = decodeBase64Url(payload.value("context").toString(), 4096);
        QJsonObject result = NativeVaultOperations::deriveGroupTransport(vault_, contentParentHandle, routingParentHandle, context, payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("label").toString().left(96), error);
        SecureMemory::cleanse(context.data(), static_cast<std::size_t>(context.size()));
        return result;
    }
    if (command == "sealGroupPayload") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray plaintext = decodeBase64Url(payload.value("plaintext").toString(), 3 * 1024 * 1024);
        QJsonObject result = NativeVaultOperations::sealGroupPayload(vault_, handle, plaintext, payload.value("metadata").toObject(), error);
        SecureMemory::cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        return result;
    }
    if (command == "openGroupPayload") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray nonce = decodeBase64Url(payload.value("nonce").toString(), 12);
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), 3 * 1024 * 1024);
        QByteArray tag = decodeBase64Url(payload.value("tag").toString(), 16);
        QByteArray plaintext = NativeVaultOperations::openGroupPayload(vault_, handle, nonce, ciphertext, tag, payload.value("metadata").toObject(), error);
        const QString encoded = base64Url(plaintext);
        for (QByteArray* value : {&nonce, &ciphertext, &tag, &plaintext}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return error && !error->isEmpty() ? QJsonObject{} : QJsonObject{{"plaintext", encoded}};
    }

    if (command == "sealHandleForGroup") {
        const QString groupHandle = payload.value("groupHandle").toString();
        const QString secretHandle = payload.value("secretHandle").toString();
        if (!allowed(groupHandle, command, error) || !allowed(secretHandle, command, error)) return {};
        return NativeVaultOperations::sealHandleForGroup(vault_, groupHandle, secretHandle, payload.value("metadata").toObject(), error);
    }
    if (command == "exportGroupIntroduction") {
        const QString contentHandle = payload.value("contentHandle").toString();
        const QString routingHandle = payload.value("routingHandle").toString();
        const QString bootstrapKemHandle = payload.value("bootstrapKemHandle").toString();
        if (!allowed(contentHandle, command, error) || !allowed(routingHandle, command, error) || (!bootstrapKemHandle.isEmpty() && !allowed(bootstrapKemHandle, command, error))) return {};
        return NativeVaultOperations::exportGroupIntroduction(vault_, contentHandle, routingHandle, bootstrapKemHandle, error);
    }
    if (command == "openHandleFromGroup") {
        const QString groupHandle = payload.value("groupHandle").toString();
        if (!allowed(groupHandle, command, error)) return {};
        QByteArray nonce = decodeBase64Url(payload.value("nonce").toString(), 12);
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), 32768);
        QByteArray tag = decodeBase64Url(payload.value("tag").toString(), 16);
        const QString handle = NativeVaultOperations::openHandleFromGroup(vault_, groupHandle, payload.value("purpose").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("label").toString().left(96), error);
        for (QByteArray* value : {&nonce, &ciphertext, &tag}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"handle", handle}};
    }
    if (command == "wrapHandleForRecovery") {
        const QString recoveryHandle = payload.value("recoveryHandle").toString();
        const QString secretHandle = payload.value("secretHandle").toString();
        if (!allowed(recoveryHandle, command, error) || !allowed(secretHandle, command, error)) return {};
        return NativeVaultOperations::wrapHandleForRecovery(vault_, recoveryHandle, secretHandle, payload.value("metadata").toObject(), error);
    }
    if (command == "openHandleFromRecovery") {
        const QString recoveryHandle = payload.value("recoveryHandle").toString();
        if (!allowed(recoveryHandle, command, error)) return {};
        QByteArray nonce = decodeBase64Url(payload.value("nonce").toString(), 12);
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), 65536);
        QByteArray tag = decodeBase64Url(payload.value("tag").toString(), 16);
        const QString handle = NativeVaultOperations::openHandleFromRecovery(vault_, recoveryHandle, payload.value("purpose").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("label").toString().left(96), error);
        for (QByteArray* value : {&nonce, &ciphertext, &tag}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return handle.isEmpty() ? QJsonObject{} : QJsonObject{{"handle", handle}};
    }
    if (command == "wrapRecoveryRecord") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray record = decodeBase64Url(payload.value("record").toString(), 8 * 1024 * 1024);
        QJsonObject result = NativeVaultOperations::wrapRecoveryRecord(vault_, handle, record, payload.value("metadata").toObject(), error);
        SecureMemory::cleanse(record.data(), static_cast<std::size_t>(record.size()));
        return result;
    }
    if (command == "openRecoveryRecord") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray nonce = decodeBase64Url(payload.value("nonce").toString(), 12);
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), 8 * 1024 * 1024);
        QByteArray tag = decodeBase64Url(payload.value("tag").toString(), 16);
        QByteArray record = NativeVaultOperations::openRecoveryRecord(vault_, handle, nonce, ciphertext, tag, payload.value("metadata").toObject(), error);
        const QString encoded = base64Url(record);
        for (QByteArray* value : {&nonce, &ciphertext, &tag, &record}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return error && !error->isEmpty() ? QJsonObject{} : QJsonObject{{"record", encoded}};
    }
    if (command == "rotateGroupKey") {
        const QString handle = payload.value("oldHandle").toString();
        const QString routingHandle = payload.value("routingHandle").toString();
        if (!allowed(handle, command, error) || !allowed(routingHandle, command, error)) return {};
        return NativeVaultOperations::rotateGroupKey(vault_, handle, routingHandle, payload.value("memberSet").toArray(), payload.value("governanceEpoch").toVariant().toULongLong(), payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("label").toString().left(96), error);
    }
    if (command == "openGroupKeyPackage") {
        const QString recipientHandle = payload.value("recipientHandle").toString();
        if (!allowed(recipientHandle, command, error)) return {};
        const QByteArray aad = decodeBase64Url(payload.value("aad").toString(), 1024);
        return NativeVaultOperations::openGroupKeyPackage(vault_, recipientHandle, payload.value("package").toObject(), aad, payload.value("expectedKeyVersion").toVariant().toULongLong(), payload.value("persistent").toBool(true), payload.value("expiresAt").toVariant().toLongLong(), payload.value("label").toString().left(96), error);
    }
    if (command == "onionCredential") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        QByteArray credential = NativeVaultOperations::onionCredential(vault_, handle, error);
        const QString encoded = base64Url(credential);
        SecureMemory::cleanse(credential.data(), static_cast<std::size_t>(credential.size()));
        return encoded.isEmpty() ? QJsonObject{} : QJsonObject{{"credential", encoded}};
    }
    if (command == "kemDecapsulate") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (!kem) { if (error) *error = "ML-KEM-768 is unavailable"; return {}; }
        QByteArray ciphertext = decodeBase64Url(payload.value("ciphertext").toString(), static_cast<int>(kem->length_ciphertext));
        QByteArray shared(static_cast<int>(kem->length_shared_secret), '\0');
        const bool ok = ciphertext.size() == static_cast<int>(kem->length_ciphertext) && vault_.useSecret(handle, [&](const std::uint8_t* key, std::size_t keySize) {
            return keySize == kem->length_secret_key && OQS_KEM_decaps(kem, reinterpret_cast<std::uint8_t*>(shared.data()), reinterpret_cast<const std::uint8_t*>(ciphertext.constData()), key) == OQS_SUCCESS;
        }, error);
        OQS_KEM_free(kem);
        SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
        if (!ok) { SecureMemory::cleanse(shared.data(), static_cast<std::size_t>(shared.size())); return {}; }
        const QString encoded = base64Url(shared);
        SecureMemory::cleanse(shared.data(), static_cast<std::size_t>(shared.size()));
        return {{"sharedSecret", encoded}};
    }
    if (command == "destroy") {
        const QString handle = payload.value("handle").toString();
        if (!allowed(handle, command, error)) return {};
        return {{"destroyed", vault_.destroy(handle, error)}};
    }
    if (command == "destroyAll") return {{"destroyed", static_cast<int>(vault_.destroyAll())}};
    if (command == "lock") return {{"destroyed", static_cast<int>(vault_.lock())}};
    if (command == "purgeExpired") return {{"purged", static_cast<int>(vault_.purgeExpired())}};
    if (command == "antiRollbackGet") return vault_.antiRollbackGet(payload.value("name").toString(), error);
    if (command == "antiRollbackAdvance") {
        const bool advanced = vault_.antiRollbackAdvance(payload.value("name").toString(), payload.value("expectedSequence").toVariant().toULongLong(), payload.value("expectedCommitHash").toString(), payload.value("nextSequence").toVariant().toULongLong(), payload.value("nextCommitHash").toString(), error);
        return advanced ? QJsonObject{{"advanced", true}} : QJsonObject{};
    }
    if (error) *error = "The vault broker command is unknown";
    return {};
}

bool VaultBrokerServer::sendPlain(const QJsonObject& object) {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) {
        QString error;
        return writeVaultWindowsFrame(rawPipe_, QJsonDocument(object).toJson(QJsonDocument::Compact), BrokerWriteTimeoutMs, &error);
    }
#endif
    if (!socket_ || socket_->state() != QLocalSocket::ConnectedState) return false;
    const QByteArray payload = QJsonDocument(object).toJson(QJsonDocument::Compact);
    if (payload.isEmpty() || payload.size() > static_cast<int>(MaximumFrameBytes)) return false;
    QByteArray frame(4, '\0');
    qToBigEndian<quint32>(static_cast<quint32>(payload.size()), reinterpret_cast<uchar*>(frame.data()));
    frame.append(payload);
    // Let the event loop drain the pipe. Blocking inside readyRead can consume
    // the next Windows pipe notification while readyRead is still being emitted.
    // Bound both queued memory and the time an unresponsive client may hold it.
    if (socket_->bytesToWrite() + frame.size() > 2LL * (MaximumFrameBytes + 4)) return false;
    if (socket_->write(frame) != frame.size()) return false;
    if (!writeTimer_.isActive()) writeTimer_.start();
    QTimer::singleShot(0, this, [this] {
        if (socket_ && socket_->bytesToWrite() == 0) writeTimer_.stop();
    });
    return true;
}

bool VaultBrokerServer::sendAuthenticated(std::uint64_t sequence, bool ok, const QJsonObject& data, const QString& error) {
    const QJsonObject bodyObject{{"sequence", QString::number(sequence)}, {"ok", ok}, {"data", data}, {"error", error.left(512)}};
    const QByteArray body = QJsonDocument(bodyObject).toJson(QJsonDocument::Compact);
    const QByteArray mac = hmac(sessionKey_, QByteArray("response\0", 9) + body);
    if (mac.size() != 32) return false;
    return sendPlain({{"body", base64Url(body)}, {"mac", base64Url(mac)}});
}

void VaultBrokerServer::purgePendingRatchetReceives() {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto iterator = pendingRatchetReceives_.begin(); iterator != pendingRatchetReceives_.end();) {
        if (iterator->expiresAt <= now) {
            SecureMemory::cleanse(iterator->state.data(), static_cast<std::size_t>(iterator->state.size()));
            iterator = pendingRatchetReceives_.erase(iterator);
        } else {
            ++iterator;
        }
    }
}

void VaultBrokerServer::terminateClient() {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(rawPipe_);
        rawPipe_ = INVALID_HANDLE_VALUE;
    }
#endif
    writeTimer_.stop();
    for (auto iterator = pendingRatchetReceives_.begin(); iterator != pendingRatchetReceives_.end(); ++iterator) SecureMemory::cleanse(iterator->state.data(), static_cast<std::size_t>(iterator->state.size()));
    pendingRatchetReceives_.clear();
    vault_.lock();
    if (!launchToken_.isEmpty()) OPENSSL_cleanse(launchToken_.data(), static_cast<std::size_t>(launchToken_.size()));
    launchToken_.clear();
    authenticated_ = false;
    if (!sessionKey_.isEmpty()) OPENSSL_cleanse(sessionKey_.data(), static_cast<std::size_t>(sessionKey_.size()));
    sessionKey_.clear();
    if (socket_) {
        socket_->abort();
        if (socket_ != &outboundSocket_) socket_->deleteLater();
        socket_ = nullptr;
    }
    QCoreApplication::quit();
}

void VaultBrokerServer::checkParent() {
    if (!parentAlive(parentPid_)) terminateClient();
}
