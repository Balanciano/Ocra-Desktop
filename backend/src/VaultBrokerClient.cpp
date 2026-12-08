#include "VaultBrokerClient.hpp"

#include "SecureMemory.hpp"
#include "VaultWindowsPipe.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QFile>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QProcessEnvironment>
#include <QThread>
#include <QtEndian>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <algorithm>

namespace {
constexpr quint32 MaximumFrameBytes = 4U * 1024U * 1024U;
constexpr int BrokerTimeoutMs = 15000;
constexpr int BrokerInitializeTimeoutMs = 60000;

QString base64Url(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QByteArray decodeBase64Url(const QString& value) {
    const QByteArray encoded = value.toLatin1();
    QByteArray result = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (result.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encoded) {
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
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(value.constData()), static_cast<std::size_t>(value.size()), reinterpret_cast<unsigned char*>(output.data()), &size)) {
        OPENSSL_cleanse(output.data(), static_cast<std::size_t>(output.size()));
        return {};
    }
    output.resize(static_cast<int>(size));
    return output;
}

bool fixedEqual(const QByteArray& left, const QByteArray& right) {
    return left.size() == right.size() && !left.isEmpty() && CRYPTO_memcmp(left.constData(), right.constData(), static_cast<std::size_t>(left.size())) == 0;
}

QJsonObject lifetimePayload(const QString& purpose, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label) {
    return {{"purpose", purpose}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"maxUses", QString::number(maxUses)}, {"label", label}};
}

#ifdef _WIN32
bool autonomousDirectTestVault() {
    return qEnvironmentVariableIntValue("GPQ_VAULT_TEST_DIRECT") == 1 &&
           qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1 &&
           !qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed().isEmpty();
}
#endif
}

VaultBrokerClient::VaultBrokerClient(QString storagePath) : storagePath_(std::move(storagePath)) {}

VaultBrokerClient::~VaultBrokerClient() {
    stop();
}

bool VaultBrokerClient::connected() const {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) return true;
#endif
    return socket_ && socket_->state() == QLocalSocket::ConnectedState;
}

QString VaultBrokerClient::childDiagnostics() const {
#ifdef _WIN32
    QFile log(storagePath_ + ".broker-log");
    if (!log.open(QIODevice::ReadOnly)) return {};
    if (log.size() > 4096) log.seek(log.size() - 4096);
    return QString::fromUtf8(log.read(4096)).trimmed();
#else
    return QString::fromUtf8(process_.readAllStandardError()).trimmed();
#endif
}

bool VaultBrokerClient::launch(QString* error) {
    launchToken_ = randomBytes(32);
    const QByteArray socketRandom = randomBytes(16);
    if (launchToken_.size() != 32 || socketRandom.size() != 16) {
        if (error) *error = "The vault broker launch secret could not be generated";
        return false;
    }
    #ifdef _WIN32
    const bool directTestVault = autonomousDirectTestVault();
    socketName_ = directTestVault
        ? QStringLiteral("gpq-vault-test-%1-%2").arg(QCoreApplication::applicationPid()).arg(QString::fromLatin1(socketRandom.toHex()))
        : QStringLiteral("LOCAL\\gpq-vault-%1-%2").arg(QCoreApplication::applicationPid()).arg(QString::fromLatin1(socketRandom.toHex()));
#else
    socketName_ = QDir(QFileInfo(storagePath_).absolutePath()).filePath(QStringLiteral(".gpqv-%1.sock").arg(QString::fromLatin1(socketRandom.left(12).toHex())));
#endif
    QString executable = QDir(QCoreApplication::applicationDirPath()).filePath("OcraVault");
#ifdef _WIN32
    executable += ".exe";
#endif
    if (!QFileInfo::exists(executable)) {
        if (error) *error = "OcraVault was not found beside the backend executable";
        return false;
    }
    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    environment.insert("GPQ_VAULT_LAUNCH_TOKEN", base64Url(launchToken_));
#ifdef _WIN32
    if (directTestVault) {
        // Make the test-only gate explicit in the vault child environment rather than
        // depending on ambient process-environment enumeration on Windows.
        environment.insert("GPQ_VAULT_TEST_DIRECT", "1");
        environment.insert("GPQ_TEST_EXERCISE", "1");
        environment.insert("GPQ_TEST_SANDBOX_ROOT", qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT"));
    }
#endif
    process_.setProcessEnvironment(environment);
    process_.setProgram(executable);
#ifdef _WIN32
    VaultWindowsPipe isolatedPipe;
    if (directTestVault) {
        listener_.setSocketOptions(QLocalServer::UserAccessOption);
        if (!listener_.listen(socketName_)) {
            if (error) *error = listener_.errorString();
            return false;
        }
    } else if (!isolatedPipe.listen(socketName_, storagePath_, error)) {
        return false;
    }
    // In autonomous A/B mode the ordinary same-user vault process connects back to an
    // endpoint that already exists in the backend. This avoids waiting for a child-owned
    // QLocalServer while keeping the vault as a separate mutually-authenticated process.
    process_.setArguments({"--socket", socketName_, "--vault", QFileInfo(storagePath_).absoluteFilePath(), "--parent-pid", QString::number(QCoreApplication::applicationPid()), "--connect-back", "1"});
#else
    process_.setArguments({"--socket", socketName_, "--vault", QFileInfo(storagePath_).absoluteFilePath(), "--parent-pid", QString::number(QCoreApplication::applicationPid())});
#endif
    process_.setProcessChannelMode(QProcess::SeparateChannels);
#ifdef _WIN32
    // Avoid Qt's asynchronous Windows pipe readers for the helper's diagnostic
    // streams as well as for RPC. Neither stream is part of the protocol.
    process_.setStandardOutputFile(QProcess::nullDevice());
    process_.setStandardErrorFile(storagePath_ + ".broker-log", QIODevice::Truncate);
#endif
    process_.start();
    if (!process_.waitForStarted(BrokerTimeoutMs)) {
        if (error) *error = process_.errorString().isEmpty() ? "The vault broker could not be started" : process_.errorString();
        return false;
    }
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < BrokerTimeoutMs) {
#ifdef _WIN32
        if (!directTestVault) {
            QString pipeError;
            rawPipe_ = isolatedPipe.acceptHandle(250, &pipeError);
            if (rawPipe_ != INVALID_HANDLE_VALUE) {
                return true;
            }
            if (!pipeError.isEmpty()) {
                if (error) *error = pipeError;
                return false;
            }
        } else if (listener_.waitForNewConnection(250) || listener_.hasPendingConnections()) {
            socket_ = listener_.nextPendingConnection();
            if (socket_) {
                listener_.close();
                return true;
            }
        }
#else
        directSocket_.abort();
        directSocket_.connectToServer(socketName_, QIODevice::ReadWrite);
        if (directSocket_.waitForConnected(250)) {
            socket_ = &directSocket_;
            return true;
        }
#endif
        // QProcess::state() can remain stale while this synchronous startup loop is
        // waiting on QLocalServer. A zero-time wait refreshes the native process state
        // so an immediate vault crash is reported instead of masquerading as a 15 s
        // connect-back timeout.
        process_.waitForFinished(0);
        if (process_.state() == QProcess::NotRunning) {
            const QString stderrText = this->childDiagnostics().left(1024);
            const QString exitDetail = QStringLiteral("exitCode=%1 exitStatus=%2")
                .arg(process_.exitCode())
                .arg(process_.exitStatus() == QProcess::NormalExit ? QStringLiteral("normal") : QStringLiteral("crash"));
            if (error) *error = stderrText.isEmpty()
                ? QStringLiteral("The vault broker exited before its authenticated IPC channel became available (%1)").arg(exitDetail)
                : QStringLiteral("The vault broker exited before its authenticated IPC channel became available (%1): %2").arg(exitDetail, stderrText);
            return false;
        }
    }
#ifdef _WIN32
    listener_.close();
    QLocalServer::removeServer(socketName_);
    if (error) {
        process_.waitForFinished(0);
        const QString stderrText = this->childDiagnostics().left(2048);
        *error = !stderrText.isEmpty()
            ? QStringLiteral("The vault broker did not connect to the parent-owned endpoint; child diagnostics: %1").arg(stderrText)
            : (directTestVault
                ? QStringLiteral("The autonomous sandbox vault process did not connect to the backend's parent-owned user-scoped endpoint within %1 ms; childState=%2 pid=%3")
                    .arg(BrokerTimeoutMs)
                    .arg(static_cast<int>(process_.state()))
                    .arg(process_.processId())
                : QStringLiteral("The vault broker authenticated local IPC channel did not become available within %1 ms").arg(BrokerTimeoutMs));
    }
#else
    if (error) *error = "The vault broker authenticated local IPC channel did not become available";
#endif
    return false;
}

bool VaultBrokerClient::writeFrame(const QByteArray& value, QString* error) const {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) return writeVaultWindowsFrame(rawPipe_, value, BrokerTimeoutMs, error);
#endif
    if (!socket_ || value.isEmpty() || value.size() > static_cast<int>(MaximumFrameBytes) || socket_->state() != QLocalSocket::ConnectedState) {
        if (error) *error = "The vault broker request frame is invalid";
        return false;
    }
    QElapsedTimer elapsed;
    elapsed.start();
    const auto fail = [&](const QString& stage) {
        if (error) *error = QStringLiteral("Vault IPC %1 failed (state=%2 error=%3 pending=%4): %5")
            .arg(stage).arg(static_cast<int>(socket_->state())).arg(static_cast<int>(socket_->error())).arg(socket_->bytesToWrite()).arg(socket_->errorString());
        return false;
    };
    QByteArray frame(4, '\0');
    qToBigEndian<quint32>(static_cast<quint32>(value.size()), reinterpret_cast<uchar*>(frame.data()));
    frame.append(value);
    qint64 offset = 0;
    while (offset < frame.size()) {
        if (elapsed.elapsed() >= BrokerTimeoutMs || socket_->state() != QLocalSocket::ConnectedState) return fail(QStringLiteral("write"));
        const qint64 written = socket_->write(frame.constData() + offset, frame.size() - offset);
        if (written < 0) return fail(QStringLiteral("write"));
        if (written == 0) { QThread::msleep(1); continue; }
        offset += written;
    }
    while (socket_->bytesToWrite() > 0) {
        const int remaining = BrokerTimeoutMs - static_cast<int>(elapsed.elapsed());
        if (remaining <= 0 || socket_->state() != QLocalSocket::ConnectedState) return fail(QStringLiteral("write completion"));
        const bool progressed = socket_->waitForBytesWritten(std::min(remaining, 1000));
        if (!progressed && socket_->bytesToWrite() > 0) {
            const auto code = socket_->error();
            if (code != QLocalSocket::UnknownSocketError && code != QLocalSocket::SocketTimeoutError) return fail(QStringLiteral("write completion"));
            QThread::msleep(1);
        }
    }
    return true;
}

QByteArray VaultBrokerClient::readFrame(QString* error, int timeoutMs) const {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) {
        const QByteArray frame = readVaultWindowsFrame(rawPipe_, timeoutMs, error);
        if (frame.isEmpty() && error) {
            process_.waitForFinished(1000);
            const QString diagnostics = this->childDiagnostics().left(2048);
            if (!diagnostics.isEmpty()) *error += "; vault child diagnostics: " + diagnostics;
        }
        return frame;
    }
#endif
    if (!socket_ || socket_->state() != QLocalSocket::ConnectedState) {
        if (error) *error = "The vault broker is not connected";
        return {};
    }
    QElapsedTimer elapsed;
    elapsed.start();
    const auto waitForData = [&]() {
        while (socket_->bytesAvailable() == 0) {
            const int remaining = timeoutMs - static_cast<int>(elapsed.elapsed());
            if (remaining <= 0 || socket_->state() != QLocalSocket::ConnectedState) {
                if (error) *error = QStringLiteral("Vault IPC read failed after %1 ms (state=%2 error=%3): %4")
                    .arg(elapsed.elapsed()).arg(static_cast<int>(socket_->state())).arg(static_cast<int>(socket_->error())).arg(socket_->errorString());
                return false;
            }
            // A Windows overlapped-pipe notification can complete without a
            // readable byte yet. Keep waiting within the original deadline;
            // UnknownSocketError is Qt's default, not proof of a broken pipe.
            if (!socket_->waitForReadyRead(std::min(remaining, 1000)) && !socket_->bytesAvailable()) {
                const auto code = socket_->error();
                if (code != QLocalSocket::UnknownSocketError && code != QLocalSocket::SocketTimeoutError) {
                    if (error) *error = QStringLiteral("Vault IPC read failed (state=%1 error=%2): %3")
                        .arg(static_cast<int>(socket_->state())).arg(static_cast<int>(code)).arg(socket_->errorString());
                    return false;
                }
                QThread::msleep(1);
            }
        }
        return true;
    };
    QByteArray header;
    while (header.size() < 4) {
        if (!waitForData()) return {};
        header.append(socket_->read(4 - header.size()));
    }
    const quint32 size = qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(header.constData()));
    if (size == 0 || size > MaximumFrameBytes) {
        if (error) *error = "The vault broker response exceeded its safety bound";
        return {};
    }
    QByteArray value;
    value.reserve(static_cast<int>(size));
    while (value.size() < static_cast<int>(size)) {
        if (!waitForData()) return {};
        value.append(socket_->read(static_cast<int>(size) - value.size()));
    }
    return value;
}

bool VaultBrokerClient::authenticate(QString* error) {
    QByteArray clientNonce = randomBytes(32);
    if (clientNonce.size() != 32) {
        if (error) *error = "The vault broker authentication nonce could not be generated";
        return false;
    }
    const QByteArray proofInput = QByteArray("GooglePQShare/VaultBroker/Hello/v1\0", static_cast<int>(sizeof("GooglePQShare/VaultBroker/Hello/v1\0") - 1)) + socketName_.toUtf8() + '\0' + QByteArray::number(QCoreApplication::applicationPid()) + '\0' + clientNonce;
    const QByteArray proof = hmac(launchToken_, proofInput);
    const QJsonObject hello{{"type", "hello"}, {"pid", QString::number(QCoreApplication::applicationPid())}, {"clientNonce", base64Url(clientNonce)}, {"proof", base64Url(proof)}};
    if (!writeFrame(QJsonDocument(hello).toJson(QJsonDocument::Compact), error)) return false;
    const QByteArray responseBytes = readFrame(error);
    QJsonParseError parseError;
    const QJsonDocument response = QJsonDocument::fromJson(responseBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !response.isObject() || response.object().value("type").toString() != "welcome") {
        if (error && error->isEmpty()) *error = "The vault broker authentication response is invalid";
        return false;
    }
    QByteArray serverNonce = decodeBase64Url(response.object().value("serverNonce").toString());
    QByteArray serverProof = decodeBase64Url(response.object().value("proof").toString());
    const QByteArray expectedInput = QByteArray("GooglePQShare/VaultBroker/Welcome/v1\0", static_cast<int>(sizeof("GooglePQShare/VaultBroker/Welcome/v1\0") - 1)) + socketName_.toUtf8() + '\0' + clientNonce + serverNonce;
    const QByteArray expectedProof = hmac(launchToken_, expectedInput);
    if (serverNonce.size() != 32 || !fixedEqual(serverProof, expectedProof)) {
        if (error) *error = "The vault broker failed mutual authentication";
        return false;
    }
    sessionKey_ = hmac(launchToken_, QByteArray("GooglePQShare/VaultBroker/Session/v1\0", static_cast<int>(sizeof("GooglePQShare/VaultBroker/Session/v1\0") - 1)) + clientNonce + serverNonce);
    OPENSSL_cleanse(clientNonce.data(), static_cast<std::size_t>(clientNonce.size()));
    OPENSSL_cleanse(serverNonce.data(), static_cast<std::size_t>(serverNonce.size()));
    OPENSSL_cleanse(launchToken_.data(), static_cast<std::size_t>(launchToken_.size()));
    launchToken_.clear();
    return sessionKey_.size() == 32;
}

bool VaultBrokerClient::initialize(QString* error) {
    std::lock_guard guard(mutex_);
    if (initialized_ && vaultInitialized_ && connected()) return true;
    if (!initialized_ || !connected()) {
        stop();
        if (!launch(error) || !authenticate(error)) {
            stop();
            return false;
        }
        initialized_ = true;
    }
    QString requestError;
    const QJsonObject result = request("initialize", {}, &requestError);
    if (result.isEmpty() && !requestError.isEmpty()) {
#ifdef _WIN32
        const QString childDiagnostics = this->childDiagnostics().left(2048);
        if (!childDiagnostics.isEmpty()) requestError += QStringLiteral("; vault child diagnostics: ") + childDiagnostics;
#endif
        if (error) *error = requestError;
        stop();
        return false;
    }
    vaultInitialized_ = true;
    return true;
}

QJsonObject VaultBrokerClient::request(const QString& command, const QJsonObject& payload, QString* error) const {
    if (!initialized_ || sessionKey_.size() != 32 || !connected()) {
        if (error) *error = "The vault broker is not connected";
        return {};
    }
    const std::uint64_t sequence = ++sequence_;
    const QJsonObject bodyObject{{"sequence", QString::number(sequence)}, {"command", command}, {"payload", payload}};
    const QByteArray body = QJsonDocument(bodyObject).toJson(QJsonDocument::Compact);
    const QByteArray mac = hmac(sessionKey_, QByteArray("request\0", 8) + body);
    const QJsonObject envelope{{"body", base64Url(body)}, {"mac", base64Url(mac)}};
    if (!writeFrame(QJsonDocument(envelope).toJson(QJsonDocument::Compact), error)) return {};
    const int responseTimeoutMs = command == QStringLiteral("initialize") ? BrokerInitializeTimeoutMs : BrokerTimeoutMs;
    QString frameError;
    const QByteArray responseBytes = readFrame(&frameError, responseTimeoutMs);
    if (responseBytes.isEmpty()) {
        if (error) {
            *error = frameError.isEmpty() ? QStringLiteral("The vault broker response was unavailable") : frameError;
            if (qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1) {
                QFile trace(storagePath_ + ".ipc-diagnostic");
                if (trace.open(QIODevice::ReadOnly)) *error += "; trace=" + QString::fromUtf8(trace.read(1024));
            }
#ifdef _WIN32
            process_.waitForFinished(0);
            const QString childDiagnostics = this->childDiagnostics().left(2048);
            if (!childDiagnostics.isEmpty()) *error += QStringLiteral("; vault child diagnostics: ") + childDiagnostics;
            if (process_.state() == QProcess::NotRunning) {
                *error += QStringLiteral("; vault child exitCode=%1 exitStatus=%2")
                    .arg(process_.exitCode())
                    .arg(process_.exitStatus() == QProcess::NormalExit ? QStringLiteral("normal") : QStringLiteral("crash"));
            }
#endif
        }
        return {};
    }
    QJsonParseError parseError;
    const QJsonDocument responseEnvelope = QJsonDocument::fromJson(responseBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !responseEnvelope.isObject()) {
        if (error) *error = QStringLiteral("The vault broker response envelope for %1 is malformed (%2 bytes)").arg(command.left(64)).arg(responseBytes.size());
        return {};
    }
    const QByteArray responseBody = decodeBase64Url(responseEnvelope.object().value("body").toString());
    const QByteArray responseMac = decodeBase64Url(responseEnvelope.object().value("mac").toString());
    const QByteArray expectedMac = hmac(sessionKey_, QByteArray("response\0", 9) + responseBody);
    if (!fixedEqual(responseMac, expectedMac)) {
        if (error) *error = "The vault broker response authentication failed";
        return {};
    }
    const QJsonDocument response = QJsonDocument::fromJson(responseBody, &parseError);
    if (parseError.error != QJsonParseError::NoError || !response.isObject() || response.object().value("sequence").toVariant().toULongLong() != sequence) {
        if (error) *error = "The vault broker response sequence is invalid";
        return {};
    }
    if (!response.object().value("ok").toBool()) {
        if (error) *error = response.object().value("error").toString().left(512);
        return {};
    }
    return response.object().value("data").toObject();
}

QString VaultBrokerClient::generate(const QString& purpose, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    QJsonObject payload = lifetimePayload(purpose, persistent, expiresAt, maxUses, label);
    payload.insert("bytes", bytes);
    return request("generate", payload, error).value("handle").toString();
}

QString VaultBrokerClient::migrateLegacy(const QString& purpose, QByteArray& secret, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    QJsonObject payload = lifetimePayload(purpose, persistent, expiresAt, maxUses, label);
    payload.insert("secret", base64Url(secret));
    const QString handle = request("migrateLegacy", payload, error).value("handle").toString();
    if (!secret.isEmpty()) OPENSSL_cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
    return handle;
}

QString VaultBrokerClient::derive(const QString& parentHandle, const QString& purpose, const QByteArray& context, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    QJsonObject payload = lifetimePayload(purpose, persistent, expiresAt, maxUses, label);
    payload.insert("handle", parentHandle);
    payload.insert("context", base64Url(context));
    payload.insert("bytes", bytes);
    return request("derive", payload, error).value("handle").toString();
}

QJsonObject VaultBrokerClient::seal(const QString& handle, const QByteArray& plaintext, const QByteArray& aad, QString* error) {
    std::lock_guard guard(mutex_);
    return request("seal", {{"handle", handle}, {"plaintext", base64Url(plaintext)}, {"aad", base64Url(aad)}}, error);
}

QJsonObject VaultBrokerClient::wrap(const QString& handle, const QByteArray& wrappingKey, const QByteArray& aad, QString* error) {
    std::lock_guard guard(mutex_);
    return request("wrap", {{"handle", handle}, {"wrappingKey", base64Url(wrappingKey)}, {"aad", base64Url(aad)}}, error);
}

QString VaultBrokerClient::importWrapped(const QString& purpose, const QByteArray& wrappingKey, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    QJsonObject payload = lifetimePayload(purpose, persistent, expiresAt, maxUses, label);
    payload.insert("wrappingKey", base64Url(wrappingKey));
    payload.insert("nonce", base64Url(nonce));
    payload.insert("ciphertext", base64Url(ciphertext));
    payload.insert("tag", base64Url(tag));
    payload.insert("aad", base64Url(aad));
    return request("importWrapped", payload, error).value("handle").toString();
}

QByteArray VaultBrokerClient::open(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error) {
    std::lock_guard guard(mutex_);
    const auto response = request("open", {{"handle", handle}, {"nonce", base64Url(nonce)}, {"ciphertext", base64Url(ciphertext)}, {"tag", base64Url(tag)}, {"aad", base64Url(aad)}}, error);
    const auto encoded = response.value("plaintext");
    if (!encoded.isString()) {
        if (error && error->isEmpty()) *error = "The vault broker did not return a plaintext field";
        return {};
    }
    QByteArray plaintext = decodeBase64Url(encoded.toString());
    if (!ciphertext.isEmpty() && plaintext.isEmpty()) {
        if (error && error->isEmpty()) *error = "The vault broker returned invalid plaintext";
        return {};
    }
    return plaintext;
}

QByteArray VaultBrokerClient::hmacSha256(const QString& handle, const QByteArray& message, QString* error) {
    std::lock_guard guard(mutex_);
    return decodeBase64Url(request("hmac", {{"handle", handle}, {"message", base64Url(message)}}, error).value("digest").toString());
}

QByteArray VaultBrokerClient::publicDigest(const QString& handle, const QByteArray& domain, QString* error) {
    std::lock_guard guard(mutex_);
    return decodeBase64Url(request("digest", {{"handle", handle}, {"domain", base64Url(domain)}}, error).value("digest").toString());
}

QByteArray VaultBrokerClient::kemDecapsulate(const QString& handle, const QByteArray& ciphertext, QString* error) {
    std::lock_guard guard(mutex_);
    return decodeBase64Url(request("kemDecapsulate", {{"handle", handle}, {"ciphertext", base64Url(ciphertext)}}, error).value("sharedSecret").toString());
}

QJsonObject VaultBrokerClient::nostrPublicKey(const QString& handle, QString* error) {
    std::lock_guard guard(mutex_);
    return request("nostrPublicKey", {{"handle", handle}}, error);
}

QJsonObject VaultBrokerClient::nostrSign(const QString& handle, const QByteArray& digest, QString* error) {
    std::lock_guard guard(mutex_);
    return request("nostrSign", {{"handle", handle}, {"digest", base64Url(digest)}}, error);
}

QJsonObject VaultBrokerClient::deriveNostrSigner(const QString& parentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    return request("deriveNostrSigner", {{"parentHandle", parentHandle}, {"context", base64Url(context)}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"label", label}}, error);
}

QJsonObject VaultBrokerClient::nip44Encrypt(const QString& handle, const QString& recipientPublicKey, const QByteArray& plaintext, QString* error) {
    std::lock_guard guard(mutex_);
    return request("nip44Encrypt", {{"handle", handle}, {"recipientPublicKey", recipientPublicKey}, {"plaintext", base64Url(plaintext)}}, error);
}

QByteArray VaultBrokerClient::nip44Decrypt(const QString& handle, const QString& senderPublicKey, const QByteArray& payload, QString* error) {
    std::lock_guard guard(mutex_);
    const QJsonObject result = request("nip44Decrypt", {{"handle", handle}, {"senderPublicKey", senderPublicKey}, {"payload", QString::fromLatin1(payload)}}, error);
    return QByteArray::fromBase64(result.value("plaintext").toString().toLatin1(), QByteArray::Base64UrlEncoding);
}

QJsonObject VaultBrokerClient::dhtPublicKey(const QString& handle, const QByteArray& salt, QString* error) {
    std::lock_guard guard(mutex_);
    return request("dhtPublicKey", {{"handle", handle}, {"salt", base64Url(salt)}}, error);
}

QJsonObject VaultBrokerClient::dhtSign(const QString& handle, const QByteArray& value, std::uint64_t sequence, const QByteArray& salt, QString* error) {
    std::lock_guard guard(mutex_);
    return request("dhtSign", {{"handle", handle}, {"value", base64Url(value)}, {"sequence", QString::number(sequence)}, {"salt", base64Url(salt)}}, error);
}

QJsonObject VaultBrokerClient::deriveGroupTransport(const QString& contentParentHandle, const QString& routingParentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    return request("deriveGroupTransport", {{"contentParentHandle", contentParentHandle}, {"routingParentHandle", routingParentHandle}, {"context", base64Url(context)}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"label", label}}, error);
}

QJsonObject VaultBrokerClient::sealGroupPayload(const QString& handle, const QByteArray& plaintext, const QJsonObject& metadata, QString* error) {
    std::lock_guard guard(mutex_);
    return request("sealGroupPayload", {{"handle", handle}, {"plaintext", base64Url(plaintext)}, {"metadata", metadata}}, error);
}

QByteArray VaultBrokerClient::openGroupPayload(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error) {
    std::lock_guard guard(mutex_);
    return decodeBase64Url(request("openGroupPayload", {{"handle", handle}, {"nonce", base64Url(nonce)}, {"ciphertext", base64Url(ciphertext)}, {"tag", base64Url(tag)}, {"metadata", metadata}}, error).value("plaintext").toString());
}

QJsonObject VaultBrokerClient::sealHandleForGroup(const QString& groupHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error) {
    std::lock_guard guard(mutex_);
    return request("sealHandleForGroup", {{"groupHandle", groupHandle}, {"secretHandle", secretHandle}, {"metadata", metadata}}, error);
}

QJsonObject VaultBrokerClient::exportGroupIntroduction(const QString& contentHandle, const QString& routingHandle, const QString& bootstrapKemHandle, QString* error) {
    std::lock_guard guard(mutex_);
    return request("exportGroupIntroduction", {{"contentHandle", contentHandle}, {"routingHandle", routingHandle}, {"bootstrapKemHandle", bootstrapKemHandle}}, error);
}

QString VaultBrokerClient::openHandleFromGroup(const QString& groupHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    return request("openHandleFromGroup", {{"groupHandle", groupHandle}, {"purpose", purpose}, {"nonce", base64Url(nonce)}, {"ciphertext", base64Url(ciphertext)}, {"tag", base64Url(tag)}, {"metadata", metadata}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"label", label}}, error).value("handle").toString();
}

QJsonObject VaultBrokerClient::wrapHandleForRecovery(const QString& recoveryHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error) {
    std::lock_guard guard(mutex_);
    return request("wrapHandleForRecovery", {{"recoveryHandle", recoveryHandle}, {"secretHandle", secretHandle}, {"metadata", metadata}}, error);
}

QString VaultBrokerClient::openHandleFromRecovery(const QString& recoveryHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    return request("openHandleFromRecovery", {{"recoveryHandle", recoveryHandle}, {"purpose", purpose}, {"nonce", base64Url(nonce)}, {"ciphertext", base64Url(ciphertext)}, {"tag", base64Url(tag)}, {"metadata", metadata}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"label", label}}, error).value("handle").toString();
}

QJsonObject VaultBrokerClient::wrapRecoveryRecord(const QString& handle, const QByteArray& record, const QJsonObject& metadata, QString* error) {
    std::lock_guard guard(mutex_);
    return request("wrapRecoveryRecord", {{"handle", handle}, {"record", base64Url(record)}, {"metadata", metadata}}, error);
}

QByteArray VaultBrokerClient::openRecoveryRecord(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error) {
    std::lock_guard guard(mutex_);
    return decodeBase64Url(request("openRecoveryRecord", {{"handle", handle}, {"nonce", base64Url(nonce)}, {"ciphertext", base64Url(ciphertext)}, {"tag", base64Url(tag)}, {"metadata", metadata}}, error).value("record").toString());
}

QJsonObject VaultBrokerClient::rotateGroupKey(const QString& oldHandle, const QString& routingHandle, const QJsonArray& memberSet, std::uint64_t governanceEpoch, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    return request("rotateGroupKey", {{"oldHandle", oldHandle}, {"routingHandle", routingHandle}, {"memberSet", memberSet}, {"governanceEpoch", QString::number(governanceEpoch)}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"label", label}}, error);
}

QJsonObject VaultBrokerClient::openGroupKeyPackage(const QString& recipientHandle, const QJsonObject& packageValue, const QByteArray& aad, std::uint64_t expectedKeyVersion, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    std::lock_guard guard(mutex_);
    return request("openGroupKeyPackage", {{"recipientHandle", recipientHandle}, {"package", packageValue}, {"aad", base64Url(aad)}, {"expectedKeyVersion", QString::number(expectedKeyVersion)}, {"persistent", persistent}, {"expiresAt", QString::number(expiresAt)}, {"label", label}}, error);
}

QByteArray VaultBrokerClient::onionCredential(const QString& handle, QString* error) {
    std::lock_guard guard(mutex_);
    return decodeBase64Url(request("onionCredential", {{"handle", handle}}, error).value("credential").toString());
}

bool VaultBrokerClient::destroy(const QString& handle, QString* error) {
    std::lock_guard guard(mutex_);
    return request("destroy", {{"handle", handle}}, error).value("destroyed").toBool();
}

std::size_t VaultBrokerClient::destroyAll() {
    std::lock_guard guard(mutex_);
    QString error;
    const std::size_t count = static_cast<std::size_t>(request("destroyAll", {}, &error).value("destroyed").toInt());
    stop();
    return count;
}

std::size_t VaultBrokerClient::lock() {
    std::lock_guard guard(mutex_);
    QString error;
    const std::size_t count = static_cast<std::size_t>(request("lock", {}, &error).value("destroyed").toInt());
    stop();
    return count;
}

std::size_t VaultBrokerClient::purgeExpired() {
    std::lock_guard guard(mutex_);
    QString error;
    return static_cast<std::size_t>(request("purgeExpired", {}, &error).value("purged").toInt());
}

bool VaultBrokerClient::contains(const QString& handle, QString* error) const {
    std::lock_guard guard(mutex_);
    return request("contains", {{"handle", handle}}, error).value("exists").toBool();
}

QString VaultBrokerClient::findHandle(const QString& purpose, const QString& label) const {
    std::lock_guard guard(mutex_);
    QString error;
    return request("find", {{"purpose", purpose}, {"label", label}}, &error).value("handle").toString();
}

QJsonObject VaultBrokerClient::status() const {
    std::lock_guard guard(mutex_);
    QString error;
    const QJsonObject result = request("status", {}, &error);
    if (result.value("version").toInt() == 2) return result;
    // getState must remain schema-valid even while the isolated broker is still
    // starting or unavailable. Security-sensitive commands still fail closed and
    // attempt broker initialization before executing.
    return {
        {"version", 2},
        {"initialized", false},
        {"processHardened", false},
        {"allMemoryLocked", false},
        {"entries", 0},
        {"persistentEntries", 0},
        {"antiRollbackValues", 0},
        {"purposes", QJsonObject{}}
    };
}

QJsonObject VaultBrokerClient::antiRollbackGet(const QString& name, QString* error) const {
    std::lock_guard guard(mutex_);
    return request("antiRollbackGet", {{"name", name}}, error);
}

bool VaultBrokerClient::antiRollbackAdvance(const QString& name, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, QString* error) {
    std::lock_guard guard(mutex_);
    return request("antiRollbackAdvance", {{"name", name}, {"expectedSequence", QString::number(expectedSequence)}, {"expectedCommitHash", expectedCommitHash}, {"nextSequence", QString::number(nextSequence)}, {"nextCommitHash", nextCommitHash}}, error).value("advanced").toBool();
}

QJsonObject VaultBrokerClient::initializeRatchetSession(const QString& label, const QByteArray& masterKey, const QByteArray& sessionTag, const QString& role, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetSessionInitialize", {{"label", label.left(96)}, {"masterKey", base64Url(masterKey)}, {"sessionTag", base64Url(sessionTag)}, {"role", role}}, error);
}

QJsonObject VaultBrokerClient::ratchetSessionStatus(const QString& label, QString* error) const {
    std::lock_guard guard(mutex_);
    return request("ratchetSessionStatus", {{"label", label.left(96)}}, error);
}

QJsonObject VaultBrokerClient::prepareRatchetSend(const QString& label, const QByteArray& sharedSecret, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetSendPrepare", {{"label", label.left(96)}, {"sharedSecret", sharedSecret.isEmpty() ? QString() : base64Url(sharedSecret)}}, error);
}

QJsonObject VaultBrokerClient::commitRatchetSend(const QString& transactionId, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetSendCommit", {{"transactionId", transactionId.left(64)}}, error);
}

bool VaultBrokerClient::abortRatchetSend(const QString& transactionId, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetSendAbort", {{"transactionId", transactionId.left(64)}}, error).value("aborted").toBool();
}


QJsonObject VaultBrokerClient::prepareRatchetReceive(const QString& label, std::uint64_t epoch, std::uint64_t counter, const QByteArray& sharedSecret, const QString& consumePrekeyHandle, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetReceivePrepare", {{"label", label.left(96)}, {"epoch", QString::number(epoch)}, {"counter", QString::number(counter)}, {"sharedSecret", sharedSecret.isEmpty() ? QString() : base64Url(sharedSecret)}, {"consumePrekeyHandle", consumePrekeyHandle}}, error);
}

QJsonObject VaultBrokerClient::commitRatchetReceive(const QString& transactionId, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetReceiveCommit", {{"transactionId", transactionId.left(64)}}, error);
}

bool VaultBrokerClient::abortRatchetReceive(const QString& transactionId, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetReceiveAbort", {{"transactionId", transactionId.left(64)}}, error).value("aborted").toBool();
}

QJsonObject VaultBrokerClient::generateRatchetPrekey(const QString& label, bool oneTime, qint64 expiresAt, QString* error) {
    std::lock_guard guard(mutex_);
    return request("ratchetGeneratePrekey", {{"label", label.left(96)}, {"oneTime", oneTime}, {"expiresAt", QString::number(expiresAt)}}, error);
}

QByteArray VaultBrokerClient::ratchetDecapsulate(const QString& handle, const QByteArray& ciphertext, bool destroyAfterUse, QString* error) {
    std::lock_guard guard(mutex_);
    const QJsonObject result = request("ratchetDecapsulate", {{"handle", handle}, {"ciphertext", base64Url(ciphertext)}, {"destroyAfterUse", destroyAfterUse}}, error);
    return decodeBase64Url(result.value("sharedSecret").toString());
}


void VaultBrokerClient::stop() {
#ifdef _WIN32
    if (rawPipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(rawPipe_);
        rawPipe_ = INVALID_HANDLE_VALUE;
    }
#endif
    initialized_ = false;
    vaultInitialized_ = false;
    sequence_ = 0;
    if (socket_) {
        if (socket_->state() == QLocalSocket::ConnectedState) {
            socket_->disconnectFromServer();
            if (socket_->state() != QLocalSocket::UnconnectedState) socket_->waitForDisconnected(250);
        }
        socket_->abort();
        if (socket_ != &directSocket_) delete socket_;
        socket_ = nullptr;
    }
    directSocket_.abort();
    listener_.close();
    if (!socketName_.isEmpty()) QLocalServer::removeServer(socketName_);
    if (process_.state() != QProcess::NotRunning && !process_.waitForFinished(1500)) {
        process_.terminate();
        if (!process_.waitForFinished(1500)) {
            process_.kill();
            process_.waitForFinished(1500);
        }
    }
    if (!launchToken_.isEmpty()) OPENSSL_cleanse(launchToken_.data(), static_cast<std::size_t>(launchToken_.size()));
    if (!sessionKey_.isEmpty()) OPENSSL_cleanse(sessionKey_.data(), static_cast<std::size_t>(sessionKey_.size()));
    launchToken_.clear();
    sessionKey_.clear();
    socketName_.clear();
}
