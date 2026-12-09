#include "SecureKeyVault.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStringList>
#include <QVariant>
#include <QtGlobal>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

namespace {
constexpr int MaximumEntries = 4096;
constexpr int MaximumSecretBytes = 65536;
constexpr int MasterBytes = 32;
constexpr int NonceBytes = 12;
constexpr int TagBytes = 16;

QByteArray base64UrlDecode(const QString& value) {
    const QByteArray encoded = value.toLatin1();
    QByteArray decoded = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (decoded.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encoded) {
        SecureMemory::cleanse(decoded.data(), static_cast<std::size_t>(decoded.size()));
        return {};
    }
    return decoded;
}

QString base64UrlEncode(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

bool atomicWrite(const QString& path, const QByteArray& value, QString* error) {
    const QString directory = QFileInfo(path).absolutePath();
    if (!QDir().mkpath(directory)) {
        if (error) *error = QStringLiteral("Unable to create the vault directory: %1").arg(directory);
        return false;
    }
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error) *error = QStringLiteral("Unable to open the atomic vault file %1: %2").arg(path, file.errorString());
        return false;
    }
    if (file.write(value) != value.size()) {
        if (error) *error = QStringLiteral("Unable to write the complete atomic vault file %1: %2").arg(path, file.errorString());
        file.cancelWriting();
        return false;
    }
    if (!file.commit()) {
        if (error) *error = QStringLiteral("Unable to commit the atomic vault file %1: %2").arg(path, file.errorString());
        return false;
    }
#ifndef _WIN32
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
    return true;
}
}

SecureKeyVault::SecureKeyVault(QString storagePath)
    : storagePath_(std::move(storagePath)), masterPath_(storagePath_ + ".master") {
    processHardened_ = SecureMemory::hardenProcess();
}

SecureKeyVault::~SecureKeyVault() {
    lock();
}

bool SecureKeyVault::validPurpose(const QString& value) {
    static const QStringList allowed{
        "group-content", "group-routing", "mailbox-capability", "nostr-private", "dht-private",
        "offline-delivery", "recovery-secret", "onion-credential", "kem-private", "transfer-key", "state-anti-rollback", "transparency-blinding", "ratchet-state", "ratchet-prekey", "ratchet-one-time-prekey", "derived", "generic"
    };
    return allowed.contains(value);
}

bool SecureKeyVault::validHandle(const QString& value) {
    if (!value.startsWith("gpqvault:v1:") || value.size() != 76) return false;
    return std::all_of(value.cbegin() + 12, value.cend(), [](QChar character) {
        return character.isDigit() || (character >= QLatin1Char('a') && character <= QLatin1Char('f'));
    });
}

QByteArray SecureKeyVault::randomBytes(int size, QString* error) {
    if (size <= 0 || size > MaximumSecretBytes) {
        if (error) *error = "The requested random value size is invalid";
        return {};
    }
    QByteArray output(size, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(output.data()), size) != 1) {
        SecureMemory::cleanse(output.data(), static_cast<std::size_t>(output.size()));
        if (error) *error = "The operating-system random generator failed";
        return {};
    }
    return output;
}

bool SecureKeyVault::randomFill(SecureMemory& output, std::size_t size, QString* error) {
    if (size == 0 || size > MaximumSecretBytes || !output.allocate(size)) {
        if (error) *error = "The guarded random-value allocation failed";
        return false;
    }
    if (RAND_bytes(output.data(), static_cast<int>(size)) != 1) {
        output.release();
        if (error) *error = "The operating-system random generator failed";
        return false;
    }
    return true;
}

QString SecureKeyVault::randomHandle(QString* error) {
    QByteArray value = randomBytes(32, error);
    if (value.isEmpty()) return {};
    const QString handle = "gpqvault:v1:" + QString::fromLatin1(value.toHex());
    SecureMemory::cleanse(value.data(), static_cast<std::size_t>(value.size()));
    return handle;
}

bool SecureKeyVault::hkdfSha256(const std::uint8_t* secret, std::size_t secretSize, const QByteArray& context, std::uint8_t* output, std::size_t outputBytes, QString* error) {
    if (!secret || secretSize == 0 || secretSize > MaximumSecretBytes || !output || outputBytes == 0 || outputBytes > MaximumSecretBytes || context.size() > 16384) {
        if (error) *error = "The secure derivation parameters are invalid";
        return false;
    }
    EVP_KDF* algorithm = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX* contextObject = algorithm ? EVP_KDF_CTX_new(algorithm) : nullptr;
    char digest[] = "SHA256";
    QByteArray salt("GooglePQShare/SecureKeyVault/HKDF/v1");
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest, 0),
        OSSL_PARAM_construct_octet_string("key", const_cast<std::uint8_t*>(secret), secretSize),
        OSSL_PARAM_construct_octet_string("salt", salt.data(), static_cast<std::size_t>(salt.size())),
        OSSL_PARAM_construct_octet_string("info", const_cast<char*>(context.constData()), static_cast<std::size_t>(context.size())),
        OSSL_PARAM_construct_end()
    };
    const bool ok = contextObject && EVP_KDF_derive(contextObject, output, outputBytes, parameters) == 1;
    EVP_KDF_CTX_free(contextObject);
    EVP_KDF_free(algorithm);
    if (!ok) {
        SecureMemory::cleanse(output, outputBytes);
        if (error) *error = "HKDF-SHA-256 failed";
        return false;
    }
    return true;
}

bool SecureKeyVault::aesSeal(const std::uint8_t* key, std::size_t keySize, const std::uint8_t* plaintext, std::size_t plaintextSize, const QByteArray& aad, QByteArray* nonce, QByteArray* ciphertext, QByteArray* tag, QString* error) {
    if (!key || keySize != 32 || (!plaintext && plaintextSize != 0) || plaintextSize > 32U * 1024U * 1024U || aad.size() > 64 * 1024 || !nonce || !ciphertext || !tag) {
        if (error) *error = "The vault encryption parameters are invalid";
        return false;
    }
    *nonce = randomBytes(NonceBytes, error);
    if (nonce->size() != NonceBytes) return false;
    ciphertext->resize(static_cast<int>(plaintextSize));
    tag->resize(TagBytes);
    EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
    int length = 0;
    int written = 0;
    bool ok = context &&
        EVP_EncryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, nonce->size(), nullptr) == 1 &&
        EVP_EncryptInit_ex(context, nullptr, nullptr, key, reinterpret_cast<const unsigned char*>(nonce->constData())) == 1;
    if (ok && !aad.isEmpty()) ok = EVP_EncryptUpdate(context, nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1;
    if (ok && plaintextSize != 0) {
        ok = EVP_EncryptUpdate(context, reinterpret_cast<unsigned char*>(ciphertext->data()), &length, plaintext, static_cast<int>(plaintextSize)) == 1;
        written = length;
    }
    if (ok) ok = EVP_EncryptFinal_ex(context, reinterpret_cast<unsigned char*>(ciphertext->data()) + written, &length) == 1;
    written += length;
    if (ok) ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, TagBytes, tag->data()) == 1;
    EVP_CIPHER_CTX_free(context);
    if (!ok) {
        SecureMemory::cleanse(nonce->data(), static_cast<std::size_t>(nonce->size()));
        SecureMemory::cleanse(ciphertext->data(), static_cast<std::size_t>(ciphertext->size()));
        SecureMemory::cleanse(tag->data(), static_cast<std::size_t>(tag->size()));
        nonce->clear();
        ciphertext->clear();
        tag->clear();
        if (error) *error = "AES-256-GCM encryption failed";
        return false;
    }
    ciphertext->resize(written);
    return true;
}

QByteArray SecureKeyVault::aesOpen(const std::uint8_t* key, std::size_t keySize, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error) {
    if (!key || keySize != 32 || nonce.size() != NonceBytes || tag.size() != TagBytes || ciphertext.size() > 32 * 1024 * 1024 || aad.size() > 64 * 1024) {
        if (error) *error = "The vault decryption parameters are invalid";
        return {};
    }
    QByteArray plaintext(ciphertext.size(), '\0');
    EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
    int length = 0;
    int written = 0;
    bool ok = context &&
        EVP_DecryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, nonce.size(), nullptr) == 1 &&
        EVP_DecryptInit_ex(context, nullptr, nullptr, key, reinterpret_cast<const unsigned char*>(nonce.constData())) == 1;
    if (ok && !aad.isEmpty()) ok = EVP_DecryptUpdate(context, nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1;
    if (ok && !ciphertext.isEmpty()) {
        ok = EVP_DecryptUpdate(context, reinterpret_cast<unsigned char*>(plaintext.data()), &length, reinterpret_cast<const unsigned char*>(ciphertext.constData()), ciphertext.size()) == 1;
        written = length;
    }
    if (ok) ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, tag.size(), const_cast<char*>(tag.constData())) == 1;
    if (ok) ok = EVP_DecryptFinal_ex(context, reinterpret_cast<unsigned char*>(plaintext.data()) + written, &length) == 1;
    written += length;
    EVP_CIPHER_CTX_free(context);
    if (!ok) {
        SecureMemory::cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        if (error) *error = "The vault ciphertext failed authentication";
        return {};
    }
    plaintext.resize(written);
    return plaintext;
}

bool SecureKeyVault::aesOpenSecure(const std::uint8_t* key, std::size_t keySize, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, SecureMemory* plaintext, QString* error) {
    if (!key || keySize != 32 || nonce.size() != NonceBytes || tag.size() != TagBytes || ciphertext.isEmpty() || ciphertext.size() > MaximumSecretBytes || aad.size() > 64 * 1024 || !plaintext || !plaintext->allocate(static_cast<std::size_t>(ciphertext.size()))) {
        if (error) *error = "The protected vault entry parameters are invalid";
        return false;
    }
    EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
    int length = 0;
    int written = 0;
    bool ok = context &&
        EVP_DecryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, nonce.size(), nullptr) == 1 &&
        EVP_DecryptInit_ex(context, nullptr, nullptr, key, reinterpret_cast<const unsigned char*>(nonce.constData())) == 1;
    if (ok && !aad.isEmpty()) ok = EVP_DecryptUpdate(context, nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1;
    if (ok) {
        ok = EVP_DecryptUpdate(context, plaintext->data(), &length, reinterpret_cast<const unsigned char*>(ciphertext.constData()), ciphertext.size()) == 1;
        written = length;
    }
    if (ok) ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, tag.size(), const_cast<char*>(tag.constData())) == 1;
    if (ok) ok = EVP_DecryptFinal_ex(context, plaintext->data() + written, &length) == 1;
    written += length;
    EVP_CIPHER_CTX_free(context);
    if (!ok || written != ciphertext.size()) {
        plaintext->release();
        if (error) *error = "The protected vault entry failed authentication";
        return false;
    }
    return true;
}

QByteArray SecureKeyVault::protectMaster(const QByteArray& master, QString* error) {
#ifdef _WIN32
    DATA_BLOB input{static_cast<DWORD>(master.size()), reinterpret_cast<BYTE*>(const_cast<char*>(master.constData()))};
    QByteArray entropy("GooglePQShare/SecureKeyVault/DPAPI/v1");
    DATA_BLOB optionalEntropy{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"Ocra secure key vault", &optionalEntropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        if (error) *error = QString("Windows DPAPI failed with error %1").arg(GetLastError());
        return {};
    }
    QByteArray protectedValue(reinterpret_cast<const char*>(output.pbData), static_cast<int>(output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return protectedValue;
#else
    Q_UNUSED(master);
    if (error) *error = "Windows DPAPI is unavailable";
    return {};
#endif
}

QByteArray SecureKeyVault::unprotectMaster(const QByteArray& protectedMaster, QString* error) {
#ifdef _WIN32
    DATA_BLOB input{static_cast<DWORD>(protectedMaster.size()), reinterpret_cast<BYTE*>(const_cast<char*>(protectedMaster.constData()))};
    QByteArray entropy("GooglePQShare/SecureKeyVault/DPAPI/v1");
    DATA_BLOB optionalEntropy{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, &optionalEntropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        if (error) *error = QString("Windows DPAPI failed with error %1").arg(GetLastError());
        return {};
    }
    QByteArray plain(reinterpret_cast<const char*>(output.pbData), static_cast<int>(output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return plain;
#else
    Q_UNUSED(protectedMaster);
    if (error) *error = "Windows DPAPI is unavailable";
    return {};
#endif
}

QByteArray SecureKeyVault::linuxSecretLookup(QString* error) {
#ifdef _WIN32
    Q_UNUSED(error);
    return {};
#else
    QProcess process;
    process.setProgram("secret-tool");
    process.setArguments({"lookup", "application", "Ocra", "account", "secure-vault-master-v1"});
    process.start();
    if (!process.waitForStarted(3000) || !process.waitForFinished(10000) || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        if (error) *error = "Linux Secret Service is unavailable or locked; install and unlock secret-tool/libsecret";
        return {};
    }
    QByteArray encoded = process.readAllStandardOutput().trimmed();
    QByteArray secret = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    SecureMemory::cleanse(encoded.data(), static_cast<std::size_t>(encoded.size()));
    if (secret.size() != MasterBytes) {
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        if (error) *error = "The Linux Secret Service vault key is invalid";
        return {};
    }
    return secret;
#endif
}

bool SecureKeyVault::linuxSecretStore(const QByteArray& secret, QString* error) {
#ifdef _WIN32
    Q_UNUSED(secret);
    Q_UNUSED(error);
    return false;
#else
    QProcess process;
    process.setProgram("secret-tool");
    process.setArguments({"store", "--label=Ocra secure key vault", "application", "Ocra", "account", "secure-vault-master-v1"});
    process.start();
    if (!process.waitForStarted(3000)) {
        if (error) *error = "Linux Secret Service could not be started";
        return false;
    }
    QByteArray encoded = secret.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    process.write(encoded);
    process.closeWriteChannel();
    SecureMemory::cleanse(encoded.data(), static_cast<std::size_t>(encoded.size()));
    if (!process.waitForFinished(10000) || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        if (error) *error = "Linux Secret Service refused the secure vault key";
        return false;
    }
    return true;
#endif
}

bool SecureKeyVault::linuxSecretClear() {
#ifdef _WIN32
    return false;
#else
    QProcess process;
    process.setProgram("secret-tool");
    process.setArguments({"clear", "application", "Ocra", "account", "secure-vault-master-v1"});
    process.start();
    return process.waitForStarted(3000) && process.waitForFinished(10000) && process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0;
#endif
}

bool SecureKeyVault::ensureMaster(QString* error) {
    if (!master_.empty()) return true;
    if (storagePath_ == ":memory:") return randomFill(master_, MasterBytes, error);
#ifdef _WIN32
    const QFileInfo masterInfo(masterPath_);
    if (masterInfo.exists()) {
        if (!masterInfo.isFile()) {
            if (error) *error = QStringLiteral("The protected vault master path is not a file: %1").arg(masterPath_);
            return false;
        }
        QFile file(masterPath_);
        if (!file.open(QIODevice::ReadOnly)) {
            if (error) *error = QStringLiteral("The protected vault master exists but cannot be read: %1").arg(file.errorString());
            return false;
        }
        QByteArray protectedMaster = file.readAll();
        file.close();
        if (protectedMaster.isEmpty()) {
            if (error) *error = "The protected vault master file is empty";
            return false;
        }
        QByteArray master = unprotectMaster(protectedMaster, error);
        SecureMemory::cleanse(protectedMaster.data(), static_cast<std::size_t>(protectedMaster.size()));
        if (master.size() != MasterBytes || !master_.allocate(MasterBytes)) {
            SecureMemory::cleanse(master.data(), static_cast<std::size_t>(master.size()));
            if (error && error->isEmpty()) *error = "The locked vault master allocation failed";
            return false;
        }
        std::memcpy(master_.data(), master.constData(), MasterBytes);
        SecureMemory::cleanse(master.data(), static_cast<std::size_t>(master.size()));
        return true;
    }
    if (QFileInfo::exists(storagePath_)) {
        if (error) *error = QStringLiteral("The secure vault exists but its protected master is missing: %1").arg(masterPath_);
        return false;
    }
    SecureMemory generated;
    if (!randomFill(generated, MasterBytes, error)) return false;
    const QByteArray masterView = QByteArray::fromRawData(reinterpret_cast<const char*>(generated.data()), MasterBytes);
    QByteArray protectedMaster = protectMaster(masterView, error);
    if (protectedMaster.isEmpty() || !atomicWrite(masterPath_, protectedMaster, error)) {
        SecureMemory::cleanse(protectedMaster.data(), static_cast<std::size_t>(protectedMaster.size()));
        return false;
    }
    SecureMemory::cleanse(protectedMaster.data(), static_cast<std::size_t>(protectedMaster.size()));
    master_ = std::move(generated);
    return true;
#else
    QByteArray existing = linuxSecretLookup(nullptr);
    if (!existing.isEmpty()) {
        if (existing.size() != MasterBytes || !master_.allocate(MasterBytes)) {
            SecureMemory::cleanse(existing.data(), static_cast<std::size_t>(existing.size()));
            if (error) *error = "The locked vault master allocation failed";
            return false;
        }
        std::memcpy(master_.data(), existing.constData(), MasterBytes);
        SecureMemory::cleanse(existing.data(), static_cast<std::size_t>(existing.size()));
        return true;
    }
    SecureMemory generated;
    if (!randomFill(generated, MasterBytes, error)) return false;
    const QByteArray masterView = QByteArray::fromRawData(reinterpret_cast<const char*>(generated.data()), MasterBytes);
    if (!linuxSecretStore(masterView, error)) return false;
    master_ = std::move(generated);
    return true;
#endif
}

bool SecureKeyVault::initialize(QString* error) {
    std::lock_guard lock(mutex_);
    if (initialized_) return true;
    if (!ensureMaster(error) || !load(error)) return false;
    initialized_ = true;
    return true;
}

bool SecureKeyVault::insert(QString handle, const QString& purpose, const QString& label, const std::uint8_t* secret, std::size_t secretSize, bool persistent, qint64 expiresAt, std::uint64_t maxUses, QString* error) {
    if (!secret || secretSize == 0 || secretSize > MaximumSecretBytes) {
        if (error) *error = "The secure vault entry is invalid";
        return false;
    }
    SecureMemory guarded;
    if (!guarded.allocate(secretSize)) {
        if (error) *error = "The guarded secret allocation failed";
        return false;
    }
    std::memcpy(guarded.data(), secret, secretSize);
    return insertSecure(std::move(handle), purpose, label, std::move(guarded), persistent, expiresAt, maxUses, error);
}

bool SecureKeyVault::insertSecure(QString handle, const QString& purpose, const QString& label, SecureMemory&& secret, bool persistent, qint64 expiresAt, std::uint64_t maxUses, QString* error) {
    if (!validHandle(handle) || !validPurpose(purpose) || secret.empty() || !secret.locked() || secret.size() > MaximumSecretBytes || label.size() > 128 || entries_.contains(handle.toStdString())) {
        if (error) *error = "The secure vault entry is invalid";
        return false;
    }
    if (entries_.size() >= MaximumEntries) {
        if (error) *error = "The secure vault is full";
        return false;
    }
    auto entry = std::make_unique<Entry>();
    entry->handle = std::move(handle);
    entry->purpose = purpose;
    entry->label = label;
    entry->createdAt = QDateTime::currentMSecsSinceEpoch();
    entry->expiresAt = expiresAt;
    entry->maxUses = maxUses;
    entry->persistent = persistent;
    entry->secret = std::move(secret);
    const std::string key = entry->handle.toStdString();
    entries_.emplace(key, std::move(entry));
    if (persistent && !save(error)) {
        entries_.erase(key);
        return false;
    }
    return true;
}

QString SecureKeyVault::generate(const QString& purpose, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard lock(mutex_);
    if (!initialized_ && (!ensureMaster(error) || !load(error))) return {};
    initialized_ = true;
    SecureMemory secret;
    if (!randomFill(secret, static_cast<std::size_t>(bytes), error)) return {};
    QString handle;
    do { handle = randomHandle(error); } while (!handle.isEmpty() && entries_.contains(handle.toStdString()));
    return !handle.isEmpty() && insertSecure(handle, purpose, label, std::move(secret), persistent, expiresAt, maxUses, error) ? handle : QString();
}

QString SecureKeyVault::migrateLegacy(const QString& purpose, QByteArray& secret, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard lock(mutex_);
    if (!initialized_ && (!ensureMaster(error) || !load(error))) return {};
    initialized_ = true;
    QString handle;
    do { handle = randomHandle(error); } while (!handle.isEmpty() && entries_.contains(handle.toStdString()));
    const bool ok = !handle.isEmpty() && insert(handle, purpose, label, reinterpret_cast<const std::uint8_t*>(secret.constData()), static_cast<std::size_t>(secret.size()), persistent, expiresAt, maxUses, error);
    SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
    secret.clear();
    return ok ? handle : QString();
}

SecureKeyVault::Entry* SecureKeyVault::usableEntry(const QString& handle, QString* error) {
    auto iterator = entries_.find(handle.toStdString());
    if (iterator == entries_.end()) {
        if (error) *error = "The secure key handle does not exist";
        return nullptr;
    }
    Entry* entry = iterator->second.get();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if ((entry->expiresAt > 0 && entry->expiresAt <= now) || (entry->maxUses > 0 && entry->uses >= entry->maxUses)) {
        entries_.erase(iterator);
        save(nullptr);
        if (error) *error = "The secure key handle expired or exhausted its use limit";
        return nullptr;
    }
    return entry;
}

const SecureKeyVault::Entry* SecureKeyVault::findEntry(const QString& handle) const {
    const auto iterator = entries_.find(handle.toStdString());
    return iterator == entries_.end() ? nullptr : iterator->second.get();
}

bool SecureKeyVault::incrementUse(Entry& entry, QString* error) {
    if (entry.uses == std::numeric_limits<std::uint64_t>::max()) {
        if (error) *error = "The secure key use counter overflowed";
        return false;
    }
    ++entry.uses;
    return !entry.persistent || save(error);
}

QString SecureKeyVault::derive(const QString& parentHandle, const QString& purpose, const QByteArray& context, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* parent = usableEntry(parentHandle, error);
    if (!parent || bytes <= 0 || bytes > MaximumSecretBytes) return {};
    SecureMemory derived;
    if (!derived.allocate(static_cast<std::size_t>(bytes)) || !hkdfSha256(parent->secret.data(), parent->secret.size(), context, derived.data(), derived.size(), error) || !incrementUse(*parent, error)) return {};
    // These long-lived routes are deterministic and their handles are reused by mailbox jobs.
    const bool routeLabel = label.startsWith("group-shared:") || label.startsWith("group-mailbox:") ||
        label.startsWith("nostr-author:") || label.startsWith("dht-author:");
    if (persistent && expiresAt == 0 && maxUses == 0 && routeLabel && (purpose == "nostr-private" || purpose == "dht-private")) {
        for (const auto& [key, entry] : entries_) {
            Q_UNUSED(key);
            if (entry->persistent && entry->expiresAt == 0 && entry->maxUses == 0 && entry->purpose == purpose &&
                entry->label == label && entry->secret.size() == derived.size() &&
                CRYPTO_memcmp(entry->secret.data(), derived.data(), derived.size()) == 0) return entry->handle;
        }
    }
    QString handle;
    do { handle = randomHandle(error); } while (!handle.isEmpty() && entries_.contains(handle.toStdString()));
    return !handle.isEmpty() && insertSecure(handle, purpose, label, std::move(derived), persistent, expiresAt, maxUses, error) ? handle : QString();
}

QJsonObject SecureKeyVault::seal(const QString& handle, const QByteArray& plaintext, const QByteArray& aad, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry) return {};
    SecureMemory key;
    const QByteArray context = QByteArray("GooglePQShare/SecureKeyVault/AEAD/v1\0", static_cast<int>(sizeof("GooglePQShare/SecureKeyVault/AEAD/v1\0") - 1)) + aad;
    if (!key.allocate(32) || !hkdfSha256(entry->secret.data(), entry->secret.size(), context, key.data(), key.size(), error)) return {};
    QByteArray nonce;
    QByteArray ciphertext;
    QByteArray tag;
    const bool ok = aesSeal(key.data(), key.size(), reinterpret_cast<const std::uint8_t*>(plaintext.constData()), static_cast<std::size_t>(plaintext.size()), aad, &nonce, &ciphertext, &tag, error) && incrementUse(*entry, error);
    if (!ok) {
        SecureMemory::cleanse(nonce.data(), static_cast<std::size_t>(nonce.size()));
        SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
        SecureMemory::cleanse(tag.data(), static_cast<std::size_t>(tag.size()));
        return {};
    }
    QJsonObject result{{"version", 1}, {"suite", "AES-256-GCM"}, {"nonce", base64UrlEncode(nonce)}, {"ciphertext", base64UrlEncode(ciphertext)}, {"tag", base64UrlEncode(tag)}};
    SecureMemory::cleanse(nonce.data(), static_cast<std::size_t>(nonce.size()));
    SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
    SecureMemory::cleanse(tag.data(), static_cast<std::size_t>(tag.size()));
    return result;
}

QJsonObject SecureKeyVault::wrap(const QString& handle, const QByteArray& wrappingKey, const QByteArray& aad, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry || wrappingKey.size() != 32 || aad.size() > 64 * 1024) {
        if (error && error->isEmpty()) *error = "The secure wrapping parameters are invalid";
        return {};
    }
    SecureMemory key;
    const QByteArray context = QByteArray("GooglePQShare/SecureKeyVault/WrappedExport/v1\0", static_cast<int>(sizeof("GooglePQShare/SecureKeyVault/WrappedExport/v1\0") - 1)) + aad;
    if (!key.allocate(32) || !hkdfSha256(reinterpret_cast<const std::uint8_t*>(wrappingKey.constData()), static_cast<std::size_t>(wrappingKey.size()), context, key.data(), key.size(), error)) return {};
    QByteArray nonce;
    QByteArray ciphertext;
    QByteArray tag;
    const bool ok = aesSeal(key.data(), key.size(), entry->secret.data(), entry->secret.size(), aad, &nonce, &ciphertext, &tag, error) && incrementUse(*entry, error);
    if (!ok) {
        SecureMemory::cleanse(nonce.data(), static_cast<std::size_t>(nonce.size()));
        SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
        SecureMemory::cleanse(tag.data(), static_cast<std::size_t>(tag.size()));
        return {};
    }
    QJsonObject result{{"version", 1}, {"suite", "AES-256-GCM-HKDF-SHA256"}, {"nonce", base64UrlEncode(nonce)}, {"ciphertext", base64UrlEncode(ciphertext)}, {"tag", base64UrlEncode(tag)}};
    SecureMemory::cleanse(nonce.data(), static_cast<std::size_t>(nonce.size()));
    SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
    SecureMemory::cleanse(tag.data(), static_cast<std::size_t>(tag.size()));
    return result;
}

QString SecureKeyVault::importWrapped(const QString& purpose, const QByteArray& wrappingKey, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error) {
    std::lock_guard lock(mutex_);
    if (!initialized_ && (!ensureMaster(error) || !load(error))) return {};
    initialized_ = true;
    if (!validPurpose(purpose) || wrappingKey.size() != 32 || nonce.size() != NonceBytes || ciphertext.isEmpty() || ciphertext.size() > MaximumSecretBytes || tag.size() != TagBytes || aad.size() > 64 * 1024) {
        if (error) *error = "The wrapped secure-key package is invalid";
        return {};
    }
    SecureMemory key;
    const QByteArray context = QByteArray("GooglePQShare/SecureKeyVault/WrappedExport/v1\0", static_cast<int>(sizeof("GooglePQShare/SecureKeyVault/WrappedExport/v1\0") - 1)) + aad;
    if (!key.allocate(32) || !hkdfSha256(reinterpret_cast<const std::uint8_t*>(wrappingKey.constData()), static_cast<std::size_t>(wrappingKey.size()), context, key.data(), key.size(), error)) return {};
    SecureMemory secret;
    if (!aesOpenSecure(key.data(), key.size(), nonce, ciphertext, tag, aad, &secret, error)) return {};
    QString handle;
    do { handle = randomHandle(error); } while (!handle.isEmpty() && entries_.contains(handle.toStdString()));
    return !handle.isEmpty() && insertSecure(handle, purpose, label, std::move(secret), persistent, expiresAt, maxUses, error) ? handle : QString();
}

QByteArray SecureKeyVault::open(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry) return {};
    SecureMemory key;
    const QByteArray context = QByteArray("GooglePQShare/SecureKeyVault/AEAD/v1\0", static_cast<int>(sizeof("GooglePQShare/SecureKeyVault/AEAD/v1\0") - 1)) + aad;
    if (!key.allocate(32) || !hkdfSha256(entry->secret.data(), entry->secret.size(), context, key.data(), key.size(), error)) return {};
    QByteArray plaintext = aesOpen(key.data(), key.size(), nonce, ciphertext, tag, aad, error);
    if (plaintext.isNull() || !incrementUse(*entry, error)) {
        SecureMemory::cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        return {};
    }
    return plaintext;
}

QByteArray SecureKeyVault::hmacSha256(const QString& handle, const QByteArray& message, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry || message.size() > 32 * 1024 * 1024) return {};
    QByteArray result(EVP_MAX_MD_SIZE, '\0');
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), entry->secret.data(), static_cast<int>(entry->secret.size()), reinterpret_cast<const unsigned char*>(message.constData()), static_cast<std::size_t>(message.size()), reinterpret_cast<unsigned char*>(result.data()), &size) || !incrementUse(*entry, error)) {
        SecureMemory::cleanse(result.data(), static_cast<std::size_t>(result.size()));
        if (error && error->isEmpty()) *error = "HMAC-SHA-256 failed";
        return {};
    }
    result.resize(static_cast<int>(size));
    return result;
}

QByteArray SecureKeyVault::publicDigest(const QString& handle, const QByteArray& domain, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry || domain.size() > 4096) return {};
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    QByteArray digest(EVP_MAX_MD_SIZE, '\0');
    unsigned int size = 0;
    const bool ok = context && EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 && EVP_DigestUpdate(context, domain.constData(), static_cast<std::size_t>(domain.size())) == 1 && EVP_DigestUpdate(context, entry->secret.data(), entry->secret.size()) == 1 && EVP_DigestFinal_ex(context, reinterpret_cast<unsigned char*>(digest.data()), &size) == 1 && incrementUse(*entry, error);
    EVP_MD_CTX_free(context);
    if (!ok) {
        SecureMemory::cleanse(digest.data(), static_cast<std::size_t>(digest.size()));
        if (error && error->isEmpty()) *error = "The public vault digest failed";
        return {};
    }
    digest.resize(static_cast<int>(size));
    return digest;
}

bool SecureKeyVault::inspectSecret(const QString& handle, const std::function<bool(const std::uint8_t*, std::size_t)>& operation, QString* error) const {
    std::lock_guard lock(mutex_);
    const Entry* entry = findEntry(handle);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (!entry || (entry->expiresAt > 0 && now >= entry->expiresAt) || (entry->maxUses > 0 && entry->uses >= entry->maxUses) || !operation) {
        if (error) *error = !entry ? "The secure-key handle is unavailable" : "The secure-key handle is expired or exhausted";
        return false;
    }
    if (!operation(entry->secret.data(), entry->secret.size())) {
        if (error && error->isEmpty()) *error = "The native secure-key inspection failed";
        return false;
    }
    return true;
}

bool SecureKeyVault::useSecret(const QString& handle, const std::function<bool(const std::uint8_t*, std::size_t)>& operation, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry || !operation) return false;
    if (!operation(entry->secret.data(), entry->secret.size())) {
        if (error && error->isEmpty()) *error = "The native secure-key operation failed";
        return false;
    }
    return incrementUse(*entry, error);
}

bool SecureKeyVault::replaceSecret(const QString& handle, QByteArray& secret, QString* error) {
    std::lock_guard lock(mutex_);
    Entry* entry = usableEntry(handle, error);
    if (!entry || secret.isEmpty() || secret.size() > MaximumSecretBytes) {
        if (error && error->isEmpty()) *error = "The replacement secure value is invalid";
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        secret.clear();
        return false;
    }
    SecureMemory replacement;
    if (!replacement.allocate(static_cast<std::size_t>(secret.size()))) {
        if (error) *error = "The replacement secure allocation failed";
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        secret.clear();
        return false;
    }
    std::memcpy(replacement.data(), secret.constData(), static_cast<std::size_t>(secret.size()));
    SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
    secret.clear();
    SecureMemory previous = std::move(entry->secret);
    entry->secret = std::move(replacement);
    entry->uses = 0;
    if (entry->persistent && !save(error)) {
        entry->secret = std::move(previous);
        return false;
    }
    return true;
}

QString SecureKeyVault::commitPersistentState(const QString& purpose, const QString& label, QByteArray& secret, const QString& rollbackName, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, QString* error) {
    return commitPersistentStateAndDestroy(purpose, label, secret, rollbackName, expectedSequence, expectedCommitHash, nextSequence, nextCommitHash, QString(), QString(), error);
}

QString SecureKeyVault::commitPersistentStateAndDestroy(const QString& purpose, const QString& label, QByteArray& secret, const QString& rollbackName, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, const QString& destroyHandle, const QString& expectedDestroyPurpose, QString* error) {
    std::lock_guard lock(mutex_);
    static const QRegularExpression namePattern("^[a-z0-9][a-z0-9-]{0,63}$");
    static const QRegularExpression hashPattern("^[0-9a-f]{64}$");
    if (!initialized_ && (!ensureMaster(error) || !load(error))) {
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        secret.clear();
        return {};
    }
    initialized_ = true;
    if (!validPurpose(purpose) || label.isEmpty() || label.size() > 128 || secret.isEmpty() || secret.size() > MaximumSecretBytes || !namePattern.match(rollbackName).hasMatch() || (expectedSequence > 0 && !hashPattern.match(expectedCommitHash).hasMatch()) || nextSequence != expectedSequence + 1 || !hashPattern.match(nextCommitHash).hasMatch()) {
        if (error) *error = "The transactional secure-state commit is invalid";
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        secret.clear();
        return {};
    }
    const std::string rollbackKey = rollbackName.toStdString();
    const auto rollbackIterator = antiRollback_.find(rollbackKey);
    const bool hadRollback = rollbackIterator != antiRollback_.end();
    const RollbackState currentRollback = hadRollback ? rollbackIterator->second : RollbackState{};
    if (currentRollback.sequence != expectedSequence || currentRollback.commitHash != expectedCommitHash) {
        if (error) *error = "The transactional secure-state commit does not match the protected anti-rollback value";
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        secret.clear();
        return {};
    }
    std::string destroyKey;
    if (!destroyHandle.isEmpty()) {
        if (!validHandle(destroyHandle) || expectedDestroyPurpose.isEmpty()) {
            if (error) *error = "The transactional secure-state consume handle is invalid";
            SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
            secret.clear();
            return {};
        }
        destroyKey = destroyHandle.toStdString();
        const auto destroyIterator = entries_.find(destroyKey);
        if (destroyIterator == entries_.end() || destroyIterator->second->purpose != expectedDestroyPurpose) {
            if (error) *error = "The transactional secure-state consume capability is unavailable or has the wrong purpose";
            SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
            secret.clear();
            return {};
        }
    }
    SecureMemory replacement;
    if (!replacement.allocate(static_cast<std::size_t>(secret.size()))) {
        if (error) *error = "The transactional secure-state allocation failed";
        SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
        secret.clear();
        return {};
    }
    std::memcpy(replacement.data(), secret.constData(), static_cast<std::size_t>(secret.size()));
    SecureMemory::cleanse(secret.data(), static_cast<std::size_t>(secret.size()));
    secret.clear();
    Entry* existing = nullptr;
    for (auto& [key, value] : entries_) {
        Q_UNUSED(key);
        if (value->purpose == purpose && value->label == label) {
            existing = value.get();
            break;
        }
    }
    QString handle;
    SecureMemory previousSecret;
    std::uint64_t previousUses = 0;
    bool previousPersistent = false;
    qint64 previousExpiresAt = 0;
    std::uint64_t previousMaxUses = 0;
    bool inserted = false;
    std::string insertedKey;
    if (existing) {
        handle = existing->handle;
        previousSecret = std::move(existing->secret);
        previousUses = existing->uses;
        previousPersistent = existing->persistent;
        previousExpiresAt = existing->expiresAt;
        previousMaxUses = existing->maxUses;
        existing->secret = std::move(replacement);
        existing->uses = 0;
        existing->persistent = true;
        existing->expiresAt = 0;
        existing->maxUses = 0;
    } else {
        if (entries_.size() >= MaximumEntries) {
            if (error) *error = "The secure vault is full";
            return {};
        }
        do { handle = randomHandle(error); } while (!handle.isEmpty() && entries_.contains(handle.toStdString()));
        if (handle.isEmpty()) return {};
        auto entry = std::make_unique<Entry>();
        entry->handle = handle;
        entry->purpose = purpose;
        entry->label = label;
        entry->createdAt = QDateTime::currentMSecsSinceEpoch();
        entry->persistent = true;
        entry->secret = std::move(replacement);
        insertedKey = handle.toStdString();
        entries_.emplace(insertedKey, std::move(entry));
        inserted = true;
    }
    std::unique_ptr<Entry> consumedEntry;
    if (!destroyHandle.isEmpty()) {
        if (handle == destroyHandle) {
            if (error) *error = "The transactional secure-state commit cannot consume its own state handle";
            if (inserted) entries_.erase(insertedKey);
            else {
                existing->secret = std::move(previousSecret);
                existing->uses = previousUses;
                existing->persistent = previousPersistent;
                existing->expiresAt = previousExpiresAt;
                existing->maxUses = previousMaxUses;
            }
            return {};
        }
        const auto destroyIterator = entries_.find(destroyKey);
        if (destroyIterator == entries_.end()) {
            if (error) *error = "The transactional secure-state consume capability disappeared before commit";
            if (inserted) entries_.erase(insertedKey);
            else {
                existing->secret = std::move(previousSecret);
                existing->uses = previousUses;
                existing->persistent = previousPersistent;
                existing->expiresAt = previousExpiresAt;
                existing->maxUses = previousMaxUses;
            }
            return {};
        }
        consumedEntry = std::move(destroyIterator->second);
        entries_.erase(destroyIterator);
    }
    antiRollback_[rollbackKey] = RollbackState{nextSequence, nextCommitHash};
    if (!save(error)) {
        if (!hadRollback) antiRollback_.erase(rollbackKey);
        else antiRollback_[rollbackKey] = currentRollback;
        if (inserted) entries_.erase(insertedKey);
        else {
            existing->secret = std::move(previousSecret);
            existing->uses = previousUses;
            existing->persistent = previousPersistent;
            existing->expiresAt = previousExpiresAt;
            existing->maxUses = previousMaxUses;
        }
        if (consumedEntry) entries_.emplace(destroyKey, std::move(consumedEntry));
        return {};
    }
    return handle;
}

bool SecureKeyVault::destroy(const QString& handle, QString* error) {
    std::lock_guard lock(mutex_);
    const auto iterator = entries_.find(handle.toStdString());
    if (iterator == entries_.end()) {
        if (error) *error = "The secure key handle does not exist";
        return false;
    }
    const std::string key = iterator->first;
    const bool persistent = iterator->second->persistent;
    std::unique_ptr<Entry> removed = std::move(iterator->second);
    entries_.erase(iterator);
    if (persistent && !save(error)) {
        entries_.emplace(key, std::move(removed));
        return false;
    }
    return true;
}

std::size_t SecureKeyVault::destroyAll() {
    std::lock_guard guard(mutex_);
    const std::size_t count = entries_.size();
    entries_.clear();
    antiRollback_.clear();
    master_.release();
    initialized_ = false;
    if (!storagePath_.isEmpty() && storagePath_ != ":memory:") QFile::remove(storagePath_);
#ifdef _WIN32
    if (!masterPath_.isEmpty()) QFile::remove(masterPath_);
#else
    linuxSecretClear();
#endif
    return count;
}

std::size_t SecureKeyVault::lock() {
    std::lock_guard guard(mutex_);
    const std::size_t count = entries_.size();
    entries_.clear();
    antiRollback_.clear();
    master_.release();
    initialized_ = false;
    return count;
}

std::size_t SecureKeyVault::purgeExpired() {
    std::lock_guard lock(mutex_);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    std::size_t removed = 0;
    bool persistentRemoved = false;
    for (auto iterator = entries_.begin(); iterator != entries_.end();) {
        Entry& entry = *iterator->second;
        if ((entry.expiresAt > 0 && entry.expiresAt <= now) || (entry.maxUses > 0 && entry.uses >= entry.maxUses)) {
            persistentRemoved = persistentRemoved || entry.persistent;
            iterator = entries_.erase(iterator);
            ++removed;
        } else {
            ++iterator;
        }
    }
    if (persistentRemoved) save(nullptr);
    return removed;
}

bool SecureKeyVault::contains(const QString& handle) const {
    std::lock_guard lock(mutex_);
    const Entry* entry = findEntry(handle);
    if (!entry) return false;
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    return !(entry->expiresAt > 0 && entry->expiresAt <= now) && !(entry->maxUses > 0 && entry->uses >= entry->maxUses);
}

QString SecureKeyVault::findHandle(const QString& purpose, const QString& label) const {
    std::lock_guard lock(mutex_);
    if (!validPurpose(purpose) || label.isEmpty() || label.size() > 128) return {};
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (const auto& [key, entry] : entries_) {
        Q_UNUSED(key);
        if (entry->purpose == purpose && entry->label == label && !(entry->expiresAt > 0 && entry->expiresAt <= now) && !(entry->maxUses > 0 && entry->uses >= entry->maxUses)) return entry->handle;
    }
    return {};
}

QJsonObject SecureKeyVault::status() const {
    std::lock_guard lock(mutex_);
    QJsonObject purposes;
    bool allLocked = !master_.empty() && master_.locked();
    int persistent = 0;
    for (const auto& [key, entry] : entries_) {
        Q_UNUSED(key);
        purposes.insert(entry->purpose, purposes.value(entry->purpose).toInt() + 1);
        allLocked = allLocked && entry->secret.locked();
        if (entry->persistent) ++persistent;
    }
    return {{"version", 2}, {"initialized", initialized_}, {"processHardened", processHardened_}, {"allMemoryLocked", allLocked}, {"entries", static_cast<int>(entries_.size())}, {"persistentEntries", persistent}, {"antiRollbackValues", static_cast<int>(antiRollback_.size())}, {"purposes", purposes}};
}

QString SecureKeyVault::purposeOf(const QString& handle) const {
    std::lock_guard lock(mutex_);
    const Entry* entry = findEntry(handle);
    return entry ? entry->purpose : QString();
}

QJsonObject SecureKeyVault::antiRollbackGet(const QString& name, QString* error) const {
    std::lock_guard lock(mutex_);
    static const QRegularExpression pattern("^[a-z0-9][a-z0-9-]{0,63}$");
    if (!initialized_ || !pattern.match(name).hasMatch()) {
        if (error) *error = "The anti-rollback value name is invalid";
        return {};
    }
    const auto iterator = antiRollback_.find(name.toStdString());
    if (iterator == antiRollback_.end()) return {{"name", name}, {"sequence", QStringLiteral("0")}, {"commitHash", QString()}};
    return {{"name", name}, {"sequence", QString::number(iterator->second.sequence)}, {"commitHash", iterator->second.commitHash}};
}

bool SecureKeyVault::antiRollbackAdvance(const QString& name, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, QString* error) {
    std::lock_guard lock(mutex_);
    static const QRegularExpression namePattern("^[a-z0-9][a-z0-9-]{0,63}$");
    static const QRegularExpression hashPattern("^[0-9a-f]{64}$");
    if (!initialized_ || !namePattern.match(name).hasMatch() || (expectedSequence > 0 && !hashPattern.match(expectedCommitHash).hasMatch()) || nextSequence != expectedSequence + 1 || !hashPattern.match(nextCommitHash).hasMatch()) {
        if (error) *error = "The anti-rollback transition is invalid";
        return false;
    }
    const std::string key = name.toStdString();
    const auto iterator = antiRollback_.find(key);
    const RollbackState current = iterator == antiRollback_.end() ? RollbackState{} : iterator->second;
    if (current.sequence != expectedSequence || current.commitHash != expectedCommitHash) {
        if (error) *error = "The anti-rollback transition does not match the protected vault value";
        return false;
    }
    antiRollback_[key] = RollbackState{nextSequence, nextCommitHash};
    if (!save(error)) {
        if (iterator == antiRollback_.end()) antiRollback_.erase(key);
        else antiRollback_[key] = current;
        return false;
    }
    return true;
}

bool SecureKeyVault::load(QString* error) {
    entries_.clear();
    antiRollback_.clear();
    if (storagePath_ == ":memory:") return true;
    QFile file(storagePath_);
    if (!file.exists()) return true;
    if (!file.open(QIODevice::ReadOnly)) {
        if (error) *error = QStringLiteral("The secure vault exists but cannot be read: %1").arg(file.errorString());
        return false;
    }
    const QByteArray serializedVault = file.readAll();
    file.close();
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(serializedVault, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject() || document.object().value("version").toInt() != 1) {
        if (error) *error = "The secure vault file is malformed";
        return false;
    }
    const QJsonObject rollbackEnvelope = document.object().value("antiRollback").toObject();
    if (!rollbackEnvelope.isEmpty()) {
        QByteArray rollbackNonce = base64UrlDecode(rollbackEnvelope.value("nonce").toString());
        QByteArray rollbackCiphertext = base64UrlDecode(rollbackEnvelope.value("ciphertext").toString());
        QByteArray rollbackTag = base64UrlDecode(rollbackEnvelope.value("tag").toString());
        const QByteArray rollbackAad("GooglePQShare/SecureKeyVault/AntiRollback/v1");
        QByteArray rollbackPlain = aesOpen(master_.data(), master_.size(), rollbackNonce, rollbackCiphertext, rollbackTag, rollbackAad, error);
        SecureMemory::cleanse(rollbackNonce.data(), static_cast<std::size_t>(rollbackNonce.size()));
        SecureMemory::cleanse(rollbackCiphertext.data(), static_cast<std::size_t>(rollbackCiphertext.size()));
        SecureMemory::cleanse(rollbackTag.data(), static_cast<std::size_t>(rollbackTag.size()));
        QJsonParseError rollbackParseError;
        const QJsonDocument rollbackDocument = QJsonDocument::fromJson(rollbackPlain, &rollbackParseError);
        SecureMemory::cleanse(rollbackPlain.data(), static_cast<std::size_t>(rollbackPlain.size()));
        if (rollbackParseError.error != QJsonParseError::NoError || !rollbackDocument.isObject() || rollbackDocument.object().size() > 256) {
            if (error && error->isEmpty()) *error = "The protected anti-rollback state is malformed";
            return false;
        }
        static const QRegularExpression namePattern("^[a-z0-9][a-z0-9-]{0,63}$");
        static const QRegularExpression hashPattern("^[0-9a-f]{64}$");
        const QJsonObject rollbackValues = rollbackDocument.object();
        for (auto iterator = rollbackValues.constBegin(); iterator != rollbackValues.constEnd(); ++iterator) {
            const bool objectValue = iterator.value().isObject();
            const QJsonObject value = iterator.value().toObject();
            const QJsonValue sequenceValue = value.value("sequence");
            QString sequenceText;
            bool sequenceOk = false;
            std::uint64_t sequence = 0;
            if (sequenceValue.isString()) {
                sequenceText = sequenceValue.toString();
                sequence = sequenceText.toULongLong(&sequenceOk);
            } else if (sequenceValue.isDouble()) {
                const double numericSequence = sequenceValue.toDouble(-1.0);
                if (numericSequence >= 1.0 && numericSequence <= 9007199254740991.0 && std::floor(numericSequence) == numericSequence) {
                    sequence = static_cast<std::uint64_t>(numericSequence);
                    sequenceText = QString::number(sequence);
                    sequenceOk = true;
                }
            }
            const QString commitHash = value.value("commitHash").toString().toLower();
            if (!objectValue || !namePattern.match(iterator.key()).hasMatch() || !sequenceOk || sequence == 0 || !hashPattern.match(commitHash).hasMatch()) {
                if (error) *error = QStringLiteral("A protected anti-rollback value is invalid (name=%1, object=%2, sequence=%3, commitHashLength=%4)")
                    .arg(iterator.key().left(64))
                    .arg(objectValue ? 1 : 0)
                    .arg(sequenceText.left(32))
                    .arg(commitHash.size());
                antiRollback_.clear();
                return false;
            }
            antiRollback_.emplace(iterator.key().toStdString(), RollbackState{sequence, commitHash});
        }
    }
    const QJsonArray items = document.object().value("entries").toArray();
    if (items.size() > MaximumEntries) {
        if (error) *error = "The secure vault contains too many entries";
        return false;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    bool expiredRemoved = false;
    for (const QJsonValue& value : items) {
        const QJsonObject object = value.toObject();
        const QString handle = object.value("handle").toString();
        const QString purpose = object.value("purpose").toString();
        const QString label = object.value("label").toString();
        const qint64 createdAt = object.value("createdAt").toVariant().toLongLong();
        const qint64 expiresAt = object.value("expiresAt").toVariant().toLongLong();
        const std::uint64_t maxUses = object.value("maxUses").toVariant().toULongLong();
        const std::uint64_t uses = object.value("uses").toVariant().toULongLong();
        if (!validHandle(handle) || entries_.contains(handle.toStdString()) || !validPurpose(purpose) || label.size() > 128 || createdAt <= 0 || createdAt > now + 300000 || expiresAt < 0 || (expiresAt > 0 && expiresAt < createdAt) || (maxUses > 0 && uses > maxUses)) {
            if (error) *error = "A secure vault entry has invalid metadata";
            entries_.clear();
            return false;
        }
        if ((expiresAt > 0 && expiresAt <= now) || (maxUses > 0 && uses >= maxUses)) {
            expiredRemoved = true;
            continue;
        }
        QByteArray nonce = base64UrlDecode(object.value("nonce").toString());
        QByteArray ciphertext = base64UrlDecode(object.value("ciphertext").toString());
        QByteArray tag = base64UrlDecode(object.value("tag").toString());
        QByteArray aad = QByteArray("GooglePQShare/SecureKeyVault/Entry/v1\0", static_cast<int>(sizeof("GooglePQShare/SecureKeyVault/Entry/v1\0") - 1)) + handle.toUtf8() + '\0' + purpose.toUtf8();
        SecureMemory plain;
        const bool opened = aesOpenSecure(master_.data(), master_.size(), nonce, ciphertext, tag, aad, &plain, error);
        SecureMemory::cleanse(nonce.data(), static_cast<std::size_t>(nonce.size()));
        SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
        SecureMemory::cleanse(tag.data(), static_cast<std::size_t>(tag.size()));
        if (!opened) {
            if (error && error->isEmpty()) *error = "A secure vault entry failed authentication";
            entries_.clear();
            return false;
        }
        auto entry = std::make_unique<Entry>();
        entry->handle = handle;
        entry->purpose = purpose;
        entry->label = label;
        entry->createdAt = createdAt;
        entry->expiresAt = expiresAt;
        entry->maxUses = maxUses;
        entry->uses = uses;
        entry->persistent = true;
        entry->secret = std::move(plain);
        entries_.emplace(handle.toStdString(), std::move(entry));
    }
    if (expiredRemoved && !save(error)) {
        entries_.clear();
        return false;
    }
    return true;
}

bool SecureKeyVault::save(QString* error) const {
    if (storagePath_ == ":memory:") return true;
    QJsonArray items;
    for (const auto& [key, entry] : entries_) {
        Q_UNUSED(key);
        if (!entry->persistent) continue;
        QByteArray aad = QByteArray("GooglePQShare/SecureKeyVault/Entry/v1\0", static_cast<int>(sizeof("GooglePQShare/SecureKeyVault/Entry/v1\0") - 1)) + entry->handle.toUtf8() + '\0' + entry->purpose.toUtf8();
        QByteArray nonce;
        QByteArray ciphertext;
        QByteArray tag;
        if (!aesSeal(master_.data(), master_.size(), entry->secret.data(), entry->secret.size(), aad, &nonce, &ciphertext, &tag, error)) return false;
        items.append(QJsonObject{{"handle", entry->handle}, {"purpose", entry->purpose}, {"label", entry->label}, {"createdAt", QString::number(entry->createdAt)}, {"expiresAt", QString::number(entry->expiresAt)}, {"maxUses", QString::number(entry->maxUses)}, {"uses", QString::number(entry->uses)}, {"nonce", base64UrlEncode(nonce)}, {"ciphertext", base64UrlEncode(ciphertext)}, {"tag", base64UrlEncode(tag)}});
        SecureMemory::cleanse(nonce.data(), static_cast<std::size_t>(nonce.size()));
        SecureMemory::cleanse(ciphertext.data(), static_cast<std::size_t>(ciphertext.size()));
        SecureMemory::cleanse(tag.data(), static_cast<std::size_t>(tag.size()));
    }
    QJsonObject rollbackValues;
    for (const auto& [name, value] : antiRollback_) rollbackValues.insert(QString::fromStdString(name), QJsonObject{{"sequence", QString::number(value.sequence)}, {"commitHash", value.commitHash}});
    QByteArray rollbackNonce;
    QByteArray rollbackCiphertext;
    QByteArray rollbackTag;
    QByteArray rollbackPlain = QJsonDocument(rollbackValues).toJson(QJsonDocument::Compact);
    const QByteArray rollbackAad("GooglePQShare/SecureKeyVault/AntiRollback/v1");
    const bool rollbackSealed = aesSeal(master_.data(), master_.size(), reinterpret_cast<const std::uint8_t*>(rollbackPlain.constData()), static_cast<std::size_t>(rollbackPlain.size()), rollbackAad, &rollbackNonce, &rollbackCiphertext, &rollbackTag, error);
    SecureMemory::cleanse(rollbackPlain.data(), static_cast<std::size_t>(rollbackPlain.size()));
    if (!rollbackSealed) {
        SecureMemory::cleanse(rollbackNonce.data(), static_cast<std::size_t>(rollbackNonce.size()));
        SecureMemory::cleanse(rollbackCiphertext.data(), static_cast<std::size_t>(rollbackCiphertext.size()));
        SecureMemory::cleanse(rollbackTag.data(), static_cast<std::size_t>(rollbackTag.size()));
        return false;
    }
    const QJsonObject rollbackEnvelope{{"nonce", base64UrlEncode(rollbackNonce)}, {"ciphertext", base64UrlEncode(rollbackCiphertext)}, {"tag", base64UrlEncode(rollbackTag)}};
    SecureMemory::cleanse(rollbackNonce.data(), static_cast<std::size_t>(rollbackNonce.size()));
    SecureMemory::cleanse(rollbackCiphertext.data(), static_cast<std::size_t>(rollbackCiphertext.size()));
    SecureMemory::cleanse(rollbackTag.data(), static_cast<std::size_t>(rollbackTag.size()));
    return atomicWrite(storagePath_, QJsonDocument(QJsonObject{{"version", 1}, {"entries", items}, {"antiRollback", rollbackEnvelope}}).toJson(QJsonDocument::Compact), error);
}
