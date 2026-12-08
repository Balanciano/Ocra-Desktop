#include "DeviceIdentity.hpp"
#include "SandboxPaths.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <algorithm>

#ifdef Q_OS_WIN
#include <windows.h>
#include <wincrypt.h>
#endif

namespace {
QString configDirectory() {
    return SandboxPaths::configDirectory();
}

bool writeJsonAtomically(const QString& path, const QJsonDocument& document, QString* error) {
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
    if (file.write(document.toJson(QJsonDocument::Indented)) < 0 || !file.commit()) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
#ifndef Q_OS_WIN
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#endif
    return true;
}
}

const char* DeviceIdentity::algorithmName() {
#ifdef OQS_SIG_alg_ml_dsa_65
    return OQS_SIG_alg_ml_dsa_65;
#elif defined(OQS_SIG_alg_dilithium_3)
    return OQS_SIG_alg_dilithium_3;
#else
    return "ML-DSA-65";
#endif
}

QString DeviceIdentity::identityPath() {
    return QDir(configDirectory()).filePath("device-identity.json");
}

QString DeviceIdentity::trustPath() {
    return QDir(configDirectory()).filePath("trusted-peers.json");
}

QByteArray DeviceIdentity::sha256(const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) {
        return {};
    }
    const bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(context, value.constData(), static_cast<size_t>(value.size())) == 1 &&
                    EVP_DigestFinal_ex(context, reinterpret_cast<unsigned char*>(output.data()), &length) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) {
        return {};
    }
    output.resize(static_cast<int>(length));
    return output;
}

QString DeviceIdentity::normalizedFingerprint(const QString& value) {
    QString normalized = value.trimmed().toLower();
    normalized.remove('-');
    return normalized.size() == 64 && std::all_of(normalized.cbegin(), normalized.cend(), [](QChar character) {
        return character.isDigit() || (character >= QLatin1Char('a') && character <= QLatin1Char('f'));
    }) ? normalized : QString();
}

QByteArray DeviceIdentity::protectLocalSecret(const QByteArray& value, QString* error) {
#ifdef Q_OS_WIN
    if (value.isEmpty()) {
        return {};
    }
    QByteArray entropy = sha256(QByteArray("GooglePQShare DPAPI device identity v1"));
    DATA_BLOB input{static_cast<DWORD>(value.size()), reinterpret_cast<BYTE*>(const_cast<char*>(value.constData()))};
    DATA_BLOB optionalEntropy{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"Ocra device identity", &optionalEntropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        if (error) {
            *error = QString("Windows DPAPI protection failed with error %1").arg(GetLastError());
        }
        return {};
    }
    QByteArray protectedValue(reinterpret_cast<const char*>(output.pbData), static_cast<int>(output.cbData));
    LocalFree(output.pbData);
    return protectedValue;
#else
    Q_UNUSED(error);
    return value;
#endif
}

QByteArray DeviceIdentity::unprotectLocalSecret(const QByteArray& value, QString* error) {
#ifdef Q_OS_WIN
    if (value.isEmpty()) {
        return {};
    }
    QByteArray entropy = sha256(QByteArray("GooglePQShare DPAPI device identity v1"));
    DATA_BLOB input{static_cast<DWORD>(value.size()), reinterpret_cast<BYTE*>(const_cast<char*>(value.constData()))};
    DATA_BLOB optionalEntropy{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, &optionalEntropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        if (error) {
            *error = QString("Windows DPAPI unprotection failed with error %1").arg(GetLastError());
        }
        return {};
    }
    QByteArray plainValue(reinterpret_cast<const char*>(output.pbData), static_cast<int>(output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return plainValue;
#else
    Q_UNUSED(error);
    return value;
#endif
}

DeviceIdentity::DeviceIdentity() {
    signature_ = OQS_SIG_new(algorithmName());
    if (signature_) {
        loadOrCreate();
    }
}

DeviceIdentity::~DeviceIdentity() {
    if (!secretKey_.isEmpty()) {
        OPENSSL_cleanse(secretKey_.data(), static_cast<size_t>(secretKey_.size()));
    }
    if (signature_) {
        OQS_SIG_free(signature_);
    }
}

bool DeviceIdentity::isValid() const {
    std::lock_guard lock(mutex_);
    return signature_ && publicKey_.size() == static_cast<int>(signature_->length_public_key) && secretKey_.size() == static_cast<int>(signature_->length_secret_key) && fingerprint_.size() == 64;
}

QString DeviceIdentity::algorithm() const {
    return QString::fromLatin1(algorithmName());
}

QByteArray DeviceIdentity::publicKey() const {
    std::lock_guard lock(mutex_);
    return publicKey_;
}

QString DeviceIdentity::fingerprint() const {
    std::lock_guard lock(mutex_);
    return fingerprint_;
}

bool DeviceIdentity::loadOrCreate(QString* error) {
    std::lock_guard lock(mutex_);
    if (!signature_) {
        if (error) {
            *error = "ML-DSA-65 is unavailable in this liboqs build";
        }
        return false;
    }
    QFile file(identityPath());
    if (file.open(QIODevice::ReadOnly)) {
        const QJsonDocument document = QJsonDocument::fromJson(file.readAll());
        if (document.isObject()) {
            const QJsonObject object = document.object();
            const QByteArray publicKey = QByteArray::fromBase64(object.value("publicKey").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
            const QByteArray protectedSecret = QByteArray::fromBase64(object.value("secretKeyProtected").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
            const QByteArray legacySecret = QByteArray::fromBase64(object.value("secretKey").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
            QString protectionError;
            const QByteArray secretKey = !protectedSecret.isEmpty() ? unprotectLocalSecret(protectedSecret, &protectionError) : legacySecret;
            if (!protectedSecret.isEmpty() && (secretKey.isEmpty() || publicKey.size() != static_cast<int>(signature_->length_public_key) || secretKey.size() != static_cast<int>(signature_->length_secret_key))) {
                if (error) {
                    *error = protectionError.isEmpty() ? "The protected device identity is corrupted or belongs to another Windows user" : protectionError;
                }
                return false;
            }
            if (publicKey.size() == static_cast<int>(signature_->length_public_key) && secretKey.size() == static_cast<int>(signature_->length_secret_key)) {
                publicKey_ = publicKey;
                secretKey_ = secretKey;
                fingerprint_ = QString::fromLatin1(sha256(publicKey_).toHex());
#ifdef Q_OS_WIN
                if (protectedSecret.isEmpty() && !legacySecret.isEmpty()) {
                    saveIdentity(nullptr);
                }
#endif
                return fingerprint_.size() == 64;
            }
            if (!protectionError.isEmpty() && error) {
                *error = protectionError;
            }
        }
    }
    publicKey_.resize(static_cast<int>(signature_->length_public_key));
    secretKey_.resize(static_cast<int>(signature_->length_secret_key));
    if (OQS_SIG_keypair(signature_, reinterpret_cast<std::uint8_t*>(publicKey_.data()), reinterpret_cast<std::uint8_t*>(secretKey_.data())) != OQS_SUCCESS) {
        publicKey_.clear();
        secretKey_.clear();
        if (error) {
            *error = "Unable to generate an ML-DSA device identity";
        }
        return false;
    }
    fingerprint_ = QString::fromLatin1(sha256(publicKey_).toHex());
    return saveIdentity(error);
}

bool DeviceIdentity::saveIdentity(QString* error) const {
    QJsonObject object;
    object.insert("version", 1);
    object.insert("algorithm", QString::fromLatin1(algorithmName()));
    object.insert("publicKey", QString::fromLatin1(publicKey_.toBase64()));
#ifdef Q_OS_WIN
    QString protectionError;
    const QByteArray protectedSecret = protectLocalSecret(secretKey_, &protectionError);
    if (protectedSecret.isEmpty()) {
        if (error) {
            *error = protectionError.isEmpty() ? "Unable to protect the device identity with Windows DPAPI" : protectionError;
        }
        return false;
    }
    object.insert("secretKeyProtected", QString::fromLatin1(protectedSecret.toBase64()));
    object.insert("protection", "Windows-DPAPI-current-user");
#else
    object.insert("secretKey", QString::fromLatin1(secretKey_.toBase64()));
    object.insert("protection", "owner-permissions");
#endif
    object.insert("fingerprint", fingerprint_);
    return writeJsonAtomically(identityPath(), QJsonDocument(object), error);
}

QByteArray DeviceIdentity::sign(const QByteArray& message, QString* error) const {
    std::lock_guard lock(mutex_);
    if (!signature_ || secretKey_.isEmpty() || message.isEmpty() || message.size() > 1024 * 1024) {
        if (error) {
            *error = "The device identity is unavailable or the signed message is invalid";
        }
        return {};
    }
    QByteArray signature(static_cast<int>(signature_->length_signature), '\0');
    size_t length = 0;
    if (OQS_SIG_sign(signature_, reinterpret_cast<std::uint8_t*>(signature.data()), &length, reinterpret_cast<const std::uint8_t*>(message.constData()), static_cast<size_t>(message.size()), reinterpret_cast<const std::uint8_t*>(secretKey_.constData())) != OQS_SUCCESS) {
        if (error) {
            *error = "ML-DSA signing failed";
        }
        return {};
    }
    signature.resize(static_cast<int>(length));
    return signature;
}

bool DeviceIdentity::verify(const QByteArray& publicKey, const QByteArray& message, const QByteArray& signature, QString* error) const {
    std::lock_guard lock(mutex_);
    if (!signature_ || publicKey.size() != static_cast<int>(signature_->length_public_key) || signature.isEmpty() || signature.size() > static_cast<int>(signature_->length_signature) || message.isEmpty()) {
        if (error) {
            *error = "The peer device-identity proof is malformed";
        }
        return false;
    }
    const bool valid = OQS_SIG_verify(signature_, reinterpret_cast<const std::uint8_t*>(message.constData()), static_cast<size_t>(message.size()), reinterpret_cast<const std::uint8_t*>(signature.constData()), static_cast<size_t>(signature.size()), reinterpret_cast<const std::uint8_t*>(publicKey.constData())) == OQS_SUCCESS;
    if (!valid && error) {
        *error = "The peer ML-DSA identity signature did not verify";
    }
    return valid;
}

QJsonArray DeviceIdentity::loadTrustArray() const {
    QFile file(trustPath());
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll());
    return document.isArray() ? document.array() : QJsonArray();
}

bool DeviceIdentity::saveTrustArray(const QJsonArray& array, QString* error) const {
    return writeJsonAtomically(trustPath(), QJsonDocument(array), error);
}

bool DeviceIdentity::isTrusted(const QString& fingerprint, const QByteArray& publicKey) const {
    const QString normalized = normalizedFingerprint(fingerprint);
    if (normalized.isEmpty() || QString::fromLatin1(sha256(publicKey).toHex()) != normalized) {
        return false;
    }
    const QJsonArray entries = loadTrustArray();
    for (const QJsonValue& value : entries) {
        const QJsonObject object = value.toObject();
        if (normalizedFingerprint(object.value("fingerprint").toString()) == normalized && QByteArray::fromBase64(object.value("publicKey").toString().toLatin1()) == publicKey) {
            return true;
        }
    }
    return false;
}

bool DeviceIdentity::trustPeer(const QString& fingerprint, const QByteArray& publicKey, const QString& localLabel, QString* error) {
    const QString normalized = normalizedFingerprint(fingerprint);
    if (normalized.isEmpty() || QString::fromLatin1(sha256(publicKey).toHex()) != normalized || publicKey.size() != static_cast<int>(signature_->length_public_key)) {
        if (error) {
            *error = "The peer identity cannot be trusted because its fingerprint is invalid";
        }
        return false;
    }
    QJsonArray entries = loadTrustArray();
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QJsonArray updated;
    bool replaced = false;
    for (const QJsonValue& value : entries) {
        QJsonObject object = value.toObject();
        if (normalizedFingerprint(object.value("fingerprint").toString()) == normalized) {
            const QString firstSeen = object.value("firstSeen").toString(now);
            object = QJsonObject{{"fingerprint", normalized}, {"publicKey", QString::fromLatin1(publicKey.toBase64())}, {"label", localLabel.trimmed().left(64)}, {"firstSeen", firstSeen}, {"lastSeen", now}};
            updated.append(object);
            replaced = true;
        } else if (updated.size() < 255) {
            updated.append(object);
        }
    }
    if (!replaced) {
        updated.append(QJsonObject{{"fingerprint", normalized}, {"publicKey", QString::fromLatin1(publicKey.toBase64())}, {"label", localLabel.trimmed().left(64)}, {"firstSeen", now}, {"lastSeen", now}});
    }
    return saveTrustArray(updated, error);
}

bool DeviceIdentity::removeTrustedPeer(const QString& fingerprint, QString* error) {
    const QString normalized = normalizedFingerprint(fingerprint);
    if (normalized.isEmpty()) {
        if (error) {
            *error = "Invalid trusted-peer fingerprint";
        }
        return false;
    }
    const QJsonArray entries = loadTrustArray();
    QJsonArray updated;
    for (const QJsonValue& value : entries) {
        if (normalizedFingerprint(value.toObject().value("fingerprint").toString()) != normalized) {
            updated.append(value);
        }
    }
    return saveTrustArray(updated, error);
}

QJsonArray DeviceIdentity::trustedPeers() const {
    QJsonArray sanitized;
    const QJsonArray entries = loadTrustArray();
    for (const QJsonValue& value : entries) {
        const QJsonObject object = value.toObject();
        const QString fingerprint = normalizedFingerprint(object.value("fingerprint").toString());
        if (!fingerprint.isEmpty()) {
            sanitized.append(QJsonObject{{"fingerprint", fingerprint}, {"label", object.value("label").toString().left(64)}, {"firstSeen", object.value("firstSeen").toString()}, {"lastSeen", object.value("lastSeen").toString()}});
        }
    }
    return sanitized;
}

QJsonObject DeviceIdentity::exportRecoveryState() const {
    std::lock_guard lock(mutex_);
    if (!signature_ || publicKey_.size() != static_cast<int>(signature_->length_public_key) || secretKey_.size() != static_cast<int>(signature_->length_secret_key)) {
        return {};
    }
    QByteArray secretBase64 = secretKey_.toBase64();
    QJsonObject state{
        {"version", 1},
        {"algorithm", QString::fromLatin1(algorithmName())},
        {"publicKey", QString::fromLatin1(publicKey_.toBase64())},
        {"secretKey", QString::fromLatin1(secretBase64)},
        {"fingerprint", fingerprint_},
        {"trustedPeers", loadTrustArray()}
    };
    if (!secretBase64.isEmpty()) {
        OPENSSL_cleanse(secretBase64.data(), static_cast<size_t>(secretBase64.size()));
    }
    return state;
}

bool DeviceIdentity::decodeRecoveryState(const QJsonObject& state, QByteArray* candidatePublic, QByteArray* candidateSecret, QString* candidateFingerprint, QJsonArray* sanitizedTrust, QString* error) const {
    if (!signature_ || !candidatePublic || !candidateSecret || !candidateFingerprint || !sanitizedTrust) {
        if (error) *error = "ML-DSA-65 is unavailable";
        return false;
    }
    *candidatePublic = QByteArray::fromBase64(state.value("publicKey").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    *candidateSecret = QByteArray::fromBase64(state.value("secretKey").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    *candidateFingerprint = normalizedFingerprint(state.value("fingerprint").toString());
    if (state.value("version").toInt() != 1 || candidatePublic->size() != static_cast<int>(signature_->length_public_key) || candidateSecret->size() != static_cast<int>(signature_->length_secret_key) || candidateFingerprint->isEmpty() || QString::fromLatin1(sha256(*candidatePublic).toHex()) != *candidateFingerprint) {
        if (!candidateSecret->isEmpty()) OPENSSL_cleanse(candidateSecret->data(), static_cast<size_t>(candidateSecret->size()));
        if (error) *error = "The recovery device identity is malformed";
        return false;
    }
    const QByteArray challenge = sha256(QByteArray("GooglePQShare recovery identity validation v1") + *candidatePublic);
    QByteArray proof(static_cast<int>(signature_->length_signature), '\0');
    size_t proofLength = 0;
    const bool signedOk = OQS_SIG_sign(signature_, reinterpret_cast<std::uint8_t*>(proof.data()), &proofLength, reinterpret_cast<const std::uint8_t*>(challenge.constData()), static_cast<size_t>(challenge.size()), reinterpret_cast<const std::uint8_t*>(candidateSecret->constData())) == OQS_SUCCESS;
    proof.resize(signedOk ? static_cast<int>(proofLength) : 0);
    const bool verified = signedOk && OQS_SIG_verify(signature_, reinterpret_cast<const std::uint8_t*>(challenge.constData()), static_cast<size_t>(challenge.size()), reinterpret_cast<const std::uint8_t*>(proof.constData()), static_cast<size_t>(proof.size()), reinterpret_cast<const std::uint8_t*>(candidatePublic->constData())) == OQS_SUCCESS;
    if (!proof.isEmpty()) OPENSSL_cleanse(proof.data(), static_cast<size_t>(proof.size()));
    if (!verified) {
        OPENSSL_cleanse(candidateSecret->data(), static_cast<size_t>(candidateSecret->size()));
        if (error) *error = "The recovery ML-DSA public and private keys do not match";
        return false;
    }
    const QJsonArray sourceTrust = state.value("trustedPeers").toArray();
    if (sourceTrust.size() > 256) {
        OPENSSL_cleanse(candidateSecret->data(), static_cast<size_t>(candidateSecret->size()));
        if (error) *error = "The recovery trusted-device list is too large";
        return false;
    }
    *sanitizedTrust = QJsonArray();
    for (const QJsonValue& value : sourceTrust) {
        const QJsonObject object = value.toObject();
        const QString fingerprint = normalizedFingerprint(object.value("fingerprint").toString());
        const QByteArray publicKey = QByteArray::fromBase64(object.value("publicKey").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (fingerprint.isEmpty() || publicKey.size() != static_cast<int>(signature_->length_public_key) || QString::fromLatin1(sha256(publicKey).toHex()) != fingerprint) {
            OPENSSL_cleanse(candidateSecret->data(), static_cast<size_t>(candidateSecret->size()));
            if (error) *error = "A trusted-device record in the recovery kit is invalid";
            return false;
        }
        bool duplicate = false;
        for (const QJsonValue& existing : *sanitizedTrust) {
            if (existing.toObject().value("fingerprint").toString() == fingerprint) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            sanitizedTrust->append(QJsonObject{
                {"fingerprint", fingerprint},
                {"publicKey", QString::fromLatin1(publicKey.toBase64())},
                {"label", object.value("label").toString().trimmed().left(64)},
                {"firstSeen", object.value("firstSeen").toString().left(64)},
                {"lastSeen", object.value("lastSeen").toString().left(64)}
            });
        }
    }
    return true;
}

QJsonObject DeviceIdentity::validateRecoveryState(const QJsonObject& state, QString* error) const {
    std::lock_guard lock(mutex_);
    QByteArray candidatePublic;
    QByteArray candidateSecret;
    QString candidateFingerprint;
    QJsonArray sanitizedTrust;
    const bool valid = decodeRecoveryState(state, &candidatePublic, &candidateSecret, &candidateFingerprint, &sanitizedTrust, error);
    if (!candidateSecret.isEmpty()) OPENSSL_cleanse(candidateSecret.data(), static_cast<size_t>(candidateSecret.size()));
    if (!valid) return {};
    return {
        {"available", true},
        {"algorithm", QString::fromLatin1(algorithmName())},
        {"fingerprint", candidateFingerprint},
        {"publicKey", QString::fromLatin1(candidatePublic.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))}
    };
}

bool DeviceIdentity::restoreRecoveryState(const QJsonObject& state, QString* error) {
    std::lock_guard lock(mutex_);
    QByteArray candidatePublic;
    QByteArray candidateSecret;
    QString candidateFingerprint;
    QJsonArray sanitizedTrust;
    if (!decodeRecoveryState(state, &candidatePublic, &candidateSecret, &candidateFingerprint, &sanitizedTrust, error)) return false;
    const QByteArray previousPublic = publicKey_;
    QByteArray previousSecret = secretKey_;
    const QString previousFingerprint = fingerprint_;
    const QJsonArray previousTrust = loadTrustArray();
    publicKey_ = candidatePublic;
    secretKey_ = candidateSecret;
    fingerprint_ = candidateFingerprint;
    QString saveError;
    if (!saveIdentity(&saveError) || !saveTrustArray(sanitizedTrust, &saveError)) {
        publicKey_ = previousPublic;
        if (!secretKey_.isEmpty()) OPENSSL_cleanse(secretKey_.data(), static_cast<size_t>(secretKey_.size()));
        secretKey_ = previousSecret;
        fingerprint_ = previousFingerprint;
        saveIdentity(nullptr);
        saveTrustArray(previousTrust, nullptr);
        if (error) *error = "The recovery identity could not be stored: " + saveError;
        return false;
    }
    if (!previousSecret.isEmpty()) OPENSSL_cleanse(previousSecret.data(), static_cast<size_t>(previousSecret.size()));
    return true;
}

bool DeviceIdentity::regenerate(QString* error) {
    {
        std::lock_guard lock(mutex_);
        if (!signature_) {
            if (error) {
                *error = "ML-DSA-65 is unavailable";
            }
            return false;
        }
        if (!secretKey_.isEmpty()) {
            OPENSSL_cleanse(secretKey_.data(), static_cast<size_t>(secretKey_.size()));
        }
        publicKey_.resize(static_cast<int>(signature_->length_public_key));
        secretKey_.resize(static_cast<int>(signature_->length_secret_key));
        if (OQS_SIG_keypair(signature_, reinterpret_cast<std::uint8_t*>(publicKey_.data()), reinterpret_cast<std::uint8_t*>(secretKey_.data())) != OQS_SUCCESS) {
            publicKey_.clear();
            secretKey_.clear();
            fingerprint_.clear();
            if (error) {
                *error = "Unable to regenerate the ML-DSA device identity";
            }
            return false;
        }
        fingerprint_ = QString::fromLatin1(sha256(publicKey_).toHex());
        if (!saveIdentity(error)) {
            return false;
        }
    }
    return true;
}
