#include "PostCompromiseRatchet.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <algorithm>
#include <limits>

PostCompromiseRatchet::~PostCompromiseRatchet() {
    std::lock_guard lock(mutex_);
    cleanse(sendChain_);
    cleanse(receiveChain_);
    cleanse(sessionTag_);
    for (auto& [id, key] : skipped_) {
        Q_UNUSED(id);
        cleanse(key);
    }
    skipped_.clear();
}

void PostCompromiseRatchet::cleanse(QByteArray& value) {
    if (!value.isEmpty()) OPENSSL_cleanse(value.data(), static_cast<std::size_t>(value.size()));
    value.clear();
}

QByteArray PostCompromiseRatchet::hmacSha256(const QByteArray& key, const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(value.constData()), static_cast<std::size_t>(value.size()), reinterpret_cast<unsigned char*>(output.data()), &length)) return {};
    output.resize(static_cast<int>(length));
    return output;
}

QByteArray PostCompromiseRatchet::hkdfSha256(const QByteArray& key, const QByteArray& salt, const QByteArray& info, int bytes) {
    if (key.isEmpty() || bytes <= 0 || bytes > 4096) return {};
    QByteArray output(bytes, '\0');
    EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!context) return {};
    size_t outputLength = static_cast<size_t>(bytes);
    const bool ok = EVP_PKEY_derive_init(context) == 1 &&
                    EVP_PKEY_CTX_set_hkdf_mode(context, EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND) == 1 &&
                    EVP_PKEY_CTX_set_hkdf_md(context, EVP_sha256()) == 1 &&
                    EVP_PKEY_CTX_set1_hkdf_salt(context, reinterpret_cast<const unsigned char*>(salt.constData()), salt.size()) == 1 &&
                    EVP_PKEY_CTX_set1_hkdf_key(context, reinterpret_cast<const unsigned char*>(key.constData()), key.size()) == 1 &&
                    EVP_PKEY_CTX_add1_hkdf_info(context, reinterpret_cast<const unsigned char*>(info.constData()), info.size()) == 1 &&
                    EVP_PKEY_derive(context, reinterpret_cast<unsigned char*>(output.data()), &outputLength) == 1 &&
                    outputLength == static_cast<size_t>(bytes);
    EVP_PKEY_CTX_free(context);
    if (!ok) cleanse(output);
    return output;
}

QByteArray PostCompromiseRatchet::sha256(const QByteArray& value) {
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

QByteArray PostCompromiseRatchet::u64be(std::uint64_t value) {
    QByteArray output(8, '\0');
    for (int index = 7; index >= 0; --index) {
        output[index] = static_cast<char>(value & 0xffU);
        value >>= 8U;
    }
    return output;
}

QString PostCompromiseRatchet::base64Url(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QByteArray PostCompromiseRatchet::decodeBase64Url(const QString& value, int expectedBytes) {
    QByteArray decoded = QByteArray::fromBase64(value.toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (decoded.size() != expectedBytes || decoded.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != value.toLatin1()) {
        cleanse(decoded);
        return {};
    }
    return decoded;
}

QByteArray PostCompromiseRatchet::messageKey(const QByteArray& chain, std::uint64_t epoch, std::uint64_t counter) {
    return hmacSha256(chain, QByteArray("GooglePQShare/AsyncRatchet/MessageKey/v1\0") + u64be(epoch) + u64be(counter));
}

QByteArray PostCompromiseRatchet::nextChainKey(const QByteArray& chain, std::uint64_t epoch, std::uint64_t counter) {
    return hmacSha256(chain, QByteArray("GooglePQShare/AsyncRatchet/ChainKey/v1\0") + u64be(epoch) + u64be(counter));
}

QByteArray PostCompromiseRatchet::mixKem(const QByteArray& chain, const QByteArray& sharedSecret, std::uint64_t epoch) {
    return hkdfSha256(chain + sharedSecret, sha256(QByteArray("GooglePQShare/AsyncRatchet/KemSalt/v1\0") + u64be(epoch)), QByteArray("GooglePQShare/AsyncRatchet/KemMix/v1\0"), 32);
}

bool PostCompromiseRatchet::initialize(const QByteArray& masterKey, const QByteArray& sessionTag, Role role, QString* error) {
    std::lock_guard lock(mutex_);
    if (masterKey.size() != 32 || sessionTag.size() != 32) {
        if (error) *error = "The asynchronous ratchet initialization material is invalid";
        return false;
    }
    const QByteArray salt = sha256(QByteArray("GooglePQShare/AsyncRatchet/InitialSalt/v1\0") + sessionTag);
    const QByteArray hostToJoin = hkdfSha256(masterKey, salt, QByteArray("GooglePQShare/AsyncRatchet/HostToJoin/v1\0"), 32);
    const QByteArray joinToHost = hkdfSha256(masterKey, salt, QByteArray("GooglePQShare/AsyncRatchet/JoinToHost/v1\0"), 32);
    if (hostToJoin.size() != 32 || joinToHost.size() != 32) {
        if (error) *error = "The asynchronous ratchet chain derivation failed";
        return false;
    }
    cleanse(sendChain_);
    cleanse(receiveChain_);
    cleanse(sessionTag_);
    for (auto& [id, key] : skipped_) {
        Q_UNUSED(id);
        cleanse(key);
    }
    skipped_.clear();
    role_ = role;
    sendChain_ = role == Role::Host ? hostToJoin : joinToHost;
    receiveChain_ = role == Role::Host ? joinToHost : hostToJoin;
    sessionTag_ = sessionTag;
    sendCounter_ = 0;
    receiveCounter_ = 0;
    sendEpoch_ = 0;
    receiveEpoch_ = 0;
    lastKemSendCounter_ = 0;
    resetRequired_ = false;
    resetReason_.clear();
    initialized_ = true;
    return true;
}

PostCompromiseRatchet::MessageKey PostCompromiseRatchet::nextSendKey() {
    std::lock_guard lock(mutex_);
    MessageKey result;
    if (!initialized_ || resetRequired_) {
        result.error = resetRequired_ ? resetReason_ : "The asynchronous ratchet is not initialized";
        return result;
    }
    if (sendCounter_ == std::numeric_limits<std::uint64_t>::max()) {
        setReset("The sending ratchet counter overflowed");
        result.error = resetReason_;
        return result;
    }
    const std::uint64_t counter = sendCounter_ + 1;
    QByteArray key = messageKey(sendChain_, sendEpoch_, counter);
    QByteArray next = nextChainKey(sendChain_, sendEpoch_, counter);
    if (key.size() != 32 || next.size() != 32) {
        cleanse(key);
        cleanse(next);
        setReset("The sending ratchet could not derive the next message key");
        result.error = resetReason_;
        return result;
    }
    cleanse(sendChain_);
    sendChain_ = next;
    sendCounter_ = counter;
    result.ok = true;
    result.key = key;
    result.counter = counter;
    result.epoch = sendEpoch_;
    return result;
}

bool PostCompromiseRatchet::storeSkippedUntil(std::uint64_t counter, QString* error) {
    if (counter <= receiveCounter_ + 1) return true;
    const std::uint64_t gap = counter - receiveCounter_ - 1;
    if (gap > MaximumSkippedKeys || skipped_.size() + gap > MaximumSkippedKeys) {
        setReset(QString("The peer message gap exceeded the bounded %1-key recovery window").arg(MaximumSkippedKeys));
        if (error) *error = resetReason_;
        return false;
    }
    for (std::uint64_t value = receiveCounter_ + 1; value < counter; ++value) {
        QByteArray key = messageKey(receiveChain_, receiveEpoch_, value);
        QByteArray next = nextChainKey(receiveChain_, receiveEpoch_, value);
        if (key.size() != 32 || next.size() != 32) {
            cleanse(key);
            cleanse(next);
            setReset("The receiving ratchet could not derive a skipped message key");
            if (error) *error = resetReason_;
            return false;
        }
        skipped_.emplace(SkippedId{receiveEpoch_, value}, key);
        cleanse(receiveChain_);
        receiveChain_ = next;
        receiveCounter_ = value;
    }
    return true;
}

PostCompromiseRatchet::MessageKey PostCompromiseRatchet::receiveCurrentEpoch(std::uint64_t counter) {
    MessageKey result;
    if (counter <= receiveCounter_) {
        const auto iterator = skipped_.find(SkippedId{receiveEpoch_, counter});
        if (iterator == skipped_.end()) {
            result.error = "The encrypted frame was replayed or its message key was already consumed";
            return result;
        }
        result.ok = true;
        result.key = iterator->second;
        result.counter = counter;
        result.epoch = receiveEpoch_;
        result.skipped = true;
        cleanse(iterator->second);
        skipped_.erase(iterator);
        return result;
    }
    if (!storeSkippedUntil(counter, &result.error)) return result;
    QByteArray key = messageKey(receiveChain_, receiveEpoch_, counter);
    QByteArray next = nextChainKey(receiveChain_, receiveEpoch_, counter);
    if (key.size() != 32 || next.size() != 32) {
        cleanse(key);
        cleanse(next);
        setReset("The receiving ratchet could not derive the message key");
        result.error = resetReason_;
        return result;
    }
    cleanse(receiveChain_);
    receiveChain_ = next;
    receiveCounter_ = counter;
    result.ok = true;
    result.key = key;
    result.counter = counter;
    result.epoch = receiveEpoch_;
    return result;
}

PostCompromiseRatchet::MessageKey PostCompromiseRatchet::receiveKey(std::uint64_t epoch, std::uint64_t counter) {
    std::lock_guard lock(mutex_);
    MessageKey result;
    if (!initialized_ || resetRequired_) {
        result.error = resetRequired_ ? resetReason_ : "The asynchronous ratchet is not initialized";
        return result;
    }
    if (epoch == receiveEpoch_) return receiveCurrentEpoch(counter);
    if (epoch < receiveEpoch_) {
        const auto iterator = skipped_.find(SkippedId{epoch, counter});
        if (iterator == skipped_.end()) {
            result.error = "The encrypted frame belongs to an expired ratchet epoch";
            return result;
        }
        result.ok = true;
        result.key = iterator->second;
        result.counter = counter;
        result.epoch = epoch;
        result.skipped = true;
        cleanse(iterator->second);
        skipped_.erase(iterator);
        return result;
    }
    result.error = "The encrypted frame requires an authenticated ML-KEM ratchet update";
    return result;
}

PostCompromiseRatchet::MessageKey PostCompromiseRatchet::receiveKeyAfterKem(std::uint64_t epoch, std::uint64_t counter, const QByteArray& sharedSecret) {
    std::lock_guard lock(mutex_);
    MessageKey result;
    if (!initialized_ || resetRequired_ || sharedSecret.size() != 32 || epoch != receiveEpoch_ + 1 || counter <= receiveCounter_) {
        result.error = resetRequired_ ? resetReason_ : "The ML-KEM ratchet transition is invalid";
        return result;
    }
    if (!storeSkippedUntil(counter, &result.error)) return result;
    QByteArray mixed = mixKem(receiveChain_, sharedSecret, epoch);
    if (mixed.size() != 32) {
        setReset("The receiving ML-KEM ratchet transition failed");
        result.error = resetReason_;
        return result;
    }
    cleanse(receiveChain_);
    receiveChain_ = mixed;
    receiveEpoch_ = epoch;
    QByteArray key = messageKey(receiveChain_, receiveEpoch_, counter);
    QByteArray next = nextChainKey(receiveChain_, receiveEpoch_, counter);
    if (key.size() != 32 || next.size() != 32) {
        cleanse(key);
        cleanse(next);
        setReset("The post-KEM receiving chain could not derive a message key");
        result.error = resetReason_;
        return result;
    }
    cleanse(receiveChain_);
    receiveChain_ = next;
    receiveCounter_ = counter;
    result.ok = true;
    result.key = key;
    result.counter = counter;
    result.epoch = receiveEpoch_;
    return result;
}

bool PostCompromiseRatchet::applySendKem(const QByteArray& sharedSecret, QString* error) {
    std::lock_guard lock(mutex_);
    if (!initialized_ || resetRequired_ || sharedSecret.size() != 32 || sendEpoch_ == std::numeric_limits<std::uint64_t>::max()) {
        if (error) *error = resetRequired_ ? resetReason_ : "The sending ML-KEM ratchet transition is invalid";
        return false;
    }
    const std::uint64_t nextEpoch = sendEpoch_ + 1;
    QByteArray mixed = mixKem(sendChain_, sharedSecret, nextEpoch);
    if (mixed.size() != 32) {
        setReset("The sending ML-KEM ratchet transition failed");
        if (error) *error = resetReason_;
        return false;
    }
    cleanse(sendChain_);
    sendChain_ = mixed;
    sendEpoch_ = nextEpoch;
    lastKemSendCounter_ = sendCounter_;
    return true;
}

bool PostCompromiseRatchet::kemDue() const {
    std::lock_guard lock(mutex_);
    return initialized_ && !resetRequired_ && sendCounter_ - lastKemSendCounter_ >= KemIntervalMessages;
}

QByteArray PostCompromiseRatchet::transientSnapshot(QString* error) const {
    QString commitHash;
    return checkpoint(1, QString(), &commitHash, error);
}

bool PostCompromiseRatchet::restoreTransient(const QByteArray& snapshot, QString* error) {
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(snapshot, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error) *error = "The transient ratchet snapshot is malformed";
        return false;
    }
    const QString commitHash = document.object().value("commitHash").toString().toLower();
    if (commitHash.size() != 64) {
        if (error) *error = "The transient ratchet snapshot is missing its commit hash";
        return false;
    }
    return restore(snapshot, 1, commitHash, nullptr, error);
}

QByteArray PostCompromiseRatchet::canonicalCheckpointBytes(const QJsonObject& object) {
    QJsonObject copy = object;
    copy.remove("commitHash");
    return QJsonDocument(copy).toJson(QJsonDocument::Compact);
}

QByteArray PostCompromiseRatchet::checkpoint(std::uint64_t sequence, const QString& previousCommitHash, QString* commitHash, QString* error) const {
    std::lock_guard lock(mutex_);
    if (!initialized_ || sequence == 0 || (sequence > 1 && previousCommitHash.size() != 64)) {
        if (error) *error = "The ratchet checkpoint sequence is invalid";
        return {};
    }
    QJsonArray skipped;
    for (const auto& [id, key] : skipped_) skipped.append(QJsonObject{{"epoch", QString::number(id.epoch)}, {"counter", QString::number(id.counter)}, {"key", base64Url(key)}});
    QJsonObject object{
        {"version", 1},
        {"suite", "GPQ-AsyncRatchet/1+ML-KEM-768"},
        {"role", role_ == Role::Host ? "host" : "joiner"},
        {"sessionTag", base64Url(sessionTag_)},
        {"sendChain", base64Url(sendChain_)},
        {"receiveChain", base64Url(receiveChain_)},
        {"sendCounter", QString::number(sendCounter_)},
        {"receiveCounter", QString::number(receiveCounter_)},
        {"sendEpoch", QString::number(sendEpoch_)},
        {"receiveEpoch", QString::number(receiveEpoch_)},
        {"lastKemSendCounter", QString::number(lastKemSendCounter_)},
        {"sequence", QString::number(sequence)},
        {"previousCommitHash", previousCommitHash},
        {"skipped", skipped}
    };
    const QString hash = QString::fromLatin1(sha256(canonicalCheckpointBytes(object)).toHex());
    if (hash.size() != 64) {
        if (error) *error = "The ratchet checkpoint hash could not be computed";
        return {};
    }
    object.insert("commitHash", hash);
    if (commitHash) *commitHash = hash;
    return QJsonDocument(object).toJson(QJsonDocument::Compact);
}

bool PostCompromiseRatchet::restore(const QByteArray& checkpointBytes, std::uint64_t protectedSequence, const QString& protectedCommitHash, QString* warning, QString* error) {
    std::lock_guard lock(mutex_);
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(checkpointBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error) *error = "The encrypted ratchet checkpoint is malformed";
        return false;
    }
    const QJsonObject object = document.object();
    const std::uint64_t sequence = object.value("sequence").toVariant().toULongLong();
    const QString commit = object.value("commitHash").toString().toLower();
    const QString calculated = QString::fromLatin1(sha256(canonicalCheckpointBytes(object)).toHex());
    if (object.value("version").toInt() != 1 || object.value("suite").toString() != "GPQ-AsyncRatchet/1+ML-KEM-768" || sequence == 0 || commit != calculated) {
        if (error) *error = "The ratchet checkpoint failed integrity validation";
        return false;
    }
    if (sequence != protectedSequence || commit != protectedCommitHash) {
        setReset("The ratchet checkpoint was rolled back or diverged from the vault anti-rollback value");
        if (warning) *warning = resetReason_;
        if (error) *error = resetReason_;
        return false;
    }
    const Role checkpointRole = object.value("role").toString() == "host" ? Role::Host : Role::Joiner;
    QByteArray sessionTag = decodeBase64Url(object.value("sessionTag").toString(), 32);
    QByteArray sendChain = decodeBase64Url(object.value("sendChain").toString(), 32);
    QByteArray receiveChain = decodeBase64Url(object.value("receiveChain").toString(), 32);
    if (checkpointRole != role_ || sessionTag != sessionTag_ || sendChain.size() != 32 || receiveChain.size() != 32) {
        cleanse(sessionTag);
        cleanse(sendChain);
        cleanse(receiveChain);
        if (error) *error = "The ratchet checkpoint belongs to a different session or role";
        return false;
    }
    const QJsonArray skippedArray = object.value("skipped").toArray();
    if (skippedArray.size() > static_cast<qsizetype>(MaximumSkippedKeys)) {
        cleanse(sessionTag);
        cleanse(sendChain);
        cleanse(receiveChain);
        if (error) *error = "The ratchet checkpoint exceeds the skipped-key bound";
        return false;
    }
    std::map<SkippedId, QByteArray> restoredSkipped;
    for (const QJsonValue& value : skippedArray) {
        const QJsonObject item = value.toObject();
        QByteArray key = decodeBase64Url(item.value("key").toString(), 32);
        const SkippedId id{item.value("epoch").toVariant().toULongLong(), item.value("counter").toVariant().toULongLong()};
        if (key.size() != 32 || id.counter == 0 || restoredSkipped.contains(id)) {
            cleanse(key);
            for (auto& [storedId, storedKey] : restoredSkipped) {
                Q_UNUSED(storedId);
                cleanse(storedKey);
            }
            cleanse(sessionTag);
            cleanse(sendChain);
            cleanse(receiveChain);
            if (error) *error = "The ratchet checkpoint contains an invalid skipped key";
            return false;
        }
        restoredSkipped.emplace(id, key);
    }
    cleanse(sendChain_);
    cleanse(receiveChain_);
    for (auto& [id, key] : skipped_) {
        Q_UNUSED(id);
        cleanse(key);
    }
    skipped_.clear();
    sendChain_ = sendChain;
    receiveChain_ = receiveChain;
    sendCounter_ = object.value("sendCounter").toVariant().toULongLong();
    receiveCounter_ = object.value("receiveCounter").toVariant().toULongLong();
    sendEpoch_ = object.value("sendEpoch").toVariant().toULongLong();
    receiveEpoch_ = object.value("receiveEpoch").toVariant().toULongLong();
    lastKemSendCounter_ = object.value("lastKemSendCounter").toVariant().toULongLong();
    skipped_ = std::move(restoredSkipped);
    resetRequired_ = false;
    resetReason_.clear();
    cleanse(sessionTag);
    if (warning) warning->clear();
    return true;
}

QJsonObject PostCompromiseRatchet::status() const {
    std::lock_guard lock(mutex_);
    return {
        {"suite", "GPQ-AsyncRatchet/1+ML-KEM-768"},
        {"initialized", initialized_},
        {"role", role_ == Role::Host ? "host" : "joiner"},
        {"sessionTagDigest", QString::fromLatin1(sha256(sessionTag_).toHex())},
        {"sendCounter", QString::number(sendCounter_)},
        {"receiveCounter", QString::number(receiveCounter_)},
        {"sendEpoch", QString::number(sendEpoch_)},
        {"receiveEpoch", QString::number(receiveEpoch_)},
        {"lastKemSendCounter", QString::number(lastKemSendCounter_)},
        {"skippedKeys", static_cast<int>(skipped_.size())},
        {"maximumSkippedKeys", static_cast<int>(MaximumSkippedKeys)},
        {"kemIntervalMessages", static_cast<int>(KemIntervalMessages)},
        {"resetRequired", resetRequired_},
        {"resetReason", resetReason_}
    };
}

bool PostCompromiseRatchet::resetRequired() const {
    std::lock_guard lock(mutex_);
    return resetRequired_;
}

QString PostCompromiseRatchet::resetReason() const {
    std::lock_guard lock(mutex_);
    return resetReason_;
}

void PostCompromiseRatchet::clearResetRequired() {
    std::lock_guard lock(mutex_);
    resetRequired_ = false;
    resetReason_.clear();
}

void PostCompromiseRatchet::setReset(const QString& reason) {
    resetRequired_ = true;
    resetReason_ = reason.left(512);
}
