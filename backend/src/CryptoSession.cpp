#include "CryptoSession.hpp"
#include "NativeFrameParser.hpp"
#include "PostCompromiseRatchet.hpp"
#include "VaultBrokerClient.hpp"

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QDateTime>
#include <QRegularExpression>
#include <QtEndian>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/opensslv.h>
#include <stdexcept>
#include <cstring>

#ifndef OQS_KEM_alg_ml_kem_768
#define OQS_KEM_alg_ml_kem_768 OQS_KEM_alg_kyber_768
#endif

namespace {
QByteArray normalizedRoomSecret(const QString& roomCode) {
    QString normalized = roomCode.toUpper();
    normalized.remove(QRegularExpression("[^A-Z2-9]"));
    return QByteArray("GooglePQShare room secret:") + normalized.toUtf8();
}
}

CryptoSession::CryptoSession(Role role, const QString& roomCode, VaultBrokerClient* vault)
    : role_(role), roomCode_(roomCode), vault_(vault), ratchet_(std::make_unique<PostCompromiseRatchet>()) {
    kem_ = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem_) {
        throw std::runtime_error("ML-KEM-768 is unavailable in this liboqs build");
    }
    encryptCtx_ = EVP_CIPHER_CTX_new();
    decryptCtx_ = EVP_CIPHER_CTX_new();
    if (!encryptCtx_ || !decryptCtx_) {
        if (encryptCtx_) EVP_CIPHER_CTX_free(encryptCtx_);
        if (decryptCtx_) EVP_CIPHER_CTX_free(decryptCtx_);
        OQS_KEM_free(kem_);
        kem_ = nullptr;
        throw std::runtime_error("Unable to initialize the reusable AES-256-GCM contexts");
    }
}

CryptoSession::~CryptoSession() {
    if (!kemSecret_.isEmpty()) {
        OPENSSL_cleanse(kemSecret_.data(), static_cast<size_t>(kemSecret_.size()));
    }
    if (!masterKey_.isEmpty()) {
        OPENSSL_cleanse(masterKey_.data(), static_cast<size_t>(masterKey_.size()));
    }
    if (!sendKey_.isEmpty()) {
        OPENSSL_cleanse(sendKey_.data(), static_cast<size_t>(sendKey_.size()));
    }
    if (!receiveKey_.isEmpty()) {
        OPENSSL_cleanse(receiveKey_.data(), static_cast<size_t>(receiveKey_.size()));
    }
    if (encryptCtx_) EVP_CIPHER_CTX_free(encryptCtx_);
    if (decryptCtx_) EVP_CIPHER_CTX_free(decryptCtx_);
    if (x25519Key_) {
        EVP_PKEY_free(x25519Key_);
    }
    if (kem_) {
        OQS_KEM_free(kem_);
    }
}

QByteArray CryptoSession::randomBytes(int size) {
    QByteArray out(size, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), size) != 1) {
        return {};
    }
    return out;
}

QByteArray CryptoSession::sha256(const QByteArray& data) {
    QByteArray out(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return {};
    }
    const bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, data.constData(), static_cast<size_t>(data.size())) == 1 &&
                    EVP_DigestFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()), &length) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        return {};
    }
    out.resize(static_cast<int>(length));
    return out;
}

QByteArray CryptoSession::hmacSha256(const QByteArray& key, const QByteArray& data) {
    QByteArray out(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(data.constData()), static_cast<size_t>(data.size()), reinterpret_cast<unsigned char*>(out.data()), &length)) {
        return {};
    }
    out.resize(static_cast<int>(length));
    return out;
}

QByteArray CryptoSession::hkdf(const QByteArray& key, const QByteArray& salt, const QByteArray& info, int size) {
    QByteArray out(size, '\0');
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!ctx) {
        return {};
    }
    const bool ok = EVP_PKEY_derive_init(ctx) == 1 &&
                    EVP_PKEY_CTX_set_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND) == 1 &&
                    EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) == 1 &&
                    EVP_PKEY_CTX_set1_hkdf_salt(ctx, reinterpret_cast<const unsigned char*>(salt.constData()), salt.size()) == 1 &&
                    EVP_PKEY_CTX_set1_hkdf_key(ctx, reinterpret_cast<const unsigned char*>(key.constData()), key.size()) == 1 &&
                    EVP_PKEY_CTX_add1_hkdf_info(ctx, reinterpret_cast<const unsigned char*>(info.constData()), info.size()) == 1;
    size_t outputLength = static_cast<size_t>(size);
    const bool derived = ok && EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char*>(out.data()), &outputLength) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!derived || outputLength != static_cast<size_t>(size)) {
        return {};
    }
    return out;
}

QByteArray CryptoSession::base64Decode(const QString& value, bool* ok) {
    const QByteArray decoded = QByteArray::fromBase64(value.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    if (ok) {
        *ok = !decoded.isNull();
    }
    return decoded;
}

QString CryptoSession::base64Encode(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64Encoding));
}

QByteArray CryptoSession::u32be(std::uint32_t value) {
    QByteArray out(4, '\0');
    for (int i = 3; i >= 0; --i) { out[i] = static_cast<char>(value & 0xffU); value >>= 8U; }
    return out;
}

std::uint32_t CryptoSession::readU32be(const char* data) {
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[0])) << 24U) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[1])) << 16U) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[2])) << 8U) |
           static_cast<std::uint32_t>(static_cast<unsigned char>(data[3]));
}

QByteArray CryptoSession::trafficProfileTranscript() const {
    if (!highPrivacyRequired_) return {};
    return QByteArray("high-privacy-v1|") + QByteArray::number(highPrivacyRecordBytes_) + "|" + QByteArray::number(highPrivacyIntervalMs_) + "|";
}

QByteArray CryptoSession::padApplicationPayload(const QByteArray& payload, int headerBytes, QString* error) const {
    static constexpr int frameBuckets[] = {16384, 65536, 262144, 1048576};
    if (headerBytes < 13 || headerBytes > 8192) {
        if (error) *error = "The encrypted frame header size is invalid";
        return {};
    }
    const qint64 needed = static_cast<qint64>(headerBytes) + 16LL + 4LL + payload.size();
    int bucket = fixedCellBytes_ > 0 && needed <= fixedCellBytes_ ? fixedCellBytes_ : 0;
    if (!bucket && maximumCellPadding_ && needed <= 1048576) bucket = 1048576;
    if (!bucket && fixedCellBytes_ == 0) for (const int candidate : frameBuckets) if (needed <= candidate) { bucket = candidate; break; }
    if (!bucket) { if (error) *error = "The application payload exceeds the 1 MiB GPQ-Cell/1 bound"; return {}; }
    const int plaintextSize = bucket - headerBytes - 16;
    if (plaintextSize < 4 || payload.size() > plaintextSize - 4) {
        if (error) *error = "The application payload does not fit the negotiated fixed record";
        return {};
    }
    QByteArray padded = randomBytes(plaintextSize);
    if (padded.size() != plaintextSize) { if (error) *error = "Unable to generate GPQ-Cell/1 random padding"; return {}; }
    const QByteArray length = u32be(static_cast<std::uint32_t>(payload.size()));
    std::memcpy(padded.data(), length.constData(), 4);
    if (!payload.isEmpty()) std::memcpy(padded.data() + 4, payload.constData(), static_cast<size_t>(payload.size()));
    return padded;
}

QByteArray CryptoSession::unpadApplicationPayload(const QByteArray& padded, QString* error) {
    if (padded.size() < 4) { if (error) *error = "The GPQ-Cell/1 payload is truncated"; return {}; }
    const std::uint32_t length = readU32be(padded.constData());
    if (length > static_cast<std::uint32_t>(padded.size() - 4)) { if (error) *error = "The GPQ-Cell/1 payload length is invalid"; return {}; }
    return padded.mid(4, static_cast<int>(length));
}

QByteArray CryptoSession::u64be(std::uint64_t value) {
    QByteArray out(8, '\0');
    for (int i = 7; i >= 0; --i) {
        out[i] = static_cast<char>(value & 0xffU);
        value >>= 8U;
    }
    return out;
}

QByteArray CryptoSession::ratchetKey(const QByteArray& key, std::uint64_t counter, const QByteArray& ciphertext) {
    HMAC_CTX* ctx = HMAC_CTX_new();
    if (!ctx) return {};
    const QByteArray label("GPQS-RATCHET-V2|", 16);
    const QByteArray counterBytes = u64be(counter);
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    const bool ok = HMAC_Init_ex(ctx, key.constData(), key.size(), EVP_sha256(), nullptr) == 1 &&
                    HMAC_Update(ctx, reinterpret_cast<const unsigned char*>(label.constData()), static_cast<size_t>(label.size())) == 1 &&
                    HMAC_Update(ctx, reinterpret_cast<const unsigned char*>(counterBytes.constData()), static_cast<size_t>(counterBytes.size())) == 1 &&
                    HMAC_Update(ctx, reinterpret_cast<const unsigned char*>(ciphertext.constData()), static_cast<size_t>(ciphertext.size())) == 1 &&
                    HMAC_Final(ctx, reinterpret_cast<unsigned char*>(output.data()), &length) == 1;
    HMAC_CTX_free(ctx);
    if (!ok || length < 32) return {};
    output.resize(32);
    return output;
}

std::uint64_t CryptoSession::readU64be(const char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8U) | static_cast<unsigned char>(data[i]);
    }
    return value;
}

bool CryptoSession::createX25519Key(QString* error) {
    if (x25519Key_) {
        EVP_PKEY_free(x25519Key_);
        x25519Key_ = nullptr;
    }
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!ctx) {
        if (error) {
            *error = "Unable to create X25519 context";
        }
        return false;
    }
    const bool ok = EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &x25519Key_) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        if (error) {
            *error = "X25519 key generation failed";
        }
        return false;
    }
    return true;
}

QByteArray CryptoSession::x25519Public(QString* error) const {
    QByteArray out(32, '\0');
    size_t length = static_cast<size_t>(out.size());
    if (!x25519Key_ || EVP_PKEY_get_raw_public_key(x25519Key_, reinterpret_cast<unsigned char*>(out.data()), &length) != 1 || length != 32) {
        if (error) {
            *error = "Unable to export X25519 public key";
        }
        return {};
    }
    return out;
}

QByteArray CryptoSession::x25519Shared(const QByteArray& peerPublic, QString* error) const {
    if (!x25519Key_ || peerPublic.size() != 32) {
        if (error) {
            *error = "Invalid X25519 peer key";
        }
        return {};
    }
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, reinterpret_cast<const unsigned char*>(peerPublic.constData()), static_cast<size_t>(peerPublic.size()));
    if (!peer) {
        if (error) {
            *error = "Unable to import X25519 peer key";
        }
        return {};
    }
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(x25519Key_, nullptr);
    QByteArray shared(32, '\0');
    size_t sharedLength = static_cast<size_t>(shared.size());
    const bool ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 && EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char*>(shared.data()), &sharedLength) == 1 && sharedLength == 32;
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    EVP_PKEY_free(peer);
    if (!ok) {
        if (error) {
            *error = "X25519 shared-secret derivation failed";
        }
        return {};
    }
    return shared;
}

bool CryptoSession::deriveSessionKeys(const QByteArray& kemShared, const QByteArray& xShared, const QByteArray& transcriptHash, QString* error) {
    const QByteArray roomPsk = sha256(normalizedRoomSecret(roomCode_));
    const QByteArray ikm = kemShared + xShared + roomPsk;
    masterKey_ = hkdf(ikm, transcriptHash, QByteArray("GooglePQShare hybrid master v2"), 32);
    const QByteArray hostToJoin = hkdf(masterKey_, transcriptHash, QByteArray("GooglePQShare host-to-join AES-256-GCM key v2"), 32);
    const QByteArray joinToHost = hkdf(masterKey_, transcriptHash, QByteArray("GooglePQShare join-to-host AES-256-GCM key v2"), 32);
    const QByteArray hostNoncePrefix = hkdf(masterKey_, transcriptHash, QByteArray("GooglePQShare host-to-join AES-256-GCM nonce v2"), 4);
    const QByteArray joinNoncePrefix = hkdf(masterKey_, transcriptHash, QByteArray("GooglePQShare join-to-host AES-256-GCM nonce v2"), 4);
    if (masterKey_.size() != 32 || hostToJoin.size() != 32 || joinToHost.size() != 32 || hostNoncePrefix.size() != 4 || joinNoncePrefix.size() != 4) {
        if (error) {
            *error = "Session key derivation failed";
        }
        return false;
    }
    if (role_ == Role::Host) {
        sendKey_ = hostToJoin;
        receiveKey_ = joinToHost;
        sendNoncePrefix_ = hostNoncePrefix;
        receiveNoncePrefix_ = joinNoncePrefix;
    } else {
        sendKey_ = joinToHost;
        receiveKey_ = hostToJoin;
        sendNoncePrefix_ = joinNoncePrefix;
        receiveNoncePrefix_ = hostNoncePrefix;
    }
    transcriptHash_ = transcriptHash;
    sendCounter_ = 0;
    receiveCounter_ = 0;
    mediaEpoch_ = 0;
    safetyCode_ = computeSafetyCode();
    if (!initializeRatchet(error)) return false;
    return true;
}

QByteArray CryptoSession::confirmation(const QByteArray& label) const {
    return hmacSha256(masterKey_, label + transcriptHash_);
}

QString CryptoSession::computeSafetyCode() const {
    const QByteArray digest = hmacSha256(masterKey_, QByteArray("GooglePQShare safety code v2") + transcriptHash_);
    if (digest.size() < 4) {
        return {};
    }
    const std::uint32_t value = (static_cast<std::uint32_t>(static_cast<unsigned char>(digest[0])) << 24U) |
                                (static_cast<std::uint32_t>(static_cast<unsigned char>(digest[1])) << 16U) |
                                (static_cast<std::uint32_t>(static_cast<unsigned char>(digest[2])) << 8U) |
                                static_cast<std::uint32_t>(static_cast<unsigned char>(digest[3]));
    return QString("%1").arg(value % 1000000U, 6, 10, QChar('0'));
}

QByteArray CryptoSession::beginHandshake() {
    std::lock_guard lock(mutex_);
    if (role_ != Role::Host || state_ != State::Fresh) {
        return {};
    }
    QString error;
    if (!createX25519Key(&error)) {
        state_ = State::Failed;
        return {};
    }
    kemPublic_.resize(static_cast<int>(kem_->length_public_key));
    kemSecret_.resize(static_cast<int>(kem_->length_secret_key));
    if (OQS_KEM_keypair(kem_, reinterpret_cast<std::uint8_t*>(kemPublic_.data()), reinterpret_cast<std::uint8_t*>(kemSecret_.data())) != OQS_SUCCESS) {
        state_ = State::Failed;
        return {};
    }
    const QByteArray xPublic = x25519Public(&error);
    if (xPublic.isEmpty()) {
        state_ = State::Failed;
        return {};
    }
    hostNonce_ = randomBytes(32);
    if (hostNonce_.size() != 32) {
        state_ = State::Failed;
        return {};
    }
    QJsonObject hello;
    hello.insert("kind", "pq_hello");
    hello.insert("version", 2);
    hello.insert("applicationCipher", "AES-256-GCM");
    hello.insert("cellFormat", "GPQ-Cell/1");
    if (highPrivacyRequired_) {
        hello.insert("trafficProfile", "high-privacy-v1");
        hello.insert("trafficRecordBytes", highPrivacyRecordBytes_);
        hello.insert("trafficIntervalMs", highPrivacyIntervalMs_);
    }
    hello.insert("kem", "ML-KEM-768");
    hello.insert("kemPublic", base64Encode(kemPublic_));
    hello.insert("x25519Public", base64Encode(xPublic));
    hello.insert("nonce", base64Encode(hostNonce_));
    helloMessage_ = QJsonDocument(hello).toJson(QJsonDocument::Compact);
    state_ = State::HelloSent;
    return helloMessage_;
}

CryptoSession::HandshakeResult CryptoSession::handleHandshakeMessage(const QByteArray& message) {
    std::lock_guard lock(mutex_);
    HandshakeResult result;
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(message, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        result.error = "Invalid handshake message";
        state_ = State::Failed;
        return result;
    }
    const QJsonObject obj = doc.object();
    const QString kind = obj.value("kind").toString();
    bool ok = false;

    if (role_ == Role::Joiner && state_ == State::Fresh && kind == "pq_hello") {
        if (obj.value("version").toInt() != 2 || obj.value("kem").toString() != "ML-KEM-768" || obj.value("applicationCipher").toString() != "AES-256-GCM" || obj.value("cellFormat").toString() != "GPQ-Cell/1") {
            result.error = "Unsupported handshake version or KEM";
            state_ = State::Failed;
            return result;
        }
        const QString peerTrafficProfile = obj.value("trafficProfile").toString();
        const bool peerHighPrivacy = peerTrafficProfile == "high-privacy-v1";
        if ((!peerTrafficProfile.isEmpty() && !peerHighPrivacy) || peerHighPrivacy != highPrivacyRequired_ || (peerHighPrivacy && (obj.value("trafficRecordBytes").toInt() != highPrivacyRecordBytes_ || obj.value("trafficIntervalMs").toInt() != highPrivacyIntervalMs_))) {
            result.error = "The peer high-privacy traffic profile does not exactly match the local profile";
            state_ = State::Failed;
            return result;
        }
        const QByteArray hostKemPublic = base64Decode(obj.value("kemPublic").toString(), &ok);
        if (!ok || hostKemPublic.size() != static_cast<int>(kem_->length_public_key)) {
            result.error = "Invalid ML-KEM public key";
            state_ = State::Failed;
            return result;
        }
        const QByteArray hostXPublic = base64Decode(obj.value("x25519Public").toString(), &ok);
        if (!ok || hostXPublic.size() != 32) {
            result.error = "Invalid host X25519 public key";
            state_ = State::Failed;
            return result;
        }
        hostNonce_ = base64Decode(obj.value("nonce").toString(), &ok);
        if (!ok || hostNonce_.size() != 32) {
            result.error = "Invalid host nonce";
            state_ = State::Failed;
            return result;
        }
        QString error;
        if (!createX25519Key(&error)) {
            result.error = error;
            state_ = State::Failed;
            return result;
        }
        const QByteArray joinXPublic = x25519Public(&error);
        const QByteArray xShared = x25519Shared(hostXPublic, &error);
        if (joinXPublic.isEmpty() || xShared.isEmpty()) {
            result.error = error;
            state_ = State::Failed;
            return result;
        }
        QByteArray cipher(static_cast<int>(kem_->length_ciphertext), '\0');
        QByteArray kemShared(static_cast<int>(kem_->length_shared_secret), '\0');
        if (OQS_KEM_encaps(kem_, reinterpret_cast<std::uint8_t*>(cipher.data()), reinterpret_cast<std::uint8_t*>(kemShared.data()), reinterpret_cast<const std::uint8_t*>(hostKemPublic.constData())) != OQS_SUCCESS) {
            result.error = "ML-KEM encapsulation failed";
            state_ = State::Failed;
            return result;
        }
        joinerNonce_ = randomBytes(32);
        if (joinerNonce_.size() != 32) {
            result.error = "Secure random generation failed";
            state_ = State::Failed;
            return result;
        }
        QJsonObject responseCore;
        responseCore.insert("kind", "pq_response");
        responseCore.insert("version", 2);
        responseCore.insert("applicationCipher", "AES-256-GCM");
        responseCore.insert("cellFormat", "GPQ-Cell/1");
        if (highPrivacyRequired_) {
            responseCore.insert("trafficProfile", "high-privacy-v1");
            responseCore.insert("trafficRecordBytes", highPrivacyRecordBytes_);
            responseCore.insert("trafficIntervalMs", highPrivacyIntervalMs_);
        }
        responseCore.insert("kemCiphertext", base64Encode(cipher));
        responseCore.insert("x25519Public", base64Encode(joinXPublic));
        responseCore.insert("nonce", base64Encode(joinerNonce_));
        const QByteArray transcriptMaterial = QByteArray("GPQS-HS2|AES-256-GCM|") + trafficProfileTranscript() + hostKemPublic + hostXPublic + hostNonce_ + cipher + joinXPublic + joinerNonce_;
        const QByteArray transcriptHash = sha256(transcriptMaterial);
        if (!deriveSessionKeys(kemShared, xShared, transcriptHash, &error)) {
            result.error = error;
            state_ = State::Failed;
            return result;
        }
        responseCore.insert("confirmation", base64Encode(confirmation("responder-confirm-v2")));
        result.reply = QJsonDocument(responseCore).toJson(QJsonDocument::Compact);
        state_ = State::ResponseSent;
        result.ok = true;
        return result;
    }

    if (role_ == Role::Host && state_ == State::HelloSent && kind == "pq_response") {
        if (obj.value("version").toInt() != 2 || obj.value("applicationCipher").toString() != "AES-256-GCM" || obj.value("cellFormat").toString() != "GPQ-Cell/1") {
            result.error = "The peer did not confirm the mandatory AES-256-GCM application cipher";
            state_ = State::Failed;
            return result;
        }
        const QString peerTrafficProfile = obj.value("trafficProfile").toString();
        const bool peerHighPrivacy = peerTrafficProfile == "high-privacy-v1";
        if ((!peerTrafficProfile.isEmpty() && !peerHighPrivacy) || peerHighPrivacy != highPrivacyRequired_ || (peerHighPrivacy && (obj.value("trafficRecordBytes").toInt() != highPrivacyRecordBytes_ || obj.value("trafficIntervalMs").toInt() != highPrivacyIntervalMs_))) {
            result.error = "The peer high-privacy traffic profile does not exactly match the local profile";
            state_ = State::Failed;
            return result;
        }
        const QByteArray cipher = base64Decode(obj.value("kemCiphertext").toString(), &ok);
        if (!ok || cipher.size() != static_cast<int>(kem_->length_ciphertext)) {
            result.error = "Invalid ML-KEM ciphertext";
            state_ = State::Failed;
            return result;
        }
        const QByteArray joinXPublic = base64Decode(obj.value("x25519Public").toString(), &ok);
        if (!ok || joinXPublic.size() != 32) {
            result.error = "Invalid joiner X25519 public key";
            state_ = State::Failed;
            return result;
        }
        joinerNonce_ = base64Decode(obj.value("nonce").toString(), &ok);
        if (!ok || joinerNonce_.size() != 32) {
            result.error = "Invalid joiner nonce";
            state_ = State::Failed;
            return result;
        }
        const QByteArray peerConfirmation = base64Decode(obj.value("confirmation").toString(), &ok);
        if (!ok || peerConfirmation.size() != 32) {
            result.error = "Invalid responder confirmation";
            state_ = State::Failed;
            return result;
        }
        QString publicKeyError;
        const QByteArray hostXPublic = x25519Public(&publicKeyError);
        if (hostXPublic.isEmpty()) {
            result.error = publicKeyError;
            state_ = State::Failed;
            return result;
        }
        const QByteArray transcriptMaterial = QByteArray("GPQS-HS2|AES-256-GCM|") + trafficProfileTranscript() + kemPublic_ + hostXPublic + hostNonce_ + cipher + joinXPublic + joinerNonce_;
        const QByteArray transcriptHash = sha256(transcriptMaterial);
        QByteArray kemShared(static_cast<int>(kem_->length_shared_secret), '\0');
        if (OQS_KEM_decaps(kem_, reinterpret_cast<std::uint8_t*>(kemShared.data()), reinterpret_cast<const std::uint8_t*>(cipher.constData()), reinterpret_cast<const std::uint8_t*>(kemSecret_.constData())) != OQS_SUCCESS) {
            result.error = "ML-KEM decapsulation failed";
            state_ = State::Failed;
            return result;
        }
        QString error;
        const QByteArray xShared = x25519Shared(joinXPublic, &error);
        if (xShared.isEmpty() || !deriveSessionKeys(kemShared, xShared, transcriptHash, &error)) {
            result.error = error;
            state_ = State::Failed;
            return result;
        }
        const QByteArray expectedConfirmation = confirmation("responder-confirm-v2");
        if (expectedConfirmation.size() != 32 || CRYPTO_memcmp(peerConfirmation.constData(), expectedConfirmation.constData(), 32) != 0) {
            result.error = "Responder key confirmation failed";
            state_ = State::Failed;
            return result;
        }
        QJsonObject finalMessage;
        finalMessage.insert("kind", "pq_final");
        finalMessage.insert("confirmation", base64Encode(confirmation("initiator-confirm-v2")));
        result.reply = QJsonDocument(finalMessage).toJson(QJsonDocument::Compact);
        state_ = State::Established;
        result.ok = true;
        result.established = true;
        OPENSSL_cleanse(kemSecret_.data(), static_cast<size_t>(kemSecret_.size()));
        kemSecret_.clear();
        return result;
    }

    if (role_ == Role::Joiner && state_ == State::ResponseSent && kind == "pq_final") {
        const QByteArray peerConfirmation = base64Decode(obj.value("confirmation").toString(), &ok);
        const QByteArray expectedConfirmation = confirmation("initiator-confirm-v2");
        if (!ok || peerConfirmation.size() != 32 || expectedConfirmation.size() != 32 || CRYPTO_memcmp(peerConfirmation.constData(), expectedConfirmation.constData(), 32) != 0) {
            result.error = "Initiator key confirmation failed";
            state_ = State::Failed;
            return result;
        }
        state_ = State::Established;
        result.ok = true;
        result.established = true;
        return result;
    }

    result.error = "Unexpected handshake message";
    state_ = State::Failed;
    return result;
}

QByteArray CryptoSession::encryptAead(const QByteArray& key, const QByteArray& nonce, const QByteArray& aad, const QByteArray& plaintext, QString* error) {
    if (!encryptCtx_ || key.size() != 32 || nonce.size() != 12) {
        if (error) *error = "Invalid AES-256-GCM encryption state";
        return {};
    }
    if (EVP_CIPHER_CTX_reset(encryptCtx_) != 1) {
        if (error) *error = "Unable to reset the AES-256-GCM encryption context";
        return {};
    }
    QByteArray output(plaintext.size() + 16, '\0');
    int length = 0;
    int total = 0;
    const bool ok = EVP_EncryptInit_ex(encryptCtx_, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
                    EVP_CIPHER_CTX_ctrl(encryptCtx_, EVP_CTRL_AEAD_SET_IVLEN, nonce.size(), nullptr) == 1 &&
                    EVP_EncryptInit_ex(encryptCtx_, nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.constData()), reinterpret_cast<const unsigned char*>(nonce.constData())) == 1 &&
                    EVP_EncryptUpdate(encryptCtx_, nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1 &&
                    EVP_EncryptUpdate(encryptCtx_, reinterpret_cast<unsigned char*>(output.data()), &length, reinterpret_cast<const unsigned char*>(plaintext.constData()), plaintext.size()) == 1;
    total = length;
    const bool finalized = ok && EVP_EncryptFinal_ex(encryptCtx_, reinterpret_cast<unsigned char*>(output.data()) + total, &length) == 1;
    total += length;
    const bool tagged = finalized && EVP_CIPHER_CTX_ctrl(encryptCtx_, EVP_CTRL_AEAD_GET_TAG, 16, output.data() + total) == 1;
    if (!tagged) {
        if (error) *error = "AES-256-GCM encryption failed";
        return {};
    }
    output.resize(total + 16);
    return output;
}

QByteArray CryptoSession::decryptAead(const QByteArray& key, const QByteArray& nonce, const QByteArray& aad, const QByteArray& ciphertextAndTag, QString* error) {
    if (!decryptCtx_ || key.size() != 32 || nonce.size() != 12 || ciphertextAndTag.size() < 16) {
        if (error) *error = "Invalid AES-256-GCM encrypted frame";
        return {};
    }
    if (EVP_CIPHER_CTX_reset(decryptCtx_) != 1) {
        if (error) *error = "Unable to reset the AES-256-GCM decryption context";
        return {};
    }
    const int cipherLength = ciphertextAndTag.size() - 16;
    QByteArray output(cipherLength, '\0');
    int length = 0;
    int total = 0;
    const bool ok = EVP_DecryptInit_ex(decryptCtx_, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
                    EVP_CIPHER_CTX_ctrl(decryptCtx_, EVP_CTRL_AEAD_SET_IVLEN, nonce.size(), nullptr) == 1 &&
                    EVP_DecryptInit_ex(decryptCtx_, nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.constData()), reinterpret_cast<const unsigned char*>(nonce.constData())) == 1 &&
                    EVP_DecryptUpdate(decryptCtx_, nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1 &&
                    EVP_DecryptUpdate(decryptCtx_, reinterpret_cast<unsigned char*>(output.data()), &length, reinterpret_cast<const unsigned char*>(ciphertextAndTag.constData()), cipherLength) == 1;
    total = length;
    const bool tagSet = ok && EVP_CIPHER_CTX_ctrl(decryptCtx_, EVP_CTRL_AEAD_SET_TAG, 16, const_cast<char*>(ciphertextAndTag.constData() + cipherLength)) == 1;
    const bool finalized = tagSet && EVP_DecryptFinal_ex(decryptCtx_, reinterpret_cast<unsigned char*>(output.data()) + total, &length) == 1;
    total += length;
    if (!finalized) {
        if (error) *error = "AES-256-GCM frame authentication failed";
        return {};
    }
    output.resize(total);
    return output;
}

QByteArray CryptoSession::encrypt(std::uint8_t type, const QByteArray& payload, QString* error) {
    std::lock_guard lock(mutex_);
    if (state_ != State::Established || (!vault_ && !ratchet_)) {
        if (error) *error = "Secure asynchronous ratchet session is not established";
        return {};
    }
    QByteArray kemCiphertext;
    QByteArray kemShared;
    QString prekeyId;
    QString statusError;
    const QJsonObject currentRatchet = vault_ ? vault_->ratchetSessionStatus(ratchetCheckpointLabel(), &statusError) : ratchet_->status();
    if (!statusError.isEmpty() || currentRatchet.isEmpty()) {
        if (error) *error = statusError.isEmpty() ? "The sending ratchet status is unavailable" : statusError;
        state_ = State::Failed;
        return {};
    }
    const std::uint64_t currentSendCounter = currentRatchet.value("sendCounter").toString().toULongLong();
    const std::uint64_t currentSendEpoch = currentRatchet.value("sendEpoch").toString().toULongLong();
    const std::uint64_t lastKemSendCounter = currentRatchet.value("lastKemSendCounter").toString().toULongLong();
    const bool initialKemPending = currentSendEpoch == 0;
    const bool kemDue = currentSendCounter >= lastKemSendCounter && currentSendCounter - lastKemSendCounter >= PostCompromiseRatchet::KemIntervalMessages;
    const bool useKem = !peerPrekeys_.isEmpty() && (initialKemPending || kemDue);
    if (useKem && !encapsulateForPeer(&kemCiphertext, &kemShared, &prekeyId, error)) return {};
    PostCompromiseRatchet::MessageKey message;
    QString sendTransactionId;
    if (vault_) {
        const QJsonObject prepared = vault_->prepareRatchetSend(ratchetCheckpointLabel(), kemShared, error);
        const QByteArray encodedKey = prepared.value("messageKey").toString().toLatin1();
        QByteArray key = QByteArray::fromBase64(encodedKey, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        if (useKem) OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
        kemShared.clear();
        sendTransactionId = prepared.value("transactionId").toString().toLower();
        message.ok = key.size() == 32 && key.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == encodedKey;
        message.key = key;
        message.counter = prepared.value("counter").toVariant().toULongLong();
        message.epoch = prepared.value("epoch").toVariant().toULongLong();
        if (!message.ok || message.counter == 0 || sendTransactionId.size() != 32 || prepared.value("nextSequence").toVariant().toULongLong() != checkpointSequence_ + 1 || prepared.value("nextCommitHash").toString().size() != 64) {
            if (!message.key.isEmpty()) OPENSSL_cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
            if (!sendTransactionId.isEmpty()) vault_->abortRatchetSend(sendTransactionId, nullptr);
            if (error && error->isEmpty()) *error = "The vault-owned sending ratchet returned an invalid transactional message-key transition";
            state_ = State::Failed;
            return {};
        }
    } else {
        if (useKem) {
            if (!ratchet_->applySendKem(kemShared, error)) {
                OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
                return {};
            }
            OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
            kemShared.clear();
        }
        message = ratchet_->nextSendKey();
        if (!message.ok || message.key.size() != 32) {
            if (error) *error = message.error.isEmpty() ? "The sending ratchet failed" : message.error;
            return {};
        }
    }
    QByteArray header("PQS3", 4);
    header.append(static_cast<char>(type));
    header.append(static_cast<char>(useKem ? 0x01 : 0x00));
    header.append(u64be(message.counter));
    header.append(u64be(message.epoch));
    header.append(static_cast<char>(useKem ? prekeyId.size() : 0));
    QByteArray kemLength(2, '\0');
    qToBigEndian<quint16>(static_cast<quint16>(kemCiphertext.size()), reinterpret_cast<uchar*>(kemLength.data()));
    header.append(kemLength);
    if (useKem) {
        header.append(prekeyId.toLatin1());
        header.append(kemCiphertext);
    }
    const QByteArray nonce = sendNoncePrefix_ + u64be(message.counter);
    QByteArray padded = padApplicationPayload(payload, header.size(), error);
    if (padded.isEmpty()) {
        OPENSSL_cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
        if (vault_ && !vault_->abortRatchetSend(sendTransactionId, nullptr)) {
            state_ = State::Failed;
            ratchetWarnings_.append("The vault broker could not abort the unsent ratchet transition after payload padding failed");
        }
        return {};
    }
    QByteArray encrypted = encryptAead(message.key, nonce, header, padded, error);
    OPENSSL_cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
    OPENSSL_cleanse(padded.data(), static_cast<std::size_t>(padded.size()));
    if (encrypted.isEmpty()) {
        if (vault_ && !vault_->abortRatchetSend(sendTransactionId, nullptr)) {
            state_ = State::Failed;
            ratchetWarnings_.append("The vault broker could not abort the unsent ratchet transition after frame encryption failed");
        }
        return {};
    }
    if (vault_) {
        QString commitError;
        const QJsonObject committed = vault_->commitRatchetSend(sendTransactionId, &commitError);
        const std::uint64_t committedSequence = committed.value("sequence").toVariant().toULongLong();
        const QString committedHash = committed.value("commitHash").toString().toLower();
        if (!commitError.isEmpty() || !committed.value("committed").toBool() || committedSequence != checkpointSequence_ + 1 || committedHash.size() != 64) {
            OPENSSL_cleanse(encrypted.data(), static_cast<std::size_t>(encrypted.size()));
            state_ = State::Failed;
            if (error) *error = commitError.isEmpty() ? "The vault-owned sending ratchet checkpoint commit failed" : commitError;
            ratchetWarnings_.append("The sending ratchet checkpoint could not be committed before ciphertext release; reset the secure session");
            return {};
        }
        checkpointSequence_ = committedSequence;
        checkpointCommitHash_ = committedHash;
    }
    if (!vault_ && !persistRatchetCheckpoint(error)) {
        OPENSSL_cleanse(encrypted.data(), static_cast<std::size_t>(encrypted.size()));
        state_ = State::Failed;
        return {};
    }
    sendCounter_ = message.counter;
    if (useKem) {
        for (auto iterator = peerPrekeys_.begin(); iterator != peerPrekeys_.end(); ++iterator) {
            if (iterator->id == prekeyId && iterator->oneTime) {
                peerPrekeys_.erase(iterator);
                break;
            }
        }
    }
    QByteArray frame;
    frame.reserve(header.size() + encrypted.size());
    frame.append(header);
    frame.append(encrypted);
    return frame;
}

CryptoSession::DecryptedFrame CryptoSession::decrypt(const QByteArray& frame) {
    std::lock_guard lock(mutex_);
    DecryptedFrame result;
    if (state_ != State::Established || (!vault_ && !ratchet_)) {
        result.error = "Secure asynchronous ratchet session is not established";
        return result;
    }
    ParsedEncryptedFrameEnvelope envelope;
    if (!parseEncryptedFrameEnvelope(frame, highPrivacyRequired_ ? highPrivacyRecordBytes_ : 0, &envelope, &result.error)) return result;
    if (envelope.version == 2) {
        const std::uint64_t counter = envelope.counter;
        if (counter != receiveCounter_ + 1) {
            result.error = "Legacy encrypted frames must remain strictly ordered";
            return result;
        }
        const QByteArray nonce = receiveNoncePrefix_ + u64be(counter);
        QString legacyError;
        QByteArray padded = decryptAead(receiveKey_, nonce, envelope.header, envelope.ciphertext, &legacyError);
        if (padded.isNull()) {
            result.error = legacyError;
            return result;
        }
        QByteArray plaintext = unpadApplicationPayload(padded, &legacyError);
        OPENSSL_cleanse(padded.data(), static_cast<std::size_t>(padded.size()));
        if (plaintext.isNull()) {
            result.error = legacyError;
            return result;
        }
        QByteArray nextKey = ratchetKey(receiveKey_, counter, envelope.ciphertext);
        if (nextKey.size() != 32) {
            result.error = "Unable to advance the legacy decryption ratchet";
            return result;
        }
        OPENSSL_cleanse(receiveKey_.data(), static_cast<std::size_t>(receiveKey_.size()));
        receiveKey_ = nextKey;
        receiveCounter_ = counter;
        result.ok = true;
        result.type = envelope.type;
        result.payload = plaintext;
        return result;
    }
    const bool kemFrame = (envelope.flags & 0x01U) != 0U;
    QByteArray kemShared;
    QString consumePrekeyHandle;
    bool consumeOneTimePrekey = false;
    if (kemFrame) {
        const auto prekeyIterator = localPrekeys_.constFind(envelope.prekeyId);
        if (prekeyIterator != localPrekeys_.cend() && prekeyIterator.value().oneTime) {
            consumeOneTimePrekey = true;
            consumePrekeyHandle = prekeyIterator.value().handle;
        }
        QString kemError;
        kemShared = decapsulateLocalPrekey(envelope.prekeyId, envelope.kemCiphertext, &kemError);
        if (kemShared.size() != 32) {
            if (!kemShared.isEmpty()) OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
            result.error = kemError.isEmpty() ? "The ML-KEM ratchet update could not be opened" : kemError;
            return result;
        }
    }
    if (vault_) {
        QString prepareError;
        const QJsonObject prepared = vault_->prepareRatchetReceive(ratchetCheckpointLabel(), envelope.ratchetEpoch, envelope.counter, kemShared, consumePrekeyHandle, &prepareError);
        if (!kemShared.isEmpty()) OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
        kemShared.clear();
        const QByteArray encodedKey = prepared.value("messageKey").toString().toLatin1();
        QByteArray messageKey = QByteArray::fromBase64(encodedKey, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        const QString transactionId = prepared.value("transactionId").toString().toLower();
        if (!prepareError.isEmpty() || messageKey.size() != 32 || transactionId.size() != 32 || messageKey.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encodedKey) {
            if (!messageKey.isEmpty()) OPENSSL_cleanse(messageKey.data(), static_cast<std::size_t>(messageKey.size()));
            result.error = prepareError.isEmpty() ? "The vault-owned receiving ratchet returned an invalid transactional transition" : prepareError;
            const QString lower = result.error.toLower();
            if (lower.contains("exceeded") || lower.contains("rollback") || lower.contains("diverg") || lower.contains("reset") || lower.contains("corrupt")) {
                state_ = State::Failed;
                ratchetWarnings_.append(result.error);
            }
            return result;
        }
        const QByteArray nonce = receiveNoncePrefix_ + u64be(envelope.counter);
        QString decryptError;
        QByteArray padded = decryptAead(messageKey, nonce, envelope.header, envelope.ciphertext, &decryptError);
        OPENSSL_cleanse(messageKey.data(), static_cast<std::size_t>(messageKey.size()));
        if (padded.isNull()) {
            QString abortError;
            if (!vault_->abortRatchetReceive(transactionId, &abortError)) {
                state_ = State::Failed;
                const QString warning = abortError.isEmpty() ? "The vault broker could not abort an unauthenticated ratchet transition" : "The vault broker could not abort an unauthenticated ratchet transition: " + abortError;
                ratchetWarnings_.append(warning);
                result.error = warning;
            } else {
                result.error = decryptError;
            }
            return result;
        }
        QByteArray plaintext = unpadApplicationPayload(padded, &decryptError);
        OPENSSL_cleanse(padded.data(), static_cast<std::size_t>(padded.size()));
        if (plaintext.isNull()) {
            QString abortError;
            vault_->abortRatchetReceive(transactionId, &abortError);
            state_ = State::Failed;
            const QString warning = abortError.isEmpty()
                ? "An authenticated ratchet frame contained invalid application padding; reset the secure session"
                : "An authenticated ratchet frame contained invalid application padding and its candidate transition could not be aborted: " + abortError;
            ratchetWarnings_.append(warning);
            result.error = warning + ": " + decryptError;
            return result;
        }
        QString commitError;
        const QJsonObject committed = vault_->commitRatchetReceive(transactionId, &commitError);
        const std::uint64_t committedSequence = committed.value("sequence").toVariant().toULongLong();
        const QString committedHash = committed.value("commitHash").toString().toLower();
        if (!commitError.isEmpty() || !committed.value("committed").toBool() || committedSequence == 0 || committedHash.size() != 64) {
            if (!plaintext.isEmpty()) OPENSSL_cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
            state_ = State::Failed;
            result.error = commitError.isEmpty() ? "The vault-owned receiving ratchet checkpoint commit failed" : commitError;
            ratchetWarnings_.append("The ratchet checkpoint commit failed after an authenticated frame; reset the secure session");
            return result;
        }
        checkpointSequence_ = committedSequence;
        checkpointCommitHash_ = committedHash;
        if (consumeOneTimePrekey) localPrekeys_.remove(envelope.prekeyId);
        receiveCounter_ = std::max(receiveCounter_, envelope.counter);
        result.ok = true;
        result.type = envelope.type;
        result.payload = plaintext;
        return result;
    }
    QString snapshotError;
    QByteArray snapshot = ratchet_->transientSnapshot(&snapshotError);
    if (snapshot.isEmpty()) {
        if (!kemShared.isEmpty()) OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
        result.error = snapshotError.isEmpty() ? "The receiving ratchet could not create a transactional snapshot" : snapshotError;
        state_ = State::Failed;
        ratchetWarnings_.append(result.error);
        return result;
    }
    PostCompromiseRatchet::MessageKey message;
    if (kemFrame) {
        message = ratchet_->receiveKeyAfterKem(envelope.ratchetEpoch, envelope.counter, kemShared);
        OPENSSL_cleanse(kemShared.data(), static_cast<std::size_t>(kemShared.size()));
        kemShared.clear();
    } else {
        message = ratchet_->receiveKey(envelope.ratchetEpoch, envelope.counter);
    }
    if (!message.ok || message.key.size() != 32) {
        OPENSSL_cleanse(snapshot.data(), static_cast<std::size_t>(snapshot.size()));
        result.error = message.error.isEmpty() ? "The receiving ratchet rejected the frame" : message.error;
        if (ratchet_->resetRequired()) {
            state_ = State::Failed;
            ratchetWarnings_.append(result.error);
        }
        return result;
    }
    const QByteArray nonce = receiveNoncePrefix_ + u64be(envelope.counter);
    QString decryptError;
    QByteArray padded = decryptAead(message.key, nonce, envelope.header, envelope.ciphertext, &decryptError);
    OPENSSL_cleanse(message.key.data(), static_cast<std::size_t>(message.key.size()));
    if (padded.isNull()) {
        QString rollbackError;
        if (!ratchet_->restoreTransient(snapshot, &rollbackError)) {
            state_ = State::Failed;
            const QString warning = "The receiving ratchet could not roll back an unauthenticated frame: " + rollbackError;
            ratchetWarnings_.append(warning);
            result.error = warning;
        } else {
            result.error = decryptError;
        }
        OPENSSL_cleanse(snapshot.data(), static_cast<std::size_t>(snapshot.size()));
        return result;
    }
    QByteArray plaintext = unpadApplicationPayload(padded, &decryptError);
    OPENSSL_cleanse(padded.data(), static_cast<std::size_t>(padded.size()));
    if (plaintext.isNull()) {
        OPENSSL_cleanse(snapshot.data(), static_cast<std::size_t>(snapshot.size()));
        state_ = State::Failed;
        const QString warning = "An authenticated ratchet frame contained invalid application padding; reset the secure session";
        ratchetWarnings_.append(warning);
        result.error = warning + ": " + decryptError;
        return result;
    }
    if (kemFrame && !consumeLocalPrekey(envelope.prekeyId, &decryptError)) {
        OPENSSL_cleanse(snapshot.data(), static_cast<std::size_t>(snapshot.size()));
        OPENSSL_cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        state_ = State::Failed;
        result.error = decryptError;
        ratchetWarnings_.append("The authenticated one-time prekey could not be destroyed; reset the secure session");
        return result;
    }
    if (!persistRatchetCheckpoint(&decryptError)) {
        OPENSSL_cleanse(snapshot.data(), static_cast<std::size_t>(snapshot.size()));
        OPENSSL_cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        state_ = State::Failed;
        result.error = decryptError;
        ratchetWarnings_.append("The ratchet checkpoint commit failed after an authenticated frame; reset the secure session");
        return result;
    }
    OPENSSL_cleanse(snapshot.data(), static_cast<std::size_t>(snapshot.size()));
    receiveCounter_ = std::max(receiveCounter_, envelope.counter);
    result.ok = true;
    result.type = envelope.type;
    result.payload = plaintext;
    return result;
}

bool CryptoSession::isEstablished() const {
    std::lock_guard lock(mutex_);
    return state_ == State::Established;
}

QString CryptoSession::safetyCode() const {
    std::lock_guard lock(mutex_);
    return safetyCode_;
}


QByteArray CryptoSession::sessionBinding() const {
    std::lock_guard lock(mutex_);
    if (state_ != State::Established || transcriptHash_.isEmpty()) {
        return {};
    }
    return sha256(QByteArray("GooglePQShare device binding v2") + transcriptHash_ + safetyCode_.toUtf8());
}


std::optional<CryptoSession::MediaKeyMaterial> CryptoSession::mediaKeyMaterial(const QByteArray& callContext, QString* error) const {
    std::lock_guard lock(mutex_);
    if (state_ != State::Established || masterKey_.size() != 32) {
        if (error) {
            *error = "The secure session is not ready to derive media keys";
        }
        return std::nullopt;
    }
    if (callContext.isEmpty() || callContext.size() > 128) {
        if (error) {
            *error = "The media call context is invalid";
        }
        return std::nullopt;
    }
    const QByteArray epochBytes = u64be(mediaEpoch_);
    const QByteArray salt = sha256(QByteArray("GooglePQShare media salt v2") + transcriptHash_ + epochBytes + callContext);
    const auto deriveKey = [&](const QByteArray& direction, const QByteArray& kind) {
        return hkdf(masterKey_, salt, QByteArray("GooglePQShare PQ media AES-256-GCM key v2|") + direction + QByteArray("|") + kind + QByteArray("|") + callContext, 32);
    };
    const auto deriveNonce = [&](const QByteArray& direction, const QByteArray& kind) {
        return hkdf(masterKey_, salt, QByteArray("GooglePQShare PQ media AES-256-GCM nonce v2|") + direction + QByteArray("|") + kind + QByteArray("|") + callContext, 4);
    };
    const QByteArray hostToJoinAudio = deriveKey("host-to-join", "audio");
    const QByteArray joinToHostAudio = deriveKey("join-to-host", "audio");
    const QByteArray hostToJoinVideo = deriveKey("host-to-join", "video");
    const QByteArray joinToHostVideo = deriveKey("join-to-host", "video");
    const QByteArray hostToJoinAudioNonce = deriveNonce("host-to-join", "audio");
    const QByteArray joinToHostAudioNonce = deriveNonce("join-to-host", "audio");
    const QByteArray hostToJoinVideoNonce = deriveNonce("host-to-join", "video");
    const QByteArray joinToHostVideoNonce = deriveNonce("join-to-host", "video");
    if (hostToJoinAudio.size() != 32 || joinToHostAudio.size() != 32 || hostToJoinVideo.size() != 32 || joinToHostVideo.size() != 32 ||
        hostToJoinAudioNonce.size() != 4 || joinToHostAudioNonce.size() != 4 || hostToJoinVideoNonce.size() != 4 || joinToHostVideoNonce.size() != 4) {
        if (error) {
            *error = "Media key derivation failed";
        }
        return std::nullopt;
    }
    MediaKeyMaterial material;
    material.epoch = mediaEpoch_;
    if (role_ == Role::Host) {
        material.sendAudioKey = hostToJoinAudio;
        material.receiveAudioKey = joinToHostAudio;
        material.sendVideoKey = hostToJoinVideo;
        material.receiveVideoKey = joinToHostVideo;
        material.sendAudioNoncePrefix = hostToJoinAudioNonce;
        material.receiveAudioNoncePrefix = joinToHostAudioNonce;
        material.sendVideoNoncePrefix = hostToJoinVideoNonce;
        material.receiveVideoNoncePrefix = joinToHostVideoNonce;
    } else {
        material.sendAudioKey = joinToHostAudio;
        material.receiveAudioKey = hostToJoinAudio;
        material.sendVideoKey = joinToHostVideo;
        material.receiveVideoKey = hostToJoinVideo;
        material.sendAudioNoncePrefix = joinToHostAudioNonce;
        material.receiveAudioNoncePrefix = hostToJoinAudioNonce;
        material.sendVideoNoncePrefix = joinToHostVideoNonce;
        material.receiveVideoNoncePrefix = hostToJoinVideoNonce;
    }
    return material;
}

std::uint64_t CryptoSession::mediaEpoch() const {
    std::lock_guard lock(mutex_);
    return mediaEpoch_;
}



QString CryptoSession::ratchetCheckpointLabel() const {
    const QByteArray role = role_ == Role::Host ? QByteArray("host") : QByteArray("joiner");
    const QByteArray binding = sha256(QByteArray("GooglePQShare/AsyncRatchet/CheckpointLabel/v2\0", 46) + normalizedRoomSecret(roomCode_) + QByteArray("|") + role + QByteArray("|") + transcriptHash_);
    return QStringLiteral("async-ratchet-") + QString::fromLatin1(binding.toHex().left(64));
}

bool CryptoSession::initializeRatchet(QString* error) {
    const QByteArray sessionTag = hmacSha256(masterKey_, QByteArray("GooglePQShare/AsyncRatchet/Session/v2\0", 38) + transcriptHash_);
    checkpointSequence_ = 0;
    checkpointCommitHash_.clear();
    if (vault_) {
        ratchet_.reset();
        const QJsonObject initialized = vault_->initializeRatchetSession(ratchetCheckpointLabel(), masterKey_, sessionTag, role_ == Role::Host ? QStringLiteral("host") : QStringLiteral("joiner"), error);
        checkpointSequence_ = initialized.value("sequence").toVariant().toULongLong();
        checkpointCommitHash_ = initialized.value("commitHash").toString().toLower();
        if (!initialized.value("vaultBrokerOwned").toBool() || checkpointSequence_ == 0 || checkpointCommitHash_.size() != 64) {
            if (error && error->isEmpty()) *error = "The vault broker did not initialize the asynchronous ratchet";
            return false;
        }
        return true;
    }
    ratchet_ = std::make_unique<PostCompromiseRatchet>();
    return ratchet_->initialize(masterKey_, sessionTag, role_ == Role::Host ? PostCompromiseRatchet::Role::Host : PostCompromiseRatchet::Role::Joiner, error);
}

bool CryptoSession::persistRatchetCheckpoint(QString* error) {
    if (!ratchet_ || vault_) {
        if (vault_ && error) *error = "Vault-backed ratchet checkpoints may only be committed inside the vault broker";
        return !vault_;
    }
    return true;
}

QJsonObject CryptoSession::localPrekeyBundle(QString* error) {
    std::lock_guard lock(mutex_);
    if (!vault_ || state_ != State::Established) {
        if (error) *error = "The native vault-backed prekey service is unavailable";
        return {};
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto iterator = localPrekeys_.begin(); iterator != localPrekeys_.end();) {
        if (iterator->expiresAt <= now || !vault_->contains(iterator->handle)) iterator = localPrekeys_.erase(iterator);
        else ++iterator;
    }
    auto publicObject = [](const QString& id, const LocalPrekey& prekey) {
        return QJsonObject{{"id", id}, {"algorithm", "ML-KEM-768"}, {"publicKey", QString::fromLatin1(prekey.publicKey.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))}, {"oneTime", prekey.oneTime}, {"expiresAt", QString::number(prekey.expiresAt)}};
    };
    QString signedId;
    for (auto iterator = localPrekeys_.cbegin(); iterator != localPrekeys_.cend(); ++iterator) if (!iterator->oneTime) { signedId = iterator.key(); break; }
    if (signedId.isEmpty()) {
        const qint64 expiresAt = now + 24LL * 60LL * 60LL * 1000LL;
        const QJsonObject generated = vault_->generateRatchetPrekey((ratchetCheckpointLabel() + "-signed").left(96), false, expiresAt, error);
        const QString id = generated.value("id").toString();
        const QByteArray publicKey = QByteArray::fromBase64(generated.value("publicKey").toString().toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        if (id.size() != 64 || publicKey.size() != static_cast<int>(kem_->length_public_key) || QString::fromLatin1(sha256(publicKey).toHex()) != id) {
            if (error && error->isEmpty()) *error = "The vault broker returned an invalid signed ML-KEM prekey";
            return {};
        }
        const qint64 actualExpiresAt = generated.value("expiresAt").toVariant().toLongLong();
        localPrekeys_.insert(id, LocalPrekey{generated.value("handle").toString(), publicKey, false, actualExpiresAt});
        signedId = id;
    }
    for (int slot = 0; slot < 8; ++slot) {
        const qint64 expiresAt = now + 7LL * 24LL * 60LL * 60LL * 1000LL;
        const QJsonObject generated = vault_->generateRatchetPrekey((ratchetCheckpointLabel() + "-ot-" + QString::number(slot)).left(96), true, expiresAt, error);
        const QString id = generated.value("id").toString();
        const QByteArray encodedPublicKey = generated.value("publicKey").toString().toLatin1();
        const QByteArray publicKey = QByteArray::fromBase64(encodedPublicKey, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        if (id.size() != 64 || publicKey.size() != static_cast<int>(kem_->length_public_key) || publicKey.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encodedPublicKey || QString::fromLatin1(sha256(publicKey).toHex()) != id) {
            if (error && error->isEmpty()) *error = "The vault broker returned an invalid one-time ML-KEM prekey";
            return {};
        }
        const qint64 actualExpiresAt = generated.value("expiresAt").toVariant().toLongLong();
        localPrekeys_.insert(id, LocalPrekey{generated.value("handle").toString(), publicKey, true, actualExpiresAt});
    }
    QJsonArray oneTime;
    for (auto iterator = localPrekeys_.cbegin(); iterator != localPrekeys_.cend(); ++iterator) if (iterator->oneTime && oneTime.size() < 8) oneTime.append(publicObject(iterator.key(), iterator.value()));
    const LocalPrekey signedPrekey = localPrekeys_.value(signedId);
    return {{"version", 1}, {"suite", "GPQ-AsyncRatchet/1+ML-KEM-768"}, {"generatedAt", QString::number(now)}, {"expiresAt", QString::number(signedPrekey.expiresAt)}, {"signedPrekey", publicObject(signedId, signedPrekey)}, {"oneTimePrekeys", oneTime}};
}

bool CryptoSession::setPeerPrekeyBundle(const QJsonObject& bundle, QString* error) {
    std::lock_guard lock(mutex_);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (bundle.value("version").toInt() != 1 || bundle.value("suite").toString() != "GPQ-AsyncRatchet/1+ML-KEM-768" || bundle.value("expiresAt").toVariant().toLongLong() <= now) {
        if (error) *error = "The peer asynchronous-ratchet prekey bundle is invalid or expired";
        return false;
    }
    QVector<PeerPrekey> parsed;
    auto append = [&](const QJsonObject& object, bool expectedOneTime) {
        const QString id = object.value("id").toString().toLower();
        const QByteArray publicKey = QByteArray::fromBase64(object.value("publicKey").toString().toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        const qint64 expiresAt = object.value("expiresAt").toVariant().toLongLong();
        if (object.value("algorithm").toString() != "ML-KEM-768" || object.value("oneTime").toBool() != expectedOneTime || id.size() != 64 || expiresAt <= now || publicKey.size() != static_cast<int>(kem_->length_public_key) || QString::fromLatin1(sha256(publicKey).toHex()) != id) return false;
        parsed.append(PeerPrekey{id, publicKey, expectedOneTime, expiresAt});
        return true;
    };
    if (!append(bundle.value("signedPrekey").toObject(), false)) {
        if (error) *error = "The peer signed ML-KEM prekey is invalid";
        return false;
    }
    const QJsonArray oneTime = bundle.value("oneTimePrekeys").toArray();
    if (oneTime.size() > 16) {
        if (error) *error = "The peer supplied too many one-time prekeys";
        return false;
    }
    for (const QJsonValue& value : oneTime) if (!append(value.toObject(), true)) {
        if (error) *error = "A peer one-time ML-KEM prekey is invalid";
        return false;
    }
    peerPrekeys_ = parsed;
    return true;
}

bool CryptoSession::encapsulateForPeer(QByteArray* ciphertext, QByteArray* sharedSecret, QString* prekeyId, QString* error) {
    if (!ciphertext || !sharedSecret || !prekeyId || peerPrekeys_.isEmpty()) {
        if (error) *error = "No authenticated peer ML-KEM prekey is available";
        return false;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto iterator = peerPrekeys_.begin(); iterator != peerPrekeys_.end();) {
        if (iterator->expiresAt <= now) iterator = peerPrekeys_.erase(iterator);
        else ++iterator;
    }
    if (peerPrekeys_.isEmpty()) {
        if (error) *error = "All authenticated peer ML-KEM prekeys expired";
        return false;
    }
    int selected = 0;
    for (int index = 0; index < peerPrekeys_.size(); ++index) if (peerPrekeys_[index].oneTime) { selected = index; break; }
    const PeerPrekey prekey = peerPrekeys_[selected];
    ciphertext->resize(static_cast<int>(kem_->length_ciphertext));
    sharedSecret->resize(static_cast<int>(kem_->length_shared_secret));
    if (OQS_KEM_encaps(kem_, reinterpret_cast<std::uint8_t*>(ciphertext->data()), reinterpret_cast<std::uint8_t*>(sharedSecret->data()), reinterpret_cast<const std::uint8_t*>(prekey.publicKey.constData())) != OQS_SUCCESS) {
        OPENSSL_cleanse(ciphertext->data(), static_cast<std::size_t>(ciphertext->size()));
        OPENSSL_cleanse(sharedSecret->data(), static_cast<std::size_t>(sharedSecret->size()));
        ciphertext->clear();
        sharedSecret->clear();
        if (error) *error = "ML-KEM-768 ratchet encapsulation failed";
        return false;
    }
    *prekeyId = prekey.id;
    return true;
}

QByteArray CryptoSession::decapsulateLocalPrekey(const QString& prekeyId, const QByteArray& ciphertext, QString* error) {
    if (!vault_ || !localPrekeys_.contains(prekeyId)) {
        if (error) *error = "The ratchet frame references an unavailable or already consumed prekey";
        return {};
    }
    const LocalPrekey prekey = localPrekeys_.value(prekeyId);
    if (prekey.expiresAt <= QDateTime::currentMSecsSinceEpoch()) {
        localPrekeys_.remove(prekeyId);
        if (error) *error = "The ratchet frame references an expired prekey";
        return {};
    }
    return vault_->ratchetDecapsulate(prekey.handle, ciphertext, false, error);
}

bool CryptoSession::consumeLocalPrekey(const QString& prekeyId, QString* error) {
    if (!localPrekeys_.contains(prekeyId)) {
        if (error) *error = "The authenticated ratchet prekey is no longer available";
        return false;
    }
    const LocalPrekey prekey = localPrekeys_.value(prekeyId);
    if (!prekey.oneTime) return true;
    if (!vault_ || !vault_->destroy(prekey.handle)) {
        if (error) *error = "The vault broker could not destroy the consumed one-time ML-KEM prekey";
        return false;
    }
    localPrekeys_.remove(prekeyId);
    return true;
}

QJsonObject CryptoSession::ratchetInfo() const {
    std::lock_guard lock(mutex_);
    QJsonObject value;
    QString statusError;
    if (vault_) value = vault_->ratchetSessionStatus(ratchetCheckpointLabel(), &statusError);
    else if (ratchet_) value = ratchet_->status();
    value.insert("vaultBrokerOwnedActiveState", vault_ != nullptr);
    value.insert("vaultBrokerOwnedCheckpoint", vault_ != nullptr);
    value.insert("checkpointSequence", QString::number(checkpointSequence_));
    value.insert("checkpointCommitHash", checkpointCommitHash_);
    value.insert("localPrekeys", localPrekeys_.size());
    value.insert("peerPrekeys", peerPrekeys_.size());
    value.insert("warnings", QJsonArray::fromStringList(ratchetWarnings_));
    if (!statusError.isEmpty()) value.insert("statusError", statusError);
    return value;
}

QStringList CryptoSession::takeRatchetWarnings() {
    std::lock_guard lock(mutex_);
    QStringList result = ratchetWarnings_;
    ratchetWarnings_.clear();
    return result;
}

void CryptoSession::setMaximumCellPadding(bool enabled) {
    std::lock_guard lock(mutex_);
    if (state_ == State::Fresh) {
        maximumCellPadding_ = enabled;
        fixedCellBytes_ = enabled ? 1048576 : 0;
    }
}

void CryptoSession::setFixedCellPadding(int bytes) {
    std::lock_guard lock(mutex_);
    if (state_ != State::Fresh) return;
    if (bytes == 65536 || bytes == 262144 || bytes == 1048576) {
        fixedCellBytes_ = bytes;
        maximumCellPadding_ = bytes == 1048576;
    }
}

void CryptoSession::setHighPrivacyProfile(int bytes, int intervalMs) {
    std::lock_guard lock(mutex_);
    if (state_ != State::Fresh) return;
    const bool validBytes = bytes == 65536 || bytes == 262144 || bytes == 1048576;
    const bool validInterval = intervalMs == 50 || intervalMs == 100 || intervalMs == 250 || intervalMs == 500;
    if (!validBytes || !validInterval) return;
    highPrivacyRequired_ = true;
    highPrivacyRecordBytes_ = bytes;
    highPrivacyIntervalMs_ = intervalMs;
    fixedCellBytes_ = bytes;
    maximumCellPadding_ = bytes == 1048576;
}

QString CryptoSession::applicationCipherSuite() const {
    return "GPQ-AEAD/3 AES-256-GCM + GPQ-AsyncRatchet/1 + GPQ-Cell/1";
}

QJsonObject CryptoSession::performanceInfo() const {
    const char* cpu = OpenSSL_version(OPENSSL_CPU_INFO);
    return {
        {"applicationCipher", applicationCipherSuite()},
        {"frameFormat", fixedCellBytes_ > 0 ? QString("PQS3 + GPQ-Cell/1 fixed %1-byte random padding").arg(fixedCellBytes_) : "PQS3 + GPQ-Cell/1 bucketed random padding"},
        {"provider", "OpenSSL EVP runtime dispatch"},
        {"opensslVersion", QString::fromLatin1(OpenSSL_version(OPENSSL_VERSION))},
        {"cpuCapabilities", cpu ? QString::fromLatin1(cpu).left(240) : QString("OpenSSL runtime detection")},
        {"contextReuse", true},
        {"postQuantumKex", "ML-KEM-768 + X25519 + periodic ML-KEM-768 asynchronous ratchet"}
    };
}

bool CryptoSession::rekey(const QByteArray& epochSecret, QString* error) {
    std::lock_guard lock(mutex_);
    if (state_ != State::Established || masterKey_.size() != 32 || epochSecret.size() != 32) {
        if (error) {
            *error = "The secure session is not ready for key rotation";
        }
        return false;
    }
    const QByteArray salt = sha256(QByteArray("GooglePQShare epoch salt v2") + transcriptHash_ + epochSecret);
    const QByteArray nextMaster = hkdf(masterKey_, salt, QByteArray("GooglePQShare epoch master v2"), 32);
    const QByteArray hostToJoin = hkdf(nextMaster, salt, QByteArray("GooglePQShare epoch host-to-join AES-256-GCM key v2"), 32);
    const QByteArray joinToHost = hkdf(nextMaster, salt, QByteArray("GooglePQShare epoch join-to-host AES-256-GCM key v2"), 32);
    const QByteArray hostNoncePrefix = hkdf(nextMaster, salt, QByteArray("GooglePQShare epoch host-to-join AES-256-GCM nonce v2"), 4);
    const QByteArray joinNoncePrefix = hkdf(nextMaster, salt, QByteArray("GooglePQShare epoch join-to-host AES-256-GCM nonce v2"), 4);
    if (nextMaster.size() != 32 || hostToJoin.size() != 32 || joinToHost.size() != 32 || hostNoncePrefix.size() != 4 || joinNoncePrefix.size() != 4) {
        if (error) {
            *error = "Session key rotation derivation failed";
        }
        return false;
    }
    OPENSSL_cleanse(masterKey_.data(), static_cast<size_t>(masterKey_.size()));
    OPENSSL_cleanse(sendKey_.data(), static_cast<size_t>(sendKey_.size()));
    OPENSSL_cleanse(receiveKey_.data(), static_cast<size_t>(receiveKey_.size()));
    masterKey_ = nextMaster;
    if (role_ == Role::Host) {
        sendKey_ = hostToJoin;
        receiveKey_ = joinToHost;
        sendNoncePrefix_ = hostNoncePrefix;
        receiveNoncePrefix_ = joinNoncePrefix;
    } else {
        sendKey_ = joinToHost;
        receiveKey_ = hostToJoin;
        sendNoncePrefix_ = joinNoncePrefix;
        receiveNoncePrefix_ = hostNoncePrefix;
    }
    sendCounter_ = 0;
    receiveCounter_ = 0;
    ++mediaEpoch_;
    return true;
}
