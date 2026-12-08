#pragma once

#include <QByteArray>
#include <QString>
#include <QJsonObject>
#include <QHash>
#include <QStringList>
#include <QVector>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

class VaultBrokerClient;
class PostCompromiseRatchet;

#include <openssl/evp.h>
#include <oqs/oqs.h>

class CryptoSession {
public:
    enum class Role {
        Host,
        Joiner
    };

    struct HandshakeResult {
        bool ok = false;
        bool established = false;
        std::optional<QByteArray> reply;
        QString error;
    };

    struct DecryptedFrame {
        bool ok = false;
        std::uint8_t type = 0;
        QByteArray payload;
        QString error;
    };

    struct MediaKeyMaterial {
        QByteArray sendAudioKey;
        QByteArray receiveAudioKey;
        QByteArray sendVideoKey;
        QByteArray receiveVideoKey;
        QByteArray sendAudioNoncePrefix;
        QByteArray receiveAudioNoncePrefix;
        QByteArray sendVideoNoncePrefix;
        QByteArray receiveVideoNoncePrefix;
        std::uint64_t epoch = 0;
    };

    CryptoSession(Role role, const QString& roomCode, VaultBrokerClient* vault = nullptr);
    ~CryptoSession();

    CryptoSession(const CryptoSession&) = delete;
    CryptoSession& operator=(const CryptoSession&) = delete;

    QByteArray beginHandshake();
    HandshakeResult handleHandshakeMessage(const QByteArray& message);
    QByteArray encrypt(std::uint8_t type, const QByteArray& payload, QString* error = nullptr);
    DecryptedFrame decrypt(const QByteArray& frame);
    bool isEstablished() const;
    QString safetyCode() const;
    QByteArray sessionBinding() const;
    std::optional<MediaKeyMaterial> mediaKeyMaterial(const QByteArray& callContext, QString* error = nullptr) const;
    std::uint64_t mediaEpoch() const;
    QString applicationCipherSuite() const;
    QJsonObject performanceInfo() const;
    bool rekey(const QByteArray& epochSecret, QString* error = nullptr);
    void setMaximumCellPadding(bool enabled);
    void setFixedCellPadding(int bytes);
    void setHighPrivacyProfile(int bytes, int intervalMs);
    QJsonObject localPrekeyBundle(QString* error = nullptr);
    bool setPeerPrekeyBundle(const QJsonObject& bundle, QString* error = nullptr);
    QJsonObject ratchetInfo() const;
    QStringList takeRatchetWarnings();

private:
    enum class State {
        Fresh,
        HelloSent,
        ResponseSent,
        Established,
        Failed
    };

    static QByteArray randomBytes(int size);
    static QByteArray sha256(const QByteArray& data);
    static QByteArray hmacSha256(const QByteArray& key, const QByteArray& data);
    static QByteArray hkdf(const QByteArray& key, const QByteArray& salt, const QByteArray& info, int size);
    static QByteArray base64Decode(const QString& value, bool* ok);
    static QString base64Encode(const QByteArray& value);
    static QByteArray u32be(std::uint32_t value);
    static std::uint32_t readU32be(const char* data);
    static QByteArray u64be(std::uint64_t value);
    QByteArray padApplicationPayload(const QByteArray& payload, int headerBytes, QString* error) const;
    QByteArray trafficProfileTranscript() const;
    static QByteArray unpadApplicationPayload(const QByteArray& padded, QString* error);
    static QByteArray ratchetKey(const QByteArray& key, std::uint64_t counter, const QByteArray& ciphertext);
    static std::uint64_t readU64be(const char* data);

    bool createX25519Key(QString* error);
    QByteArray x25519Public(QString* error) const;
    QByteArray x25519Shared(const QByteArray& peerPublic, QString* error) const;
    bool deriveSessionKeys(const QByteArray& kemShared, const QByteArray& xShared, const QByteArray& transcriptHash, QString* error);
    QByteArray confirmation(const QByteArray& label) const;
    QString computeSafetyCode() const;
    QByteArray encryptAead(const QByteArray& key, const QByteArray& nonce, const QByteArray& aad, const QByteArray& plaintext, QString* error);
    QByteArray decryptAead(const QByteArray& key, const QByteArray& nonce, const QByteArray& aad, const QByteArray& ciphertextAndTag, QString* error);
    bool initializeRatchet(QString* error);
    bool persistRatchetCheckpoint(QString* error);
    bool encapsulateForPeer(QByteArray* ciphertext, QByteArray* sharedSecret, QString* prekeyId, QString* error);
    QByteArray decapsulateLocalPrekey(const QString& prekeyId, const QByteArray& ciphertext, QString* error);
    bool consumeLocalPrekey(const QString& prekeyId, QString* error);
    QString ratchetCheckpointLabel() const;

    struct LocalPrekey {
        QString handle;
        QByteArray publicKey;
        bool oneTime = false;
        qint64 expiresAt = 0;
    };

    struct PeerPrekey {
        QString id;
        QByteArray publicKey;
        bool oneTime = false;
        qint64 expiresAt = 0;
    };

    Role role_;
    QString roomCode_;
    State state_ = State::Fresh;
    OQS_KEM* kem_ = nullptr;
    EVP_PKEY* x25519Key_ = nullptr;
    EVP_CIPHER_CTX* encryptCtx_ = nullptr;
    EVP_CIPHER_CTX* decryptCtx_ = nullptr;
    QByteArray kemPublic_;
    QByteArray kemSecret_;
    QByteArray hostNonce_;
    QByteArray joinerNonce_;
    QByteArray helloMessage_;
    QByteArray transcriptHash_;
    QByteArray masterKey_;
    QByteArray sendKey_;
    QByteArray receiveKey_;
    QByteArray sendNoncePrefix_;
    QByteArray receiveNoncePrefix_;
    QString safetyCode_;
    std::uint64_t sendCounter_ = 0;
    std::uint64_t receiveCounter_ = 0;
    std::uint64_t mediaEpoch_ = 0;
    VaultBrokerClient* vault_ = nullptr;
    std::unique_ptr<PostCompromiseRatchet> ratchet_;
    QHash<QString, LocalPrekey> localPrekeys_;
    QVector<PeerPrekey> peerPrekeys_;
    std::uint64_t checkpointSequence_ = 0;
    QString checkpointCommitHash_;
    QStringList ratchetWarnings_;
    bool maximumCellPadding_ = false;
    int fixedCellBytes_ = 0;
    bool highPrivacyRequired_ = false;
    int highPrivacyRecordBytes_ = 0;
    int highPrivacyIntervalMs_ = 0;
    mutable std::mutex mutex_;
};
