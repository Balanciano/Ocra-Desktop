#pragma once
#include "VaultWindowsPipe.hpp"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QString>
#include <cstdint>
#include <mutex>

class VaultBrokerClient final {
public:
    explicit VaultBrokerClient(QString storagePath);
    ~VaultBrokerClient();

    VaultBrokerClient(const VaultBrokerClient&) = delete;
    VaultBrokerClient& operator=(const VaultBrokerClient&) = delete;

    bool initialize(QString* error = nullptr);
    QString generate(const QString& purpose, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QString migrateLegacy(const QString& purpose, QByteArray& secret, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QString derive(const QString& parentHandle, const QString& purpose, const QByteArray& context, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QJsonObject seal(const QString& handle, const QByteArray& plaintext, const QByteArray& aad, QString* error = nullptr);
    QJsonObject wrap(const QString& handle, const QByteArray& wrappingKey, const QByteArray& aad, QString* error = nullptr);
    QString importWrapped(const QString& purpose, const QByteArray& wrappingKey, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QByteArray open(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error = nullptr);
    QByteArray hmacSha256(const QString& handle, const QByteArray& message, QString* error = nullptr);
    QByteArray publicDigest(const QString& handle, const QByteArray& domain, QString* error = nullptr);
    QByteArray kemDecapsulate(const QString& handle, const QByteArray& ciphertext, QString* error = nullptr);
    QJsonObject nostrPublicKey(const QString& handle, QString* error = nullptr);
    QJsonObject nostrSign(const QString& handle, const QByteArray& digest, QString* error = nullptr);
    QJsonObject deriveNostrSigner(const QString& parentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error = nullptr);
    QJsonObject nip44Encrypt(const QString& handle, const QString& recipientPublicKey, const QByteArray& plaintext, QString* error = nullptr);
    QByteArray nip44Decrypt(const QString& handle, const QString& senderPublicKey, const QByteArray& payload, QString* error = nullptr);
    QJsonObject dhtPublicKey(const QString& handle, const QByteArray& salt, QString* error = nullptr);
    QJsonObject dhtSign(const QString& handle, const QByteArray& value, std::uint64_t sequence, const QByteArray& salt, QString* error = nullptr);
    QJsonObject deriveGroupTransport(const QString& contentParentHandle, const QString& routingParentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error = nullptr);
    QJsonObject sealGroupPayload(const QString& handle, const QByteArray& plaintext, const QJsonObject& metadata, QString* error = nullptr);
    QJsonObject sealHandleForGroup(const QString& groupHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error = nullptr);
    QJsonObject exportGroupIntroduction(const QString& contentHandle, const QString& routingHandle, const QString& bootstrapKemHandle, QString* error = nullptr);
    QString openHandleFromGroup(const QString& groupHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error = nullptr);
    QByteArray openGroupPayload(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error = nullptr);
    QJsonObject wrapHandleForRecovery(const QString& recoveryHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error = nullptr);
    QString openHandleFromRecovery(const QString& recoveryHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error = nullptr);
    QJsonObject wrapRecoveryRecord(const QString& handle, const QByteArray& record, const QJsonObject& metadata, QString* error = nullptr);
    QByteArray openRecoveryRecord(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error = nullptr);
    QJsonObject rotateGroupKey(const QString& oldHandle, const QString& routingHandle, const QJsonArray& memberSet, std::uint64_t governanceEpoch, bool persistent, qint64 expiresAt, const QString& label, QString* error = nullptr);
    QJsonObject openGroupKeyPackage(const QString& recipientHandle, const QJsonObject& packageValue, const QByteArray& aad, std::uint64_t expectedKeyVersion, bool persistent, qint64 expiresAt, const QString& label, QString* error = nullptr);
    QByteArray onionCredential(const QString& handle, QString* error = nullptr);
    bool destroy(const QString& handle, QString* error = nullptr);
    std::size_t destroyAll();
    std::size_t lock();
    std::size_t purgeExpired();
    bool contains(const QString& handle, QString* error = nullptr) const;
    QString findHandle(const QString& purpose, const QString& label) const;
    QJsonObject status() const;
    QJsonObject antiRollbackGet(const QString& name, QString* error = nullptr) const;
    bool antiRollbackAdvance(const QString& name, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, QString* error = nullptr);
    QJsonObject initializeRatchetSession(const QString& label, const QByteArray& masterKey, const QByteArray& sessionTag, const QString& role, QString* error = nullptr);
    QJsonObject ratchetSessionStatus(const QString& label, QString* error = nullptr) const;
    QJsonObject prepareRatchetSend(const QString& label, const QByteArray& sharedSecret, QString* error = nullptr);
    QJsonObject commitRatchetSend(const QString& transactionId, QString* error = nullptr);
    bool abortRatchetSend(const QString& transactionId, QString* error = nullptr);
    QJsonObject prepareRatchetReceive(const QString& label, std::uint64_t epoch, std::uint64_t counter, const QByteArray& sharedSecret, const QString& consumePrekeyHandle = QString(), QString* error = nullptr);
    QJsonObject commitRatchetReceive(const QString& transactionId, QString* error = nullptr);
    bool abortRatchetReceive(const QString& transactionId, QString* error = nullptr);
    QJsonObject generateRatchetPrekey(const QString& label, bool oneTime, qint64 expiresAt, QString* error = nullptr);
    QByteArray ratchetDecapsulate(const QString& handle, const QByteArray& ciphertext, bool destroyAfterUse, QString* error = nullptr);

private:
    QJsonObject request(const QString& command, const QJsonObject& payload, QString* error) const;
    bool launch(QString* error);
    bool authenticate(QString* error);
    bool writeFrame(const QByteArray& value, QString* error) const;
    QByteArray readFrame(QString* error, int timeoutMs = 15000) const;
    void stop();
    bool connected() const;
    QString childDiagnostics() const;

    QString storagePath_;
    QString socketName_;
    QByteArray launchToken_;
    QByteArray sessionKey_;
    mutable std::uint64_t sequence_ = 0;
    mutable std::mutex mutex_;
    mutable QLocalSocket directSocket_;
    mutable QLocalSocket* socket_ = nullptr;
#ifdef _WIN32
    HANDLE rawPipe_ = INVALID_HANDLE_VALUE;
#endif
    QLocalServer listener_;
    mutable QProcess process_;
    bool initialized_ = false;
    bool vaultInitialized_ = false;
};
