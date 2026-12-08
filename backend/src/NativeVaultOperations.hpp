#pragma once

#include "SecureKeyVault.hpp"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>

namespace NativeVaultOperations {
QJsonObject nostrPublicKey(SecureKeyVault& vault, const QString& handle, QString* error);
QJsonObject nostrSign(SecureKeyVault& vault, const QString& handle, const QByteArray& digest, QString* error);
QJsonObject deriveNostrSigner(SecureKeyVault& vault, const QString& parentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error);
QJsonObject nip44Encrypt(SecureKeyVault& vault, const QString& handle, const QString& recipientPublicKey, const QByteArray& plaintext, QString* error);
QByteArray nip44Decrypt(SecureKeyVault& vault, const QString& handle, const QString& senderPublicKey, const QByteArray& payload, QString* error);
QJsonObject dhtPublicKey(SecureKeyVault& vault, const QString& handle, const QByteArray& salt, QString* error);
QJsonObject dhtSign(SecureKeyVault& vault, const QString& handle, const QByteArray& value, quint64 sequence, const QByteArray& salt, QString* error);
QJsonObject deriveGroupTransport(SecureKeyVault& vault, const QString& contentParentHandle, const QString& routingParentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error);
QJsonObject sealGroupPayload(SecureKeyVault& vault, const QString& handle, const QByteArray& plaintext, const QJsonObject& metadata, QString* error);
QJsonObject sealHandleForGroup(SecureKeyVault& vault, const QString& groupHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error);
QJsonObject exportGroupIntroduction(SecureKeyVault& vault, const QString& contentHandle, const QString& routingHandle, const QString& bootstrapKemHandle, QString* error);
QString openHandleFromGroup(SecureKeyVault& vault, const QString& groupHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error);
QByteArray openGroupPayload(SecureKeyVault& vault, const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error);
QJsonObject wrapHandleForRecovery(SecureKeyVault& vault, const QString& recoveryHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error);
QString openHandleFromRecovery(SecureKeyVault& vault, const QString& recoveryHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error);
QJsonObject wrapRecoveryRecord(SecureKeyVault& vault, const QString& handle, const QByteArray& record, const QJsonObject& metadata, QString* error);
QByteArray openRecoveryRecord(SecureKeyVault& vault, const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error);
QJsonObject rotateGroupKey(SecureKeyVault& vault, const QString& oldHandle, const QString& routingHandle, const QJsonArray& memberSet, quint64 governanceEpoch, bool persistent, qint64 expiresAt, const QString& label, QString* error);
QJsonObject openGroupKeyPackage(SecureKeyVault& vault, const QString& recipientHandle, const QJsonObject& packageValue, const QByteArray& aad, quint64 expectedKeyVersion, bool persistent, qint64 expiresAt, const QString& label, QString* error);
QByteArray onionCredential(SecureKeyVault& vault, const QString& handle, QString* error);
}
