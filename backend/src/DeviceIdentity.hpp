#pragma once

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <mutex>

#include <oqs/oqs.h>

class DeviceIdentity {
public:
    DeviceIdentity();
    ~DeviceIdentity();

    DeviceIdentity(const DeviceIdentity&) = delete;
    DeviceIdentity& operator=(const DeviceIdentity&) = delete;

    bool isValid() const;
    QString algorithm() const;
    QByteArray publicKey() const;
    QString fingerprint() const;
    QByteArray sign(const QByteArray& message, QString* error = nullptr) const;
    bool verify(const QByteArray& publicKey, const QByteArray& message, const QByteArray& signature, QString* error = nullptr) const;

    bool isTrusted(const QString& fingerprint, const QByteArray& publicKey) const;
    bool trustPeer(const QString& fingerprint, const QByteArray& publicKey, const QString& localLabel, QString* error = nullptr);
    bool removeTrustedPeer(const QString& fingerprint, QString* error = nullptr);
    QJsonArray trustedPeers() const;
    QJsonObject exportRecoveryState() const;
    QJsonObject validateRecoveryState(const QJsonObject& state, QString* error = nullptr) const;
    bool restoreRecoveryState(const QJsonObject& state, QString* error = nullptr);
    bool regenerate(QString* error = nullptr);

private:
    static const char* algorithmName();
    static QString identityPath();
    static QString trustPath();
    static QByteArray sha256(const QByteArray& value);
    static QString normalizedFingerprint(const QString& value);
    static QByteArray protectLocalSecret(const QByteArray& value, QString* error = nullptr);
    static QByteArray unprotectLocalSecret(const QByteArray& value, QString* error = nullptr);
    bool loadOrCreate(QString* error = nullptr);
    bool saveIdentity(QString* error = nullptr) const;
    QJsonArray loadTrustArray() const;
    bool saveTrustArray(const QJsonArray& array, QString* error = nullptr) const;
    bool decodeRecoveryState(const QJsonObject& state, QByteArray* publicKey, QByteArray* secretKey, QString* fingerprint, QJsonArray* trustedPeers, QString* error) const;

    OQS_SIG* signature_ = nullptr;
    QByteArray publicKey_;
    QByteArray secretKey_;
    QString fingerprint_;
    mutable std::mutex mutex_;
};
