#pragma once

#include "AppConfig.hpp"
#include "PeerSession.hpp"
#include "VaultBrokerClient.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QObject>
#include <QString>
#include <mutex>

class BackendBridge final : public QObject {
    Q_OBJECT

public:
    explicit BackendBridge(QObject* parent = nullptr);
    void processLine(const QByteArray& line);
    void reportProtocolError(const QString& message);
    void announceReady();

private:
    void processCommand(const QString& id, const QString& command, const QJsonObject& payload);
    void respond(const QString& id, bool ok, const QJsonObject& data = {}, const QString& error = {});
    void emitEvent(const QString& name, const QJsonObject& payload = {});
    void writeMessage(const QJsonObject& object);
    QJsonObject settingsObject() const;
    QJsonObject verificationObject() const;
    QJsonObject stateObject() const;
    bool requireVerified(const QString& id, const QString& action);
    bool prepareCollaborationEventForWire(const QJsonObject& rendererEvent, QJsonObject* wireEvent, QString* error);
    bool protectIncomingCollaborationEvent(const QJsonObject& wireEvent, QJsonObject* rendererEvent, QString* error);
    void resetVerification();

    AppConfig config_;
    VaultBrokerClient vault_;
    PeerSession session_;
    QString vaultInitializationError_;
    bool localSafetyVerified_ = false;
    bool peerSafetyVerified_ = false;
    QString safetyCode_;
    QString sessionBinding_;
    QString peerName_;
    QString status_ = "Not connected";
    mutable std::mutex outputMutex_;
};
