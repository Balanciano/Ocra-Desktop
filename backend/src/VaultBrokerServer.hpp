#pragma once

#include "SecureKeyVault.hpp"
#include "VaultWindowsPipe.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QHash>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QString>
#include <QTimer>
#include <cstdint>

class VaultBrokerServer final : public QObject {
    Q_OBJECT

public:
    VaultBrokerServer(QString socketName, QString storagePath, qint64 parentPid, QByteArray launchToken, bool connectBack = false, QObject* parent = nullptr);
    bool start(QString* error = nullptr);
    int serve();

private:
    void acceptConnection();
    void readAvailable();
    void processFrame(const QByteArray& frame);
    void processHello(const QJsonObject& object);
    void processRequest(const QJsonObject& object);
    QJsonObject dispatch(const QString& command, const QJsonObject& payload, QString* error);
    bool sendPlain(const QJsonObject& object);
    bool sendAuthenticated(std::uint64_t sequence, bool ok, const QJsonObject& data, const QString& error);
    void terminateClient();
    void purgePendingRatchetReceives();
    bool consumeQuota(const QString& command, qsizetype bytes, QString* error);
    bool allowed(const QString& handle, const QString& operation, QString* error) const;
    void checkParent();

    QString socketName_;
    QString storagePath_;
    qint64 parentPid_ = 0;
    QByteArray launchToken_;
    QByteArray sessionKey_;
    QLocalServer server_;
    QLocalSocket outboundSocket_;
    QLocalSocket* socket_ = nullptr;
#ifdef _WIN32
    HANDLE rawPipe_ = INVALID_HANDLE_VALUE;
#endif
    bool connectBack_ = false;
    QByteArray input_;
    bool processingInput_ = false;
    SecureKeyVault vault_;
    QJsonObject sandboxState_;
    std::uint64_t expectedSequence_ = 1;
    qint64 quotaWindowStartedAt_ = 0;
    std::uint32_t quotaRequests_ = 0;
    std::uint32_t quotaExpensive_ = 0;
    std::uint32_t quotaStateProtection_ = 0;
    std::uint32_t quotaRatchetCheckpoints_ = 0;
    std::uint64_t quotaBytes_ = 0;
    struct PendingRatchetReceive {
        QString label;
        QString direction;
        QByteArray state;
        std::uint64_t expectedSequence = 0;
        QString expectedCommitHash;
        std::uint64_t nextSequence = 0;
        QString nextCommitHash;
        QString consumePrekeyHandle;
        qint64 expiresAt = 0;
    };
    QHash<QString, PendingRatchetReceive> pendingRatchetReceives_;
    bool authenticated_ = false;
    QTimer parentTimer_;
    QTimer writeTimer_;
    QTimer diagnosticTimer_;
    QByteArray lastDiagnostic_;
};
