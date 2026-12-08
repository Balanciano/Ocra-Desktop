#pragma once

#include "AppConfig.hpp"
#include "CryptoSession.hpp"
#include "DeviceIdentity.hpp"

#include <QByteArray>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>
#include <QHostAddress>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QNetworkProxy>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QVector>
#include <QUdpSocket>
#include <QUuid>
#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <rtc/rtc.hpp>

class VaultBrokerClient;

class PeerSession : public QObject {
    Q_OBJECT

public:
    explicit PeerSession(VaultBrokerClient* vault = nullptr, QObject* parent = nullptr);
    ~PeerSession() override;

    bool createOffer(const AppConfig& config, QString* error = nullptr);
    bool createOnionOffer(const AppConfig& config,
                          const QString& onionAddress,
                          int onionVirtualPort,
                          int localListenPort,
                          bool multiplexGateway,
                          QString* inviteCode = nullptr,
                          QString* error = nullptr);
    bool joinOnion(const AppConfig& config, const QString& inviteCode, QString* error = nullptr);
    bool createAnswer(const AppConfig& config, const QString& offerCode, QString* error = nullptr);
    bool applyAnswer(const QString& answerCode, QString* error = nullptr);
    void stop();
    void panicWipe();

    bool offerFile(const QString& path,
                   const QString& kind,
                   const QString& mime,
                   int width,
                   int height,
                   const QString& requestedTransferId,
                   const QString& expectedSha256,
                   const QString& detectedType,
                   const QString& extension,
                   bool extensionMismatch,
                   const QString& risk,
                   QString* transferId = nullptr,
                   QString* error = nullptr);
    bool acceptIncoming(const QString& transferId, QString* error = nullptr);
    void rejectIncoming(const QString& transferId);
    bool setTransferPaused(const QString& transferId, bool paused, QString* error = nullptr);

    bool sendChatMessage(const QString& text, int expiresSeconds, const QString& replyTo, QString* messageId = nullptr, QString* sentAt = nullptr, QString* error = nullptr);
    bool editChatMessage(const QString& messageId, const QString& text, QString* editedAt = nullptr, QString* error = nullptr);
    bool reactToMessage(const QString& messageId, const QString& emoji, bool add, QString* error = nullptr);
    bool sendTypingIndicator(bool typing, QString* error = nullptr);
    bool sendReadReceipt(const QString& messageId, QString* error = nullptr);
    bool sendCollaborationEvent(const QJsonObject& event, QString* error = nullptr);

    bool sendSafetyConfirmation(bool verified, QString* error = nullptr);
    bool sendMediaSignal(const QJsonObject& signal, QString* error = nullptr);
    bool sendOnionMediaChunk(const QJsonObject& metadata, const QByteArray& data, QString* error = nullptr);
    bool setCallActive(bool active, const QString& callId = {}, QString* error = nullptr);

    bool offerLocalLink(const QJsonObject& profile, QString* shareId = nullptr, QString* error = nullptr);
    bool acceptLocalLink(const QString& shareId, const QJsonObject& mountOptions, QString* error = nullptr);
    bool rejectLocalLink(const QString& shareId, QString* error = nullptr);
    bool revokeLocalLink(const QString& shareId, QString* error = nullptr);
    bool approveLocalLinkConnection(const QString& shareId, const QString& streamId, bool approve, QString* error = nullptr);

    bool trustCurrentPeer(const QString& localLabel, QString* error = nullptr);
    bool removeTrustedPeer(const QString& fingerprint, QString* error = nullptr);
    QJsonArray trustedPeers() const;
    QJsonObject deviceIdentityInfo() const;
    QJsonObject signIdentityTransparency(const QByteArray& message, QString* error = nullptr) const;
    bool verifyIdentityTransparency(const QByteArray& publicKey, const QByteArray& message, const QByteArray& signature, QString* error = nullptr) const;
    QJsonObject exportRecoveryIdentity() const;
    QJsonObject validateRecoveryIdentity(const QJsonObject& state, QString* error = nullptr) const;
    bool restoreRecoveryIdentity(const QJsonObject& state, QString* error = nullptr);
    bool regenerateDeviceIdentity(QString* error = nullptr);

    bool proposeKeyRotation(int hours, QString* proposalId = nullptr, QString* error = nullptr);
    bool voteKeyRotation(const QString& proposalId, bool accept, QString* error = nullptr);
    QJsonObject keyRotationInfo() const;

    bool requestConnectionTest(QString* testId = nullptr, QString* error = nullptr);
    QJsonObject diagnostics() const;
    QJsonObject mediaKeyMaterial(const QString& callId, QString* error = nullptr) const;
    quint64 mediaEpoch() const;
    bool isSecure() const;
    int onionLocalListenPort() const;
    bool usesOnionMultiplex() const;

signals:
    void statusChanged(const QString& status);
    void logMessage(const QString& message);
    void localConnectionCodeReady(const QString& code, bool answer);
    void secureEstablished(const QString& safetyCode, const QString& sessionBinding);
    void peerIdentityReceived(const QString& displayName);
    void peerDeviceIdentityChanged(const QString& fingerprint, bool signatureValid, bool trusted, bool changed, const QString& algorithm);
    void peerSafetyVerificationChanged(bool verified);
    void chatEventReceived(const QJsonObject& event);
    void mediaSignalReceived(const QJsonObject& signal);
    void onionMediaChunkReceived(const QJsonObject& metadata, const QByteArray& data);
    void disconnected();
    void incomingFileOffered(const QJsonObject& offer);
    void transferProgress(const QString& transferId, const QString& fileName, qint64 completed, qint64 total, bool sending, const QString& kind, qint64 wireBytes);
    void transferStateChanged(const QString& transferId, const QString& fileName, bool sending, bool paused, const QString& detail);
    void transferFinished(const QString& transferId, const QString& fileName, const QString& path, bool sending, bool verified, const QString& detail, const QString& kind, const QString& mime, int width, int height);
    void localLinkOffered(const QJsonObject& offer);
    void localLinkStateChanged(const QJsonObject& state);
    void localLinkRemoved(const QString& shareId, const QString& detail);
    void localLinkAudit(const QJsonObject& event);
    void localLinkPresenceRequired(const QJsonObject& request);
    void keyRotationProposalReceived(const QString& proposalId, int hours);
    void keyRotationStateChanged(const QJsonObject& state);
    void diagnosticsUpdated(const QJsonObject& diagnostics);

private:
    enum class Role {
        None,
        Host,
        Joiner
    };

    struct SignalCandidate {
        std::string candidate;
        std::string mid;
    };

    struct SignalBundle {
        QString kind;
        QString sessionId;
        QString sessionSecret;
        std::string sdp;
        std::string descriptionType;
        std::vector<SignalCandidate> candidates;
    };

    static constexpr qint64 SeedPieceBytes = 1024LL * 1024LL;
    static constexpr qint64 SeedBlockBytes = 256LL * 1024LL;

    struct OutgoingTransfer {
        QString id;
        QString path;
        QString name;
        QString kind = "file";
        QString mime;
        QString expectedSha256;
        QString detectedType;
        QString extension;
        QString risk;
        bool extensionMismatch = false;
        int width = 0;
        int height = 0;
        qint64 size = 0;
        qint64 modifiedAt = 0;
        bool accepted = false;
        bool active = false;
        bool completionSent = false;
        bool localPaused = false;
        bool peerPaused = false;
        qint64 acknowledged = 0;
        qint64 wireBytes = 0;
        qint64 startedAt = 0;
        qint64 peerDownloadLimitKbps = 0;
        int pieceRetries = 0;
    };

    struct CompletedIncomingTransfer {
        QString id;
        QString senderHash;
        bool verified = false;
        QString detail;
        qint64 finishedAtMs = 0;
    };

    struct IncomingTransfer {
        QString id;
        QString name;
        QString path;
        QString partialPath;
        QString manifestPath;
        QString kind = "file";
        QString mime;
        QString expectedSha256;
        QString detectedType;
        QString extension;
        QString risk;
        bool extensionMismatch = false;
        int width = 0;
        int height = 0;
        qint64 size = 0;
        qint64 received = 0;
        qint64 wireBytes = 0;
        qint64 lastProgressAt = 0;
        bool localPaused = false;
        bool peerPaused = false;
        QByteArray pieceBuffer;
        QStringList pieceHashes;
        std::unique_ptr<QFile> file;
        std::unique_ptr<QCryptographicHash> hash;
    };

    struct LocalShare {
        QString id;
        QString label;
        QString protocol = "tcp";
        QString targetAddress = "127.1.0.1";
        QStringList allowedAddresses{"127.1.0.1", "::1"};
        int targetPort = 0;
        int localPort = 0;
        int maxConnections = 8;
        int activeConnections = 0;
        qint64 bandwidthKbps = 0;
        int idleTimeoutSeconds = 300;
        qint64 expiresAt = 0;
        bool oneUse = false;
        bool used = false;
        bool outgoing = false;
        bool requireUserPresence = true;
        QString capabilityToken;
        QString sourceKind = "contact";
        QString sourceFingerprint;
        QString sourceGroupId;
        QString status;
        int connectionsOpened = 0;
        int connectionsDenied = 0;
        qint64 bytesUp = 0;
        qint64 bytesDown = 0;
        qint64 lastUsedAt = 0;
        qint64 lastStateEmitAt = 0;
        qint64 budgetUpdatedAt = 0;
        double budgetBytes = 0.0;
        qint64 receiveBudgetUpdatedAt = 0;
        double receiveBudgetBytes = 0.0;
        QPointer<QTcpServer> server;
        QPointer<QUdpSocket> udpServer;
    };

    struct TunnelStream {
        QString id;
        QString shareId;
        QString protocol = "tcp";
        QPointer<QTcpSocket> socket;
        QPointer<QUdpSocket> udpSocket;
        QHostAddress udpReturnAddress;
        quint16 udpReturnPort = 0;
        bool opened = false;
        bool closing = false;
        QByteArray pendingDatagram;
        qint64 createdAt = 0;
        qint64 lastActivityAt = 0;
    };


    struct PendingLocalLinkOpen {
        QString shareId;
        QString streamId;
        QString protocol;
        qint64 expiresAt = 0;
    };

    struct RotationProposal {
        QString id;
        int hours = 1;
        bool outgoing = false;
        qint64 createdAt = 0;
    };

    bool initialize(const AppConfig& config, Role role, const QString& sessionId, const QString& sessionSecret, QString* error, bool createWebRtc = true);
    bool ensureVaultReadyForHandshake(QString* error = nullptr);
    void createPeerConnection();
    bool createNegotiatedDataChannel(QString* error = nullptr);
    void attachDataChannel(const std::shared_ptr<rtc::DataChannel>& channel);
    void attachOnionSocket(QTcpSocket* socket);
    void connectOnionJoiner();
    bool scheduleOnionReconnect(QAbstractSocket::SocketError error);
    void handleOnionReadyRead();
    void handleOnionDisconnected();
    bool sendOnionFrame(std::uint8_t kind, const QByteArray& payload, QString* error = nullptr);
    void flushOnionWriteQueue();
    void clearOnionWriteQueue();
    bool sendOnionMultiplexHeader(QString* error = nullptr);
    QString buildOnionInvite(QString* error = nullptr) const;
    bool parseOnionInvite(const QString& code,
                          QString* onionAddress,
                          int* onionPort,
                          QString* sessionId,
                          QString* sessionSecret,
                          bool* multiplexGateway,
                          QString* error = nullptr) const;
    void handleDataChannelOpen();
    void handleTextMessage(const QByteArray& message);
    void handleBinaryMessage(const QByteArray& message);
    void deliverDecryptedFrame(std::uint8_t type, const QByteArray& payload);
    void handleHighPrivacyRecord(const QByteArray& payload);
    void handleControlMessage(const QByteArray& payload);
    void handleChatMessage(const QByteArray& payload);
    void handleMediaSignal(const QByteArray& payload);
    void handleOnionMediaChunk(const QByteArray& payload);
    void handleFileChunk(const QByteArray& payload);
    void handleTunnelData(const QByteArray& payload);
    bool sendText(const QByteArray& message);
    bool sendEncrypted(std::uint8_t type, const QByteArray& payload, QString* error = nullptr);
    bool transmitEncryptedFrame(std::uint8_t type, const QByteArray& encrypted, QString* error = nullptr);
    bool highPrivacyEnabled() const;
    int secureRandomRange(int minimum, int maximum) const;
    qint64 highPrivacyNotBefore() const;
    QByteArray buildHighPrivacyEnvelope(std::uint8_t originalType, const QByteArray& messageId, std::uint32_t index, std::uint32_t count, std::uint32_t totalSize, const QByteArray& chunk) const;
    QByteArray buildHighPrivacyCoverEnvelope() const;
    bool enqueueHighPrivacyLogicalFrame(std::uint8_t type, const QByteArray& payload, QString* error = nullptr, bool applyDeliveryDelay = true);
    bool enqueueHighPrivacyPaddingRecords(int count, QString* error = nullptr);
    void flushHighPrivacyMetadata();
    void sendHighPrivacyStopPadding();
    void constantCadenceTick();
    bool sendControl(const QJsonObject& object, QString* error = nullptr);
    bool sendChatEvent(const QJsonObject& object, QString* error = nullptr);
    bool sendTunnelData(const QString& streamId, const QByteArray& data, QString* error = nullptr);
    void storeLocalDescription(const rtc::Description& description);
    void storeLocalCandidate(const rtc::Candidate& candidate);
    void markGatheringComplete();
    void maybeEmitLocalConnectionCode();
    QString buildConnectionCodeLocked(QString* error) const;
    static std::optional<SignalBundle> parseConnectionCode(const QString& code, const QString& expectedKind, const QString& expectedSessionId, const QString& expectedSecret, QString* error);
    static QJsonObject signalObject(const SignalBundle& bundle, bool includeSecret);
    static QByteArray canonicalSignalJson(const SignalBundle& bundle, bool includeSecret);
    static QByteArray hmacSha256(const QByteArray& key, const QByteArray& data);
    static QString randomBase32(int characters);
    static bool constantTimeEqual(const QByteArray& left, const QByteArray& right);
    bool applyRemoteBundle(const SignalBundle& bundle, QString* error);

    void sendDeviceIdentity();
    void handleDeviceIdentity(const QJsonObject& object);
    QByteArray identityBinding() const;

    void startOutgoingTransfer();
    void pumpOutgoingTransfer();
    void wakeOutgoingTransferPump();
    void retryOutgoingCompletion(const QString& transferId, int attempt);
    void resetOutgoingTransferIo();
    void failOutgoingTransfer(const OutgoingTransfer& transfer, const QString& detail);
    QString uniqueReceivePath(const QString& fileName, const QString& kind) const;
    static QString safeFileName(const QString& fileName);
    QString transferStateDirectory() const;
    QString incomingManifestPath(const QString& transferId) const;
    QString incomingPartialPath(const QString& transferId, const QString& fileName) const;
    bool loadIncomingCheckpoint(IncomingTransfer& transfer, QString* detail = nullptr);
    bool saveIncomingCheckpoint(const IncomingTransfer& transfer, QString* error = nullptr) const;
    void removeIncomingCheckpoint(const IncomingTransfer& transfer);
    bool initializeIncomingHash(IncomingTransfer& transfer, QString* error = nullptr);
    qint64 effectiveUploadLimitBytesPerSecond(qint64 peerDownloadLimitKbps) const;
    bool transferBudgetAllows(qint64 bytes, qint64 peerDownloadLimitKbps);

    static QByteArray u32be(std::uint32_t value);
    static std::uint32_t readU32be(const char* data);
    static QByteArray u64be(std::uint64_t value);
    static std::uint64_t readU64be(const char* data);
    static bool validUuid(const QString& value);
    static bool validateMediaSignalObject(const QJsonObject& signal, QString* error = nullptr);
    static int validPort(int value);
    static bool validRotationHours(int value);
    static QString safeLinkLabel(const QString& value);
    static QString safeTargetAddress(const QString& value);
    static qint64 boundedLinkExpiry(int minutes);

    void handleLocalLinkControl(const QJsonObject& object);
    void createTunnelListener(LocalShare& share, QString* error);
    void createUdpListener(LocalShare& share, QString* error);
    void openTunnelTarget(const QString& shareId, const QString& streamId);
    void openUdpTarget(const QString& shareId, const QString& streamId);
    void attachTunnelSocket(const QString& shareId, const QString& streamId, QTcpSocket* socket, bool opened);
    void attachUdpSocket(const QString& shareId, const QString& streamId, QUdpSocket* socket, bool opened, const QHostAddress& returnAddress = {}, quint16 returnPort = 0);
    void onTunnelSocketReadyRead(const QString& streamId);
    void onUdpSocketReadyRead(const QString& streamId);
    void onUdpListenerReadyRead(const QString& shareId);
    void closeTunnelStream(const QString& streamId, bool notifyPeer, const QString& reason = {});
    void closeLocalShare(const QString& shareId, bool notifyPeer, const QString& reason = {});
    void clearLocalLinks(bool notifyPeer);
    void expireLocalLinks();
    void emitLocalLinkState(const LocalShare& share, const QString& detail = {});
    void emitLocalLinkAudit(const LocalShare& share, const QString& action, const QString& detail = {});
    void emitLocalLinkCountersIfDue(LocalShare& share);
    bool localLinkSourceAllowed(const LocalShare& share) const;
    bool localLinkTokenMatches(const LocalShare& share, const QString& token) const;
    bool beginLocalLinkOpen(const QString& shareId, const QString& streamId, const QString& protocol, const QString& token);
    qint64 availableLinkBudget(LocalShare& share);
    qint64 availableLinkReceiveBudget(LocalShare& share);

    void handleRotationControl(const QJsonObject& object);
    void rotationTimerTick();
    bool commitRotation(int hours, const QString& reason, QString* error = nullptr);
    void updateRotationState(const QString& status);

    void invokeLog(const QString& message);
    void invokeStatus(const QString& status);

    Role role_ = Role::None;
    AppConfig config_;
    VaultBrokerClient* vault_ = nullptr;
    DeviceIdentity identity_;
    QString sessionId_;
    QString sessionSecret_;
    QString peerDisplayName_;
    QString peerFingerprint_;
    QByteArray peerIdentityPublicKey_;
    bool peerIdentitySignatureValid_ = false;
    bool peerIdentityTrusted_ = false;
    std::shared_ptr<rtc::PeerConnection> peerConnection_;
    std::shared_ptr<rtc::DataChannel> dataChannel_;
    QPointer<QTcpServer> onionServer_;
    QPointer<QTcpSocket> onionSocket_;
    QByteArray onionReadBuffer_;
    std::deque<QByteArray> onionWriteQueue_;
    qsizetype onionWriteOffset_ = 0;
    qint64 onionWriteQueueBytes_ = 0;
    bool onionWriteFlushActive_ = false;
    QString onionAddress_;
    int onionVirtualPort_ = 0;
    int onionLocalListenPort_ = 0;
    bool onionTransport_ = false;
    bool onionMultiplex_ = false;
    QTimer onionReconnectTimer_;
    QTimer onionConnectDeadlineTimer_;
    qint64 onionConnectDeadlineMs_ = 0;
    int onionReconnectAttempts_ = 0;
    std::unique_ptr<CryptoSession> crypto_;

    QTimer transferPumpTimer_;
    std::unique_ptr<QFile> outgoingFile_;
    std::unique_ptr<QCryptographicHash> outgoingHash_;
    qint64 outgoingOffset_ = 0;
    qint64 outgoingHashedUntil_ = 0;
    qint64 outgoingLastProgressAt_ = 0;
    QElapsedTimer outgoingAckWait_;
    qint64 transferBudgetUpdatedAt_ = 0;
    double transferBudgetBytes_ = 0.0;
    QByteArray outgoingPiece_;
    QByteArray outgoingCompressionBuffer_;
    QByteArray outgoingPieceHash_;
    qint64 outgoingPieceIndex_ = 0;
    qint64 outgoingPieceOffset_ = 0;
    bool outgoingPieceAwaitingAck_ = false;

    std::atomic<bool> stopping_{false};
    std::atomic<bool> secure_{false};
    std::atomic<bool> remoteDescriptionApplied_{false};
    std::atomic<bool> callActive_{false};
    QString activeCallId_;
    mutable std::mutex sessionMutex_;
    QString handshakeError_;
    std::mutex sendMutex_;
    mutable std::mutex signalingMutex_;
    std::mutex transferMutex_;
    std::optional<std::string> localSdp_;
    std::optional<std::string> localDescriptionType_;
    std::vector<SignalCandidate> localCandidates_;
    bool gatheringComplete_ = false;
    bool localCodeEmitted_ = false;

    qint64 chatRateWindowStartMs_ = 0;
    int chatRateCount_ = 0;
    qint64 chatRateLogAtMs_ = 0;
    QSet<QString> sentMessageIds_;
    QSet<QString> receivedMessageIds_;
    qint64 lastTypingSentAt_ = 0;

    std::optional<OutgoingTransfer> outgoing_;
    std::unique_ptr<IncomingTransfer> incoming_;
    std::optional<CompletedIncomingTransfer> recentCompletedIncoming_;

    std::unordered_map<std::string, LocalShare> localShares_;
    std::unordered_map<std::string, TunnelStream> tunnelStreams_;
    std::unordered_map<std::string, PendingLocalLinkOpen> pendingLocalLinkOpens_;
    QTimer localLinkTimer_;

    struct PendingCipherFrame { std::uint8_t type = 127; QByteArray encrypted; };
    struct PendingPrivacyRecord { QByteArray envelope; qint64 notBeforeMs = 0; };
    struct IncomingPrivacyMessage {
        std::uint8_t originalType = 0;
        std::uint32_t fragmentCount = 0;
        std::uint32_t totalSize = 0;
        qint64 createdAtMs = 0;
        std::uint32_t receivedCount = 0;
        qint64 receivedBytes = 0;
        QVector<QByteArray> fragments;
    };
    QTimer coverTrafficTimer_;
    QTimer constantCadenceTimer_;
    mutable std::mutex constantQueueMutex_;
    std::deque<PendingCipherFrame> constantQueue_;
    qint64 constantQueueBytes_ = 0;
    std::deque<PendingPrivacyRecord> highPrivacyQueue_;
    qint64 highPrivacyQueueBytes_ = 0;
    qint64 highPrivacyLastCongestionLogAt_ = 0;
    QHash<QString, IncomingPrivacyMessage> incomingPrivacyMessages_;
    QHash<QString, QString> pendingPrivacyReceipts_;
    std::optional<bool> pendingPrivacyTyping_;
    qint64 highPrivacyMetadataDueAt_ = 0;
    int highPrivacyStartPaddingRemaining_ = 0;
    int highPrivacyCallStartPaddingRemaining_ = 0;
    bool suppressStopPadding_ = false;
    QTimer keyRotationTimer_;
    int agreedRotationHours_ = 1;
    qint64 nextRotationAt_ = 0;
    std::optional<RotationProposal> rotationProposal_;
    QString pendingRotationAckId_;
    qint64 pendingRotationAckDeadline_ = 0;

    qint64 lastDiagnosticPingSentAt_ = 0;
    QString lastDiagnosticPingId_;
    qint64 lastDiagnosticRttMs_ = -1;
    QHash<QString, quint64> incomingOnionMediaSequences_;
    QHash<QString, QString> incomingOnionMediaMimes_;
    QHash<QString, quint64> outgoingOnionMediaSequences_;
    qint64 incomingOnionMediaRateWindowStartMs_ = 0;
    qint64 incomingOnionMediaRateBytes_ = 0;
    int incomingOnionMediaRateChunks_ = 0;
    qint64 outgoingOnionMediaRateWindowStartMs_ = 0;
    qint64 outgoingOnionMediaRateBytes_ = 0;
    int outgoingOnionMediaRateChunks_ = 0;
};
