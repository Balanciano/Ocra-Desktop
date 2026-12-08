#include "../PeerSession.hpp"
#include "../VaultBrokerClient.hpp"
#include "../SandboxPaths.hpp"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QMetaObject>
#include <QNetworkDatagram>
#include <QPointer>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QHostAddress>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <zstd.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <exception>
#include <limits>
#include <iterator>
#include <stdexcept>
#include <utility>
#include <thread>
#include <variant>

PeerSession::PeerSession(VaultBrokerClient* vault, QObject* parent)
    : QObject(parent), vault_(vault) {
    localLinkTimer_.setInterval(1000);
    connect(&localLinkTimer_, &QTimer::timeout, this, &PeerSession::expireLocalLinks);
    localLinkTimer_.start();
    transferPumpTimer_.setTimerType(Qt::PreciseTimer);
    connect(&transferPumpTimer_, &QTimer::timeout, this, &PeerSession::pumpOutgoingTransfer);
    coverTrafficTimer_.setSingleShot(false);
    connect(&coverTrafficTimer_, &QTimer::timeout, this, [this] {
        if (!secure_ || stopping_ || config_.trafficCamouflage == "off") return;
        // Cover traffic must never starve real messages on a slow Tor circuit.
        // If either our bounded queue or Qt's socket buffer is still draining,
        // skip this optional cover cell and let application/control traffic pass.
        if (onionTransport_) {
            if (!onionSocket_ || onionSocket_->state() != QAbstractSocket::ConnectedState) return;
            // Live media already supplies ciphertext. Optional camouflage must
            // not build a Tor backlog ahead of microphone/video and call control.
            // Strict high-privacy/constant scheduling uses its separate timer.
            if (callActive_) return;
            {
                std::lock_guard lock(transferMutex_);
                // The local SOCKS socket may drain into Tor long before the
                // circuit delivers those bytes. Bulk ciphertext already fills
                // the wire; optional cover must not overtake its piece ACKs.
                if ((outgoing_ && outgoing_->active) || (incoming_ && incoming_->file)) return;
            }
            constexpr qint64 coverBackpressureLimit = 256LL * 1024LL;
            if (onionWriteQueueBytes_ + onionSocket_->bytesToWrite() >= coverBackpressureLimit) return;
        }
        QString ignored;
        sendEncrypted(127, QByteArray(1, '\0'), &ignored);
    });
    constantCadenceTimer_.setSingleShot(false);
    constantCadenceTimer_.setInterval(500);
    constantCadenceTimer_.setTimerType(Qt::PreciseTimer);
    connect(&constantCadenceTimer_, &QTimer::timeout, this, &PeerSession::constantCadenceTick);
    keyRotationTimer_.setInterval(60000);
    connect(&keyRotationTimer_, &QTimer::timeout, this, &PeerSession::rotationTimerTick);
    onionReconnectTimer_.setSingleShot(true);
    connect(&onionReconnectTimer_, &QTimer::timeout, this, &PeerSession::connectOnionJoiner);
    onionConnectDeadlineTimer_.setSingleShot(true);
    onionConnectDeadlineTimer_.setTimerType(Qt::PreciseTimer);
    connect(&onionConnectDeadlineTimer_, &QTimer::timeout, this, [this] {
        if (stopping_ || role_ != Role::Joiner || !onionTransport_ || secure_ || onionConnectDeadlineMs_ <= 0) return;
        invokeStatus("Tor onion service did not become reachable within five minutes");
        invokeLog("Tor onion connection deadline expired during SOCKS negotiation");
        stop();
        emit disconnected();
    });
    keyRotationTimer_.start();
}

PeerSession::~PeerSession() {
    stop();
}

bool PeerSession::ensureVaultReadyForHandshake(QString* error) {
    if (!vault_) return true;
    QString vaultError;
    if (vault_->initialize(&vaultError)) return true;
    if (error) *error = vaultError.isEmpty() ? QStringLiteral("The secure vault broker is unavailable") : vaultError;
    return false;
}

bool PeerSession::initialize(const AppConfig& config, Role role, const QString& sessionId, const QString& sessionSecret, QString* error, bool createWebRtc) {
    stop();
    if (!config.isValid()) {
        if (error) {
            *error = "Choose a valid receive folder in Settings";
        }
        return false;
    }
    const QRegularExpression idPattern("^[A-Z2-9]{20}$");
    const QRegularExpression secretPattern("^[A-Z2-9]{52}$");
    if (!idPattern.match(sessionId).hasMatch() || !secretPattern.match(sessionSecret).hasMatch()) {
        if (error) {
            *error = "The connection session identifier or secret is invalid";
        }
        return false;
    }
    stopping_ = false;
    secure_ = false;
    remoteDescriptionApplied_ = false;
    chatRateWindowStartMs_ = 0;
    chatRateCount_ = 0;
    chatRateLogAtMs_ = 0;
    sentMessageIds_.clear();
    receivedMessageIds_.clear();
    peerDisplayName_.clear();
    peerFingerprint_.clear();
    peerIdentityPublicKey_.clear();
    peerIdentitySignatureValid_ = false;
    peerIdentityTrusted_ = false;
    agreedRotationHours_ = 1;
    nextRotationAt_ = 0;
    rotationProposal_.reset();
    pendingRotationAckId_.clear();
    pendingRotationAckDeadline_ = 0;
    lastDiagnosticPingSentAt_ = 0;
    lastDiagnosticPingId_.clear();
    lastDiagnosticRttMs_ = -1;
    incomingOnionMediaSequences_.clear();
    incomingOnionMediaMimes_.clear();
    outgoingOnionMediaSequences_.clear();
    incomingOnionMediaRateWindowStartMs_ = 0;
    incomingOnionMediaRateBytes_ = 0;
    incomingOnionMediaRateChunks_ = 0;
    outgoingOnionMediaRateWindowStartMs_ = 0;
    outgoingOnionMediaRateBytes_ = 0;
    outgoingOnionMediaRateChunks_ = 0;
    {
        std::lock_guard queueLock(constantQueueMutex_);
        highPrivacyQueue_.clear();
        highPrivacyQueueBytes_ = 0;
    }
    incomingPrivacyMessages_.clear();
    pendingPrivacyReceipts_.clear();
    pendingPrivacyTyping_.reset();
    highPrivacyMetadataDueAt_ = 0;
    highPrivacyStartPaddingRemaining_ = 0;
    suppressStopPadding_ = false;
    transferBudgetUpdatedAt_ = QDateTime::currentMSecsSinceEpoch();
    transferBudgetBytes_ = 0.0;
    config_ = config;
    role_ = role;
    sessionId_ = sessionId;
    sessionSecret_ = sessionSecret;
    {
        std::lock_guard lock(signalingMutex_);
        localSdp_.reset();
        localDescriptionType_.reset();
        localCandidates_.clear();
        gatheringComplete_ = false;
        localCodeEmitted_ = false;
    }
    try {
        crypto_ = std::make_unique<CryptoSession>(role == Role::Host ? CryptoSession::Role::Host : CryptoSession::Role::Joiner, sessionSecret_, vault_);
        if (highPrivacyEnabled()) crypto_->setHighPrivacyProfile(config_.highPrivacyRecordBytes, config_.highPrivacyIntervalMs);
        else crypto_->setMaximumCellPadding(config_.trafficCamouflage == "maximum" || config_.trafficCamouflage == "constant");
        if (createWebRtc) {
            createPeerConnection();
            if (role == Role::Host && !createNegotiatedDataChannel(error)) {
                stop();
                return false;
            }
        }
    } catch (const std::exception& ex) {
        if (error) {
            *error = ex.what();
        }
        stop();
        return false;
    }
    return true;
}

void PeerSession::panicWipe() {
    suppressStopPadding_ = true;
    stop();
    suppressStopPadding_ = false;
    QDir(SandboxPaths::tempDirectory()).removeRecursively();
}

void PeerSession::stop() {
    if (role_ == Role::None && !peerConnection_ && !dataChannel_ && !onionServer_ && !onionSocket_) {
        return;
    }
    sendHighPrivacyStopPadding();
    stopping_ = true;
    coverTrafficTimer_.stop();
    constantCadenceTimer_.stop();
    {
        std::lock_guard queueLock(constantQueueMutex_);
        for (auto& frame : constantQueue_) frame.encrypted.fill('\0');
        constantQueue_.clear();
        constantQueueBytes_ = 0;
        for (auto& record : highPrivacyQueue_) record.envelope.fill('\0');
        highPrivacyQueue_.clear();
        highPrivacyQueueBytes_ = 0;
    }
    incomingPrivacyMessages_.clear();
    pendingPrivacyReceipts_.clear();
    pendingPrivacyTyping_.reset();
    highPrivacyMetadataDueAt_ = 0;
    highPrivacyStartPaddingRemaining_ = 0;
    secure_ = false;
    callActive_ = false;
    activeCallId_.clear();
    incomingOnionMediaSequences_.clear();
    incomingOnionMediaMimes_.clear();
    outgoingOnionMediaSequences_.clear();
    incomingOnionMediaRateWindowStartMs_ = 0;
    incomingOnionMediaRateBytes_ = 0;
    incomingOnionMediaRateChunks_ = 0;
    outgoingOnionMediaRateWindowStartMs_ = 0;
    outgoingOnionMediaRateBytes_ = 0;
    outgoingOnionMediaRateChunks_ = 0;
    clearLocalLinks(false);
    resetOutgoingTransferIo();
    {
        std::lock_guard lock(transferMutex_);
        if (incoming_) {
            if (incoming_->file) {
                incoming_->file->flush();
                incoming_->file->close();
            }
            QString checkpointError;
            saveIncomingCheckpoint(*incoming_, &checkpointError);
        }
        incoming_.reset();
        outgoing_.reset();
        recentCompletedIncoming_.reset();
    }
    if (onionSocket_) {
        onionSocket_->disconnect(this);
        onionSocket_->disconnectFromHost();
        onionSocket_->deleteLater();
        onionSocket_ = nullptr;
    }
    if (onionServer_) {
        onionServer_->close();
        onionServer_->deleteLater();
        onionServer_ = nullptr;
    }
    onionReconnectTimer_.stop();
    onionConnectDeadlineTimer_.stop();
    onionConnectDeadlineMs_ = 0;
    onionReconnectAttempts_ = 0;
    onionReadBuffer_.clear();
    clearOnionWriteQueue();
    onionAddress_.clear();
    onionVirtualPort_ = 0;
    onionLocalListenPort_ = 0;
    onionTransport_ = false;
    onionMultiplex_ = false;

    std::shared_ptr<rtc::DataChannel> channel;
    std::shared_ptr<rtc::PeerConnection> peer;
    {
        std::lock_guard lock(sessionMutex_);
        channel = std::move(dataChannel_);
        peer = std::move(peerConnection_);
    }
    if (channel) {
        channel->close();
    }
    if (peer) {
        peer->close();
    }
    {
        std::lock_guard lock(signalingMutex_);
        localSdp_.reset();
        localDescriptionType_.reset();
        localCandidates_.clear();
        gatheringComplete_ = false;
        localCodeEmitted_ = false;
    }
    sessionId_.clear();
    sessionSecret_.fill(QChar('\0'));
    sessionSecret_.clear();
    crypto_.reset();
    role_ = Role::None;
    remoteDescriptionApplied_ = false;
    stopping_ = false;
}

bool PeerSession::isSecure() const {
    return secure_;
}

int PeerSession::onionLocalListenPort() const {
    return onionLocalListenPort_;
}

bool PeerSession::usesOnionMultiplex() const {
    return onionMultiplex_;
}

