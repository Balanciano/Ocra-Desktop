#include "../PeerSession.hpp"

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

bool PeerSession::requestConnectionTest(QString* testId, QString* error) {
    if (!secure_) {
        if (error) {
            *error = "Connect securely before running the connection test";
        }
        return false;
    }
    lastDiagnosticPingId_ = QUuid::createUuid().toString(QUuid::WithoutBraces);
    lastDiagnosticPingSentAt_ = QDateTime::currentMSecsSinceEpoch();
    if (!sendControl({{"action", "diagnostic_ping"}, {"id", lastDiagnosticPingId_}, {"sentAt", QString::number(lastDiagnosticPingSentAt_)}}, error)) {
        return false;
    }
    if (testId) {
        *testId = lastDiagnosticPingId_;
    }
    emit diagnosticsUpdated(diagnostics());
    return true;
}

QJsonObject PeerSession::diagnostics() const {
    std::shared_ptr<rtc::DataChannel> channel;
    QString handshakeError;
    qint64 privacyQueueBytes = 0;
    int privacyQueueRecords = 0;
    int localCandidateCount = 0;
    bool gatheringComplete = false;
    bool localDescriptionAvailable = false;
    {
        std::lock_guard lock(sessionMutex_);
        channel = dataChannel_;
        handshakeError = handshakeError_;
    }
    {
        std::lock_guard lock(signalingMutex_);
        localCandidateCount = static_cast<int>(localCandidates_.size());
        gatheringComplete = gatheringComplete_;
        localDescriptionAvailable = localSdp_.has_value();
    }
    {
        std::lock_guard queueLock(constantQueueMutex_);
        privacyQueueBytes = highPrivacyQueueBytes_;
        privacyQueueRecords = static_cast<int>(highPrivacyQueue_.size());
    }
    const double privacyMbps = highPrivacyEnabled() ? (static_cast<double>(config_.highPrivacyRecordBytes) * 8.0 * 1000.0) / (static_cast<double>(config_.highPrivacyIntervalMs) * 1000000.0) : 0.0;
    return {
        {"secure", secure_.load()},
        {"role", role_ == Role::Host ? "host" : role_ == Role::Joiner ? "joiner" : "none"},
        {"transport", onionTransport_ ? "tor-onion-tcp" : "direct-webrtc"},
        {"dataChannelOpen", onionTransport_ ? (onionSocket_ && onionSocket_->state() == QAbstractSocket::ConnectedState) : (channel && channel->isOpen())},
        {"bufferedAmount", QString::number(onionTransport_ ? (onionSocket_ ? onionSocket_->bytesToWrite() : 0) : (channel ? static_cast<qulonglong>(channel->bufferedAmount()) : 0))},
        {"remoteDescriptionApplied", remoteDescriptionApplied_.load()},
        {"gatheringComplete", gatheringComplete},
        {"localDescriptionAvailable", localDescriptionAvailable},
        {"localCandidateCount", localCandidateCount},
        {"handshakeError", handshakeError},
        {"rttMs", QString::number(lastDiagnosticRttMs_)},
        {"callActive", callActive_.load()},
        {"onionMedia", onionTransport_ ? "available" : "unavailable"},
        {"onionMultiplex", onionMultiplex_},
        {"onionMediaStreams", incomingOnionMediaSequences_.size() + outgoingOnionMediaSequences_.size()},
        {"peerIdentityValid", peerIdentitySignatureValid_},
        {"peerTrusted", peerIdentityTrusted_},
        {"metadataPrivacy", QJsonObject{
            {"enabled", highPrivacyEnabled()},
            {"profile", highPrivacyEnabled() ? "high-privacy" : config_.trafficCamouflage},
            {"recordBytes", config_.highPrivacyRecordBytes},
            {"intervalMs", config_.highPrivacyIntervalMs},
            {"constantRateMbpsPerDirection", privacyMbps},
            {"maximumDeliveryDelayMs", config_.highPrivacyMaxDeliveryDelayMs},
            {"queuedRecords", privacyQueueRecords},
            {"queuedBytes", QString::number(privacyQueueBytes)},
            {"typingAndReceiptsBatched", highPrivacyEnabled()},
            {"fileCompletionPadding", highPrivacyEnabled()},
            {"voiceSilencePadding", highPrivacyEnabled() && onionTransport_}
        }},
        {"keyRotation", keyRotationInfo()},
        {"asynchronousRatchet", crypto_ ? crypto_->ratchetInfo() : QJsonObject{{"initialized", false}}},
        {"crypto", crypto_ ? crypto_->performanceInfo() : QJsonObject{{"applicationCipher", "Not established"}}}
    };
}

void PeerSession::invokeLog(const QString& message) {
    QPointer<PeerSession> self(this);
    QMetaObject::invokeMethod(this, [self, message] {
        if (self) {
            emit self->logMessage(message);
        }
    }, Qt::QueuedConnection);
}

void PeerSession::invokeStatus(const QString& status) {
    QPointer<PeerSession> self(this);
    QMetaObject::invokeMethod(this, [self, status] {
        if (self) {
            emit self->statusChanged(status);
        }
    }, Qt::QueuedConnection);
}

