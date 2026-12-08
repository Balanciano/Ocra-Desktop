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

int PeerSession::validPort(int value) {
    return value >= 1 && value <= 65535 ? value : 0;
}

bool PeerSession::validUuid(const QString& value) {
    if (value.size() != 36) {
        return false;
    }
    const QUuid uuid(value);
    return !uuid.isNull() && uuid.toString(QUuid::WithoutBraces) == value.toLower();
}

QString PeerSession::safeLinkLabel(const QString& value) {
    QString label = value.trimmed();
    label.remove(QRegularExpression("[\\x00-\\x1f\\x7f]"));
    return label.isEmpty() ? "Local service" : label.left(64);
}

QString PeerSession::safeTargetAddress(const QString& value) {
    const QString address = value.trimmed().toLower();
    QHostAddress parsed;
    if (!parsed.setAddress(address)) {
        return {};
    }
    if (parsed.isLoopback()) {
        return parsed.toString();
    }
    if (parsed.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 ipv4 = parsed.toIPv4Address();
        const bool private10 = (ipv4 & 0xff000000U) == 0x0a000000U;
        const bool private172 = (ipv4 & 0xfff00000U) == 0xac100000U;
        const bool private192 = (ipv4 & 0xffff0000U) == 0xc0a80000U;
        const bool linkLocal = (ipv4 & 0xffff0000U) == 0xa9fe0000U;
        if (private10 || private172 || private192 || linkLocal) {
            return parsed.toString();
        }
    } else if (parsed.protocol() == QAbstractSocket::IPv6Protocol) {
        const QString normalized = parsed.toString().toLower();
        if (normalized.startsWith("fc") || normalized.startsWith("fd") || normalized.startsWith("fe8") ||
            normalized.startsWith("fe9") || normalized.startsWith("fea") || normalized.startsWith("feb")) {
            return normalized;
        }
    }
    return {};
}

qint64 PeerSession::boundedLinkExpiry(int minutes) {
    const int bounded = std::clamp(minutes, 1, 10080);
    return QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(bounded) * 60LL * 1000LL;
}

bool PeerSession::offerLocalLink(const QJsonObject& profile, QString* shareId, QString* error) {
    if (config_.torOnly && !onionTransport_) {
        if (error) {
            *error = "Tor-only mode requires Local Links to traverse an active onion transport. Direct port access is blocked to prevent clearnet leakage.";
        }
        return false;
    }
    if (!secure_) {
        if (error) {
            *error = "Connect securely before sharing a local service";
        }
        return false;
    }
    if (localShares_.size() >= 32) {
        if (error) {
            *error = "The Local Link share limit has been reached";
        }
        return false;
    }
    const QString protocol = profile.value("protocol").toString("tcp").trimmed().toLower();
    const QString targetAddress = safeTargetAddress(profile.value("targetAddress").toString("127.1.0.1"));
    const int targetPort = validPort(profile.value("targetPort").toInt());
    const int maxConnections = std::clamp(profile.value("maxConnections").toInt(8), 1, 128);
    const qint64 bandwidthKbps = std::clamp<qint64>(profile.value("bandwidthKbps").toVariant().toLongLong(), 0, 10000000);
    const int idleTimeoutSeconds = std::clamp(profile.value("idleTimeoutSeconds").toInt(300), 10, 86400);
    const int minutes = std::clamp(profile.value("minutes").toInt(60), 1, 10080);
    const bool oneUse = profile.value("oneUse").toBool(false);
    const bool requireUserPresence = profile.value("requireUserPresence").toBool(true);
    const QString capabilityToken = profile.value("capabilityToken").toString();
    const QString sourceKind = profile.value("sourceKind").toString("contact").trimmed().toLower();
    const QString sourceFingerprint = profile.value("sourceFingerprint").toString().trimmed().toLower();
    const QString sourceGroupId = profile.value("sourceGroupId").toString().trimmed().toLower();
    QHostAddress torTarget;
    const bool torLoopbackTarget = torTarget.setAddress(targetAddress) && torTarget.isLoopback();
    QStringList allowedAddresses;
    for (const QJsonValue& value : profile.value("allowedAddresses").toArray()) {
        const QString allowed = safeTargetAddress(value.toString());
        if (!allowed.isEmpty() && !allowedAddresses.contains(allowed)) {
            allowedAddresses.append(allowed);
        }
    }
    if (allowedAddresses.isEmpty()) {
        allowedAddresses << "127.1.0.1" << "::1";
    }
    if ((protocol != "tcp" && protocol != "udp") || targetAddress.isEmpty() || !allowedAddresses.contains(targetAddress) || !targetPort ||
        !QRegularExpression("^[A-Za-z0-9_-]{43}$").match(capabilityToken).hasMatch() ||
        !QRegularExpression("^[0-9a-f]{64}$").match(sourceFingerprint).hasMatch() ||
        (sourceKind != "contact" && sourceKind != "group") ||
        (sourceKind == "group" && !validUuid(sourceGroupId)) ||
        !peerIdentitySignatureValid_ || sourceFingerprint != peerFingerprint_) {
        if (error) {
            *error = "Choose TCP or UDP, a valid port, and an explicitly allowed loopback or private destination address";
        }
        return false;
    }
    if (config_.torOnly && !torLoopbackTarget) {
        if (error) {
            *error = "Tor-only mode permits Local Links only to loopback services so the client cannot create a clearnet LAN connection.";
        }
        return false;
    }

    LocalShare share;
    share.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    share.label = safeLinkLabel(profile.value("label").toString());
    share.protocol = protocol;
    share.targetAddress = targetAddress;
    share.allowedAddresses = allowedAddresses;
    share.targetPort = targetPort;
    share.localPort = targetPort;
    share.maxConnections = maxConnections;
    share.bandwidthKbps = bandwidthKbps;
    share.idleTimeoutSeconds = idleTimeoutSeconds;
    share.expiresAt = boundedLinkExpiry(minutes);
    share.oneUse = oneUse;
    share.requireUserPresence = requireUserPresence;
    share.capabilityToken = capabilityToken;
    share.sourceKind = sourceKind;
    share.sourceFingerprint = sourceFingerprint;
    share.sourceGroupId = sourceGroupId;
    share.outgoing = true;
    share.status = "offered";
    share.budgetUpdatedAt = QDateTime::currentMSecsSinceEpoch();
    localShares_.emplace(share.id.toStdString(), share);

    QJsonArray allowed;
    for (const QString& address : allowedAddresses) {
        allowed.append(address);
    }
    QJsonObject offer{
        {"action", "link_offer"},
        {"id", share.id},
        {"label", share.label},
        {"protocol", share.protocol},
        {"targetAddress", share.targetAddress},
        {"targetPort", share.targetPort},
        {"allowedAddresses", allowed},
        {"maxConnections", share.maxConnections},
        {"bandwidthKbps", QString::number(share.bandwidthKbps)},
        {"idleTimeoutSeconds", share.idleTimeoutSeconds},
        {"expiresAt", QString::number(share.expiresAt)},
        {"oneUse", share.oneUse},
        {"requireUserPresence", share.requireUserPresence},
        {"capabilityVersion", 1},
        {"capabilityToken", share.capabilityToken},
        {"sourceKind", share.sourceKind},
        {"sourceFingerprint", share.sourceFingerprint},
        {"sourceGroupId", share.sourceGroupId}
    };
    if (!sendControl(offer, error)) {
        localShares_.erase(share.id.toStdString());
        return false;
    }
    if (shareId) {
        *shareId = share.id;
    }
    emitLocalLinkState(share, "Waiting for per-port peer approval");
    emitLocalLinkAudit(share, "offered", "Encrypted service profile offered");
    return true;
}

bool PeerSession::acceptLocalLink(const QString& shareId, const QJsonObject& mountOptions, QString* error) {
    if (config_.torOnly && !onionTransport_) {
        if (error) {
            *error = "Tor-only mode refuses Local Link mounting unless the session itself is carried by the onion transport.";
        }
        return false;
    }
    auto it = localShares_.find(shareId.toStdString());
    if (it == localShares_.end() || it->second.outgoing || it->second.status != "offered") {
        if (error) {
            *error = "The Local Link offer is unavailable";
        }
        return false;
    }
    LocalShare& share = it->second;
    if (!localLinkSourceAllowed(share)) {
        if (error) *error = "The Local Link capability is not addressed to this device";
        return false;
    }
    const int requestedPort = validPort(mountOptions.value("localPort").toInt(share.targetPort));
    if (!requestedPort) {
        if (error) {
            *error = "Choose a local port between 1 and 65535";
        }
        return false;
    }
    share.localPort = requestedPort;
    if (share.protocol == "udp") {
        createUdpListener(share, error);
    } else {
        createTunnelListener(share, error);
    }
    if (share.status != "active") {
        return false;
    }
    if (!sendControl({{"action", "link_accept"}, {"id", share.id}, {"localPort", share.localPort}, {"capabilityToken", share.capabilityToken}}, error)) {
        closeLocalShare(share.id, false, "Approval response failed");
        return false;
    }
    emitLocalLinkState(share, "Mounted on loopback after explicit approval");
    emitLocalLinkAudit(share, "accepted", "Local loopback mount approved");
    return true;
}

bool PeerSession::rejectLocalLink(const QString& shareId, QString* error) {
    auto it = localShares_.find(shareId.toStdString());
    if (it == localShares_.end() || it->second.outgoing) {
        if (error) {
            *error = "The Local Link offer is unavailable";
        }
        return false;
    }
    const LocalShare share = it->second;
    if (!sendControl({{"action", "link_reject"}, {"id", shareId}, {"capabilityToken", share.capabilityToken}, {"reason", "The peer declined the Local Link"}}, error)) {
        return false;
    }
    emitLocalLinkAudit(share, "declined", "Peer declined the service profile");
    closeLocalShare(shareId, false, "Declined");
    return true;
}

bool PeerSession::revokeLocalLink(const QString& shareId, QString* error) {
    auto it = localShares_.find(shareId.toStdString());
    if (it == localShares_.end()) {
        if (error) {
            *error = "The Local Link is unavailable";
        }
        return false;
    }
    const LocalShare share = it->second;
    if (!sendControl({{"action", "link_revoke"}, {"id", shareId}, {"capabilityToken", share.capabilityToken}, {"reason", "Closed locally"}}, error)) {
        return false;
    }
    emitLocalLinkAudit(share, "revoked", "Local Link closed locally");
    closeLocalShare(shareId, false, "Closed locally");
    return true;
}

bool PeerSession::localLinkSourceAllowed(const LocalShare& share) const {
    if (share.sourceFingerprint.isEmpty()) {
        return false;
    }
    if (share.outgoing) {
        return peerIdentitySignatureValid_ && !peerFingerprint_.isEmpty() && peerFingerprint_ == share.sourceFingerprint;
    }
    return identity_.isValid() && identity_.fingerprint() == share.sourceFingerprint;
}

bool PeerSession::localLinkTokenMatches(const LocalShare& share, const QString& token) const {
    const QByteArray left = share.capabilityToken.toUtf8();
    const QByteArray right = token.toUtf8();
    return left.size() == 43 && right.size() == 43 && constantTimeEqual(left, right);
}

bool PeerSession::beginLocalLinkOpen(const QString& shareId, const QString& streamId, const QString& protocol, const QString& token) {
    auto shareIt = localShares_.find(shareId.toStdString());
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (shareIt == localShares_.end() || !shareIt->second.outgoing || shareIt->second.protocol != protocol ||
        shareIt->second.status != "active" || shareIt->second.expiresAt <= now ||
        !validUuid(streamId) || tunnelStreams_.contains(streamId.toStdString()) ||
        pendingLocalLinkOpens_.contains(streamId.toStdString()) ||
        shareIt->second.activeConnections >= shareIt->second.maxConnections ||
        shareIt->second.connectionsOpened >= shareIt->second.maxConnections ||
        (shareIt->second.oneUse && shareIt->second.used) ||
        !shareIt->second.allowedAddresses.contains(shareIt->second.targetAddress) ||
        !localLinkSourceAllowed(shareIt->second) || !localLinkTokenMatches(shareIt->second, token)) {
        if (shareIt != localShares_.end()) shareIt->second.connectionsDenied++;
        sendControl({{"action", "link_error"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", token}, {"reason", "The permission-scoped Local Link capability rejected the connection"}});
        if (shareIt != localShares_.end()) emitLocalLinkAudit(shareIt->second, "connection-denied", "Capability scope, quota, token, or expiration check failed");
        return false;
    }
    if (shareIt->second.requireUserPresence) {
        if (pendingLocalLinkOpens_.size() >= 64) {
            shareIt->second.connectionsDenied++;
            sendControl({{"action", "link_error"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", token}, {"reason", "The local approval queue is full"}});
            emitLocalLinkAudit(shareIt->second, "presence-queue-full", "The local approval queue rejected the connection");
            return false;
        }
        PendingLocalLinkOpen pending;
        pending.shareId = shareId;
        pending.streamId = streamId;
        pending.protocol = protocol;
        pending.expiresAt = now + 30000;
        pendingLocalLinkOpens_[streamId.toStdString()] = pending;
        emit localLinkPresenceRequired({
            {"shareId", shareId},
            {"streamId", streamId},
            {"label", shareIt->second.label},
            {"protocol", protocol},
            {"targetAddress", shareIt->second.targetAddress},
            {"targetPort", shareIt->second.targetPort},
            {"sourceKind", shareIt->second.sourceKind},
            {"sourceFingerprint", shareIt->second.sourceFingerprint},
            {"sourceGroupId", shareIt->second.sourceGroupId},
            {"expiresAt", QString::number(pending.expiresAt)}
        });
        emitLocalLinkAudit(shareIt->second, "presence-required", "A local user must approve this connection within 30 seconds");
        return true;
    }
    if (protocol == "udp") openUdpTarget(shareId, streamId);
    else openTunnelTarget(shareId, streamId);
    return true;
}

bool PeerSession::approveLocalLinkConnection(const QString& shareId, const QString& streamId, bool approve, QString* error) {
    auto pendingIt = pendingLocalLinkOpens_.find(streamId.toStdString());
    auto shareIt = localShares_.find(shareId.toStdString());
    if (pendingIt == pendingLocalLinkOpens_.end() || pendingIt->second.shareId != shareId || shareIt == localShares_.end() || !shareIt->second.outgoing) {
        if (error) *error = "The Local Link presence request is unavailable";
        return false;
    }
    const PendingLocalLinkOpen pending = pendingIt->second;
    pendingLocalLinkOpens_.erase(pendingIt);
    if (!approve || pending.expiresAt <= QDateTime::currentMSecsSinceEpoch()) {
        shareIt->second.connectionsDenied++;
        const QString reason = approve ? "Local approval expired" : "The local user denied the connection";
        sendControl({{"action", "link_error"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", shareIt->second.capabilityToken}, {"reason", reason}});
        emitLocalLinkAudit(shareIt->second, approve ? "presence-expired" : "presence-denied", reason);
        emitLocalLinkState(shareIt->second, reason);
        return true;
    }
    emitLocalLinkAudit(shareIt->second, "presence-approved", "The local user approved this connection");
    if (pending.protocol == "udp") openUdpTarget(shareId, streamId);
    else openTunnelTarget(shareId, streamId);
    return true;
}

void PeerSession::createTunnelListener(LocalShare& share, QString* error) {
    auto* server = new QTcpServer(this);
    if (!server->listen(QHostAddress::LocalHost, static_cast<quint16>(share.localPort))) {
        if (error) {
            *error = server->errorString();
        }
        server->deleteLater();
        return;
    }
    share.localPort = server->serverPort();
    share.server = server;
    share.status = "active";
    QPointer<PeerSession> self(this);
    const QString shareId = share.id;
    connect(server, &QTcpServer::newConnection, this, [self, server, shareId] {
        if (!self) {
            return;
        }
        while (server->hasPendingConnections()) {
            QTcpSocket* socket = server->nextPendingConnection();
            auto shareIt = self->localShares_.find(shareId.toStdString());
            if (shareIt == self->localShares_.end() || shareIt->second.activeConnections >= shareIt->second.maxConnections ||
                shareIt->second.connectionsOpened >= shareIt->second.maxConnections ||
                (shareIt->second.oneUse && shareIt->second.used)) {
                socket->abort();
                socket->deleteLater();
                continue;
            }
            const QString streamId = QUuid::createUuid().toString(QUuid::WithoutBraces);
            shareIt->second.activeConnections++;
            self->attachTunnelSocket(shareId, streamId, socket, false);
            QString sendError;
            if (!self->sendControl({{"action", "link_open"}, {"id", shareId}, {"streamId", streamId}, {"protocol", "tcp"}, {"capabilityToken", shareIt->second.capabilityToken}}, &sendError)) {
                self->closeTunnelStream(streamId, false, sendError);
            } else {
                self->emitLocalLinkAudit(shareIt->second, "connection-open", "Approved TCP connection opened");
            }
        }
    });
}

void PeerSession::createUdpListener(LocalShare& share, QString* error) {
    auto* socket = new QUdpSocket(this);
    if (!socket->bind(QHostAddress::LocalHost, static_cast<quint16>(share.localPort), QUdpSocket::ShareAddress)) {
        if (error) {
            *error = socket->errorString();
        }
        socket->deleteLater();
        return;
    }
    share.localPort = socket->localPort();
    share.udpServer = socket;
    share.status = "active";
    const QString shareId = share.id;
    QPointer<PeerSession> self(this);
    connect(socket, &QUdpSocket::readyRead, this, [self, shareId] {
        if (self) {
            self->onUdpListenerReadyRead(shareId);
        }
    });
}

void PeerSession::openTunnelTarget(const QString& shareId, const QString& streamId) {
    auto shareIt = localShares_.find(shareId.toStdString());
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (shareIt == localShares_.end() || !shareIt->second.outgoing || shareIt->second.protocol != "tcp" ||
        shareIt->second.status != "active" || shareIt->second.expiresAt <= now ||
        (shareIt->second.oneUse && shareIt->second.used) ||
        !validUuid(streamId) || tunnelStreams_.contains(streamId.toStdString()) ||
        shareIt->second.activeConnections >= shareIt->second.maxConnections ||
        shareIt->second.connectionsOpened >= shareIt->second.maxConnections ||
        !shareIt->second.allowedAddresses.contains(shareIt->second.targetAddress) ||
        !localLinkSourceAllowed(shareIt->second)) {
        sendControl({{"action", "link_error"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", shareIt != localShares_.end() ? shareIt->second.capabilityToken : QString()}, {"reason", "The TCP connection is not permitted"}});
        return;
    }
    auto* socket = new QTcpSocket(this);
    shareIt->second.activeConnections++;
    shareIt->second.connectionsOpened++;
    shareIt->second.used = true;
    shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
    attachTunnelSocket(shareId, streamId, socket, false);
    socket->connectToHost(QHostAddress(shareIt->second.targetAddress), static_cast<quint16>(shareIt->second.targetPort));
    QPointer<PeerSession> self(this);
    connect(socket, &QTcpSocket::connected, this, [self, shareId, streamId] {
        if (!self) {
            return;
        }
        auto it = self->tunnelStreams_.find(streamId.toStdString());
        if (it != self->tunnelStreams_.end()) {
            it->second.opened = true;
            QString openedError;
            auto shareIt = self->localShares_.find(shareId.toStdString());
            const QString token = shareIt != self->localShares_.end() ? shareIt->second.capabilityToken : QString();
            if (!self->sendControl({{"action", "link_opened"}, {"id", shareId}, {"streamId", streamId}, {"protocol", "tcp"}, {"capabilityToken", token}}, &openedError)) {
                self->closeTunnelStream(streamId, false, openedError);
                return;
            }
            self->onTunnelSocketReadyRead(streamId);
        }
    });
    connect(socket, &QTcpSocket::errorOccurred, this, [self, shareId, streamId, socket](QAbstractSocket::SocketError) {
        if (self) {
            self->sendControl({{"action", "link_error"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", self->localShares_.contains(shareId.toStdString()) ? self->localShares_.at(shareId.toStdString()).capabilityToken : QString()}, {"reason", socket->errorString().left(180)}});
            self->closeTunnelStream(streamId, false, socket->errorString());
        }
    });
}

void PeerSession::openUdpTarget(const QString& shareId, const QString& streamId) {
    auto shareIt = localShares_.find(shareId.toStdString());
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (shareIt == localShares_.end() || !shareIt->second.outgoing || shareIt->second.protocol != "udp" ||
        shareIt->second.status != "active" || shareIt->second.expiresAt <= now ||
        (shareIt->second.oneUse && shareIt->second.used) ||
        !validUuid(streamId) || tunnelStreams_.contains(streamId.toStdString()) ||
        shareIt->second.activeConnections >= shareIt->second.maxConnections ||
        shareIt->second.connectionsOpened >= shareIt->second.maxConnections ||
        !shareIt->second.allowedAddresses.contains(shareIt->second.targetAddress) ||
        !localLinkSourceAllowed(shareIt->second)) {
        sendControl({{"action", "link_error"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", shareIt != localShares_.end() ? shareIt->second.capabilityToken : QString()}, {"reason", "The UDP flow is not permitted"}});
        return;
    }
    auto* socket = new QUdpSocket(this);
    socket->connectToHost(QHostAddress(shareIt->second.targetAddress), static_cast<quint16>(shareIt->second.targetPort));
    shareIt->second.activeConnections++;
    shareIt->second.connectionsOpened++;
    shareIt->second.used = true;
    shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
    attachUdpSocket(shareId, streamId, socket, true);
    QString openedError;
    if (!sendControl({{"action", "link_opened"}, {"id", shareId}, {"streamId", streamId}, {"protocol", "udp"}, {"capabilityToken", shareIt->second.capabilityToken}}, &openedError)) {
        closeTunnelStream(streamId, false, openedError);
    }
}

void PeerSession::attachTunnelSocket(const QString& shareId, const QString& streamId, QTcpSocket* socket, bool opened) {
    TunnelStream stream;
    stream.id = streamId;
    stream.shareId = shareId;
    stream.protocol = "tcp";
    stream.socket = socket;
    stream.opened = opened;
    stream.createdAt = QDateTime::currentMSecsSinceEpoch();
    stream.lastActivityAt = stream.createdAt;
    tunnelStreams_[streamId.toStdString()] = stream;
    QPointer<PeerSession> self(this);
    connect(socket, &QTcpSocket::readyRead, this, [self, streamId] {
        if (self) {
            self->onTunnelSocketReadyRead(streamId);
        }
    });
    connect(socket, &QTcpSocket::disconnected, this, [self, streamId] {
        if (self) {
            self->closeTunnelStream(streamId, true, "TCP connection closed");
        }
    });
}

void PeerSession::attachUdpSocket(const QString& shareId, const QString& streamId, QUdpSocket* socket, bool opened, const QHostAddress& returnAddress, quint16 returnPort) {
    TunnelStream stream;
    stream.id = streamId;
    stream.shareId = shareId;
    stream.protocol = "udp";
    stream.udpSocket = socket;
    stream.udpReturnAddress = returnAddress;
    stream.udpReturnPort = returnPort;
    stream.opened = opened;
    stream.createdAt = QDateTime::currentMSecsSinceEpoch();
    stream.lastActivityAt = stream.createdAt;
    tunnelStreams_[streamId.toStdString()] = stream;
    const auto shareIt = localShares_.find(shareId.toStdString());
    if (socket && shareIt != localShares_.end() && socket != shareIt->second.udpServer) {
        QPointer<PeerSession> self(this);
        connect(socket, &QUdpSocket::readyRead, this, [self, streamId] {
            if (self) {
                self->onUdpSocketReadyRead(streamId);
            }
        });
    }
}

qint64 PeerSession::availableLinkBudget(LocalShare& share) {
    if (share.bandwidthKbps <= 0) {
        return 64LL * 1024LL;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const qint64 bytesPerSecond = share.bandwidthKbps * 1000LL / 8LL;
    const double burst = static_cast<double>(std::max<qint64>(16LL * 1024LL, bytesPerSecond));
    if (share.budgetUpdatedAt <= 0) {
        share.budgetUpdatedAt = now;
        share.budgetBytes = burst;
    }
    const qint64 elapsed = std::max<qint64>(0, now - share.budgetUpdatedAt);
    share.budgetUpdatedAt = now;
    share.budgetBytes = std::min(burst, share.budgetBytes + static_cast<double>(bytesPerSecond) * static_cast<double>(elapsed) / 1000.0);
    return static_cast<qint64>(share.budgetBytes);
}

qint64 PeerSession::availableLinkReceiveBudget(LocalShare& share) {
    if (share.bandwidthKbps <= 0) {
        return 64LL * 1024LL;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const qint64 bytesPerSecond = share.bandwidthKbps * 1000LL / 8LL;
    const double burst = static_cast<double>(std::max<qint64>(16LL * 1024LL, bytesPerSecond));
    if (share.receiveBudgetUpdatedAt <= 0) {
        share.receiveBudgetUpdatedAt = now;
        share.receiveBudgetBytes = burst;
    }
    const qint64 elapsed = std::max<qint64>(0, now - share.receiveBudgetUpdatedAt);
    share.receiveBudgetUpdatedAt = now;
    share.receiveBudgetBytes = std::min(burst, share.receiveBudgetBytes + static_cast<double>(bytesPerSecond) * static_cast<double>(elapsed) / 1000.0);
    return static_cast<qint64>(share.receiveBudgetBytes);
}

void PeerSession::onTunnelSocketReadyRead(const QString& streamId) {
    auto it = tunnelStreams_.find(streamId.toStdString());
    if (it == tunnelStreams_.end() || !it->second.socket || !it->second.opened || it->second.closing) {
        return;
    }
    auto shareIt = localShares_.find(it->second.shareId.toStdString());
    if (shareIt == localShares_.end()) {
        return;
    }
    while (it->second.socket->bytesAvailable() > 0) {
        const qint64 budget = availableLinkBudget(shareIt->second);
        if (budget <= 0) {
            QTimer::singleShot(10, this, [this, streamId] { onTunnelSocketReadyRead(streamId); });
            return;
        }
        const qint64 length = std::min<qint64>({16LL * 1024LL, budget, it->second.socket->bytesAvailable()});
        const QByteArray data = it->second.socket->read(length);
        if (data.isEmpty()) {
            break;
        }
        shareIt->second.budgetBytes = std::max(0.0, shareIt->second.budgetBytes - static_cast<double>(data.size()));
        shareIt->second.bytesUp += data.size();
        shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
        emitLocalLinkCountersIfDue(shareIt->second);
        it->second.lastActivityAt = QDateTime::currentMSecsSinceEpoch();
        QString error;
        if (!sendTunnelData(streamId, data, &error)) {
            closeTunnelStream(streamId, true, error);
            return;
        }
    }
}

void PeerSession::onUdpListenerReadyRead(const QString& shareId) {
    auto shareIt = localShares_.find(shareId.toStdString());
    if (shareIt == localShares_.end() || !shareIt->second.udpServer) {
        return;
    }
    QUdpSocket* listener = shareIt->second.udpServer;
    while (listener->hasPendingDatagrams()) {
        QNetworkDatagram datagram = listener->receiveDatagram(16 * 1024);
        if (!datagram.isValid() || datagram.data().isEmpty()) {
            continue;
        }
        QString streamId;
        for (const auto& entry : tunnelStreams_) {
            if (entry.second.shareId == shareId && entry.second.protocol == "udp" &&
                entry.second.udpReturnAddress == datagram.senderAddress() && entry.second.udpReturnPort == datagram.senderPort()) {
                streamId = entry.second.id;
                break;
            }
        }
        if (streamId.isEmpty()) {
            if (shareIt->second.activeConnections >= shareIt->second.maxConnections ||
                shareIt->second.connectionsOpened >= shareIt->second.maxConnections ||
                (shareIt->second.oneUse && shareIt->second.used)) {
                continue;
            }
            streamId = QUuid::createUuid().toString(QUuid::WithoutBraces);
            shareIt->second.activeConnections++;
            attachUdpSocket(shareId, streamId, listener, false, datagram.senderAddress(), datagram.senderPort());
            QString openError;
            if (!sendControl({{"action", "link_open"}, {"id", shareId}, {"streamId", streamId}, {"protocol", "udp"}, {"capabilityToken", shareIt->second.capabilityToken}}, &openError)) {
                closeTunnelStream(streamId, false, openError);
                return;
            }
            emitLocalLinkAudit(shareIt->second, "flow-open", "Approved UDP flow opened");
        }
        auto streamIt = tunnelStreams_.find(streamId.toStdString());
        if (streamIt != tunnelStreams_.end() && !streamIt->second.opened) {
            if (streamIt->second.pendingDatagram.isEmpty()) streamIt->second.pendingDatagram = datagram.data().left(16 * 1024);
            continue;
        }
        const qint64 budget = availableLinkBudget(shareIt->second);
        if (budget < datagram.data().size()) {
            continue;
        }
        shareIt->second.budgetBytes = std::max(0.0, shareIt->second.budgetBytes - static_cast<double>(datagram.data().size()));
        shareIt->second.bytesUp += datagram.data().size();
        shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
        emitLocalLinkCountersIfDue(shareIt->second);
        if (streamIt != tunnelStreams_.end()) {
            streamIt->second.lastActivityAt = QDateTime::currentMSecsSinceEpoch();
        }
        QString sendError;
        if (!sendTunnelData(streamId, datagram.data(), &sendError)) {
            closeTunnelStream(streamId, true, sendError);
            return;
        }
    }
}

void PeerSession::onUdpSocketReadyRead(const QString& streamId) {
    auto it = tunnelStreams_.find(streamId.toStdString());
    if (it == tunnelStreams_.end() || !it->second.udpSocket || it->second.closing) {
        return;
    }
    auto shareIt = localShares_.find(it->second.shareId.toStdString());
    if (shareIt == localShares_.end()) {
        return;
    }
    while (it->second.udpSocket->hasPendingDatagrams()) {
        const QByteArray data = it->second.udpSocket->receiveDatagram(16 * 1024).data();
        if (data.isEmpty()) {
            continue;
        }
        const qint64 budget = availableLinkBudget(shareIt->second);
        if (budget < data.size()) {
            continue;
        }
        shareIt->second.budgetBytes = std::max(0.0, shareIt->second.budgetBytes - static_cast<double>(data.size()));
        shareIt->second.bytesUp += data.size();
        shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
        emitLocalLinkCountersIfDue(shareIt->second);
        it->second.lastActivityAt = QDateTime::currentMSecsSinceEpoch();
        QString sendError;
        if (!sendTunnelData(streamId, data, &sendError)) {
            closeTunnelStream(streamId, true, sendError);
            return;
        }
    }
}

bool PeerSession::sendTunnelData(const QString& streamId, const QByteArray& data, QString* error) {
    if (!validUuid(streamId) || data.isEmpty() || data.size() > 16 * 1024) {
        if (error) {
            *error = "Invalid Local Link data frame";
        }
        return false;
    }
    QByteArray payload = QUuid(streamId).toRfc4122();
    payload.append(data);
    return sendEncrypted(5, payload, error);
}

void PeerSession::handleTunnelData(const QByteArray& payload) {
    if (payload.size() <= 16 || payload.size() > 16 + 16 * 1024) {
        invokeLog("Rejected malformed Local Link data");
        return;
    }
    const QString streamId = QUuid::fromRfc4122(payload.left(16)).toString(QUuid::WithoutBraces);
    auto it = tunnelStreams_.find(streamId.toStdString());
    if (it == tunnelStreams_.end() || !it->second.opened || it->second.closing) {
        return;
    }
    auto shareIt = localShares_.find(it->second.shareId.toStdString());
    if (shareIt == localShares_.end()) {
        return;
    }
    const QByteArray data = payload.mid(16);
    const qint64 receiveBudget = availableLinkReceiveBudget(shareIt->second);
    if (receiveBudget < data.size()) {
        closeTunnelStream(streamId, true, "Local Link receive bandwidth policy exceeded");
        return;
    }
    shareIt->second.receiveBudgetBytes = std::max(0.0, shareIt->second.receiveBudgetBytes - static_cast<double>(data.size()));
    it->second.lastActivityAt = QDateTime::currentMSecsSinceEpoch();
    shareIt->second.bytesDown += data.size();
    shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
    emitLocalLinkCountersIfDue(shareIt->second);
    if (it->second.protocol == "udp" && it->second.udpSocket) {
        qint64 written = -1;
        if (!it->second.udpReturnAddress.isNull() && it->second.udpReturnPort > 0) {
            written = it->second.udpSocket->writeDatagram(data, it->second.udpReturnAddress, it->second.udpReturnPort);
        } else {
            written = it->second.udpSocket->write(data);
        }
        if (written != data.size()) {
            closeTunnelStream(streamId, true, "UDP write failed");
        }
        return;
    }
    if (!it->second.socket || it->second.socket->bytesToWrite() > 2LL * 1024LL * 1024LL ||
        it->second.socket->write(data) != data.size()) {
        closeTunnelStream(streamId, true, "TCP write failed");
    }
}

void PeerSession::handleLocalLinkControl(const QJsonObject& object) {
    const QString action = object.value("action").toString();
    const QString shareId = object.value("id").toString();
    const QString streamId = object.value("streamId").toString();
    if (!validUuid(shareId)) {
        invokeLog("Rejected invalid Local Link control message");
        return;
    }
    if (action == "link_offer") {
        bool expiryOk = false;
        bool bandwidthOk = false;
        const qint64 expiresAt = object.value("expiresAt").toString().toLongLong(&expiryOk);
        const qint64 bandwidthKbps = object.value("bandwidthKbps").toString().toLongLong(&bandwidthOk);
        const QString protocol = object.value("protocol").toString().toLower();
        const QString targetAddress = safeTargetAddress(object.value("targetAddress").toString());
        const int targetPort = validPort(object.value("targetPort").toInt());
        const int capabilityVersion = object.value("capabilityVersion").toInt();
        const QString capabilityToken = object.value("capabilityToken").toString();
        const QString sourceKind = object.value("sourceKind").toString("contact").trimmed().toLower();
        const QString sourceFingerprint = object.value("sourceFingerprint").toString().trimmed().toLower();
        const QString sourceGroupId = object.value("sourceGroupId").toString().trimmed().toLower();
        QStringList allowedAddresses;
        for (const QJsonValue& value : object.value("allowedAddresses").toArray()) {
            const QString allowed = safeTargetAddress(value.toString());
            if (!allowed.isEmpty() && !allowedAddresses.contains(allowed)) {
                allowedAddresses.append(allowed);
            }
        }
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (!targetPort || targetAddress.isEmpty() || !allowedAddresses.contains(targetAddress) ||
            (protocol != "tcp" && protocol != "udp") || !expiryOk || expiresAt <= now ||
            expiresAt > now + 7LL * 24LL * 3600000LL || !bandwidthOk || capabilityVersion != 1 ||
            !QRegularExpression("^[A-Za-z0-9_-]{43}$").match(capabilityToken).hasMatch() ||
            !QRegularExpression("^[0-9a-f]{64}$").match(sourceFingerprint).hasMatch() ||
            sourceFingerprint != identity_.fingerprint() || (sourceKind != "contact" && sourceKind != "group") ||
            (sourceKind == "group" && !validUuid(sourceGroupId)) ||
            localShares_.size() >= 32 || localShares_.contains(shareId.toStdString())) {
            sendControl({{"action", "link_reject"}, {"id", shareId}, {"capabilityToken", capabilityToken}, {"reason", "The Local Link offer was invalid or the limit was reached"}});
            return;
        }
        LocalShare share;
        share.id = shareId;
        share.label = safeLinkLabel(object.value("label").toString());
        share.protocol = protocol;
        share.targetAddress = targetAddress;
        share.allowedAddresses = allowedAddresses;
        share.targetPort = targetPort;
        share.localPort = targetPort;
        share.maxConnections = std::clamp(object.value("maxConnections").toInt(8), 1, 128);
        share.bandwidthKbps = std::clamp<qint64>(bandwidthKbps, 0, 10000000);
        share.idleTimeoutSeconds = std::clamp(object.value("idleTimeoutSeconds").toInt(300), 10, 86400);
        share.expiresAt = expiresAt;
        share.oneUse = object.value("oneUse").toBool(false);
        share.requireUserPresence = object.value("requireUserPresence").toBool(true);
        share.capabilityToken = capabilityToken;
        share.sourceKind = sourceKind;
        share.sourceFingerprint = sourceFingerprint;
        share.sourceGroupId = sourceGroupId;
        share.outgoing = false;
        share.status = "offered";
        localShares_.emplace(shareId.toStdString(), share);
        QJsonArray rendererAllowedAddresses;
        for (const QString& address : share.allowedAddresses) {
            rendererAllowedAddresses.append(address);
        }
        const QJsonObject rendererOffer{
            {"shareId", share.id},
            {"label", share.label},
            {"protocol", share.protocol},
            {"targetAddress", share.targetAddress},
            {"targetPort", share.targetPort},
            {"allowedAddresses", rendererAllowedAddresses},
            {"maxConnections", share.maxConnections},
            {"bandwidthKbps", QString::number(share.bandwidthKbps)},
            {"idleTimeoutSeconds", share.idleTimeoutSeconds},
            {"expiresAt", QString::number(share.expiresAt)},
            {"oneUse", share.oneUse},
            {"requireUserPresence", share.requireUserPresence},
            {"capabilityVersion", 1},
            {"sourceKind", share.sourceKind},
            {"sourceFingerprint", share.sourceFingerprint},
            {"sourceGroupId", share.sourceGroupId}
        };
        emit localLinkOffered(rendererOffer);
        emitLocalLinkState(share, "Waiting for explicit per-port approval");
        emitLocalLinkAudit(share, "received-offer", "Encrypted service profile received");
        return;
    }
    if (action == "link_accept") {
        auto it = localShares_.find(shareId.toStdString());
        if (it == localShares_.end() || !it->second.outgoing || !localLinkTokenMatches(it->second, object.value("capabilityToken").toString()) || !localLinkSourceAllowed(it->second)) {
            return;
        }
        it->second.localPort = validPort(object.value("localPort").toInt());
        it->second.status = "active";
        emitLocalLinkState(it->second, "Peer mounted the shared service");
        emitLocalLinkAudit(it->second, "peer-accepted", "Peer approved the service profile");
        return;
    }
    if (action == "link_reject" || action == "link_revoke") {
        auto it = localShares_.find(shareId.toStdString());
        if (it == localShares_.end() || !localLinkTokenMatches(it->second, object.value("capabilityToken").toString())) return;
        closeLocalShare(shareId, false, action == "link_reject" ? object.value("reason").toString("Declined") : object.value("reason").toString("Closed by peer"));
        return;
    }
    if (action == "link_open") {
        const QString protocol = object.value("protocol").toString("tcp").toLower();
        beginLocalLinkOpen(shareId, streamId, protocol, object.value("capabilityToken").toString());
        return;
    }
    if (action == "link_opened") {
        auto it = tunnelStreams_.find(streamId.toStdString());
        auto shareIt = localShares_.find(shareId.toStdString());
        if (it != tunnelStreams_.end() && it->second.shareId == shareId && shareIt != localShares_.end() &&
            localLinkTokenMatches(shareIt->second, object.value("capabilityToken").toString())) {
            it->second.opened = true;
            shareIt->second.connectionsOpened++;
            shareIt->second.used = true;
            shareIt->second.lastUsedAt = QDateTime::currentMSecsSinceEpoch();
            emitLocalLinkState(shareIt->second, "Permission-scoped connection opened");
            if (it->second.protocol == "tcp") {
                onTunnelSocketReadyRead(streamId);
            } else if (!it->second.pendingDatagram.isEmpty()) {
                const QByteArray pending = it->second.pendingDatagram;
                it->second.pendingDatagram.fill('\0');
                it->second.pendingDatagram.clear();
                QString pendingError;
                if (!sendTunnelData(streamId, pending, &pendingError)) closeTunnelStream(streamId, true, pendingError);
            }
        }
        return;
    }
    if (action == "link_error" || action == "link_close") {
        auto shareIt = localShares_.find(shareId.toStdString());
        if (shareIt == localShares_.end() || !localLinkTokenMatches(shareIt->second, object.value("capabilityToken").toString())) return;
        auto pendingIt = pendingLocalLinkOpens_.find(streamId.toStdString());
        if (pendingIt != pendingLocalLinkOpens_.end() && pendingIt->second.shareId == shareId) {
            pendingLocalLinkOpens_.erase(pendingIt);
            emitLocalLinkAudit(shareIt->second, "presence-cancelled", "The peer closed the connection before local approval");
            return;
        }
        closeTunnelStream(streamId, false, action == "link_error" ? object.value("reason").toString("Remote service connection failed") : "Remote connection closed");
    }
}

void PeerSession::closeTunnelStream(const QString& streamId, bool notifyPeer, const QString& reason) {
    auto it = tunnelStreams_.find(streamId.toStdString());
    if (it == tunnelStreams_.end()) {
        return;
    }
    const QString shareId = it->second.shareId;
    QTcpSocket* tcp = it->second.socket;
    QUdpSocket* udp = it->second.udpSocket;
    it->second.closing = true;
    tunnelStreams_.erase(it);
    auto shareIt = localShares_.find(shareId.toStdString());
    if (shareIt != localShares_.end()) {
        shareIt->second.activeConnections = std::max(0, shareIt->second.activeConnections - 1);
        emitLocalLinkAudit(shareIt->second, "connection-close", reason.left(120));
        emitLocalLinkState(shareIt->second, reason.left(120));
    }
    if (notifyPeer && secure_) {
        sendControl({{"action", "link_close"}, {"id", shareId}, {"streamId", streamId}, {"capabilityToken", shareIt != localShares_.end() ? shareIt->second.capabilityToken : QString()}, {"reason", reason.left(180)}});
    }
    if (tcp) {
        QObject::disconnect(tcp, nullptr, this, nullptr);
        tcp->abort();
        tcp->deleteLater();
    }
    if (udp && (shareIt == localShares_.end() || udp != shareIt->second.udpServer)) {
        QObject::disconnect(udp, nullptr, this, nullptr);
        udp->abort();
        udp->deleteLater();
    }
    if (shareIt != localShares_.end() && shareIt->second.status != "closing" && shareIt->second.activeConnections == 0 && shareIt->second.oneUse && shareIt->second.used) {
        closeLocalShare(shareId, true, "One-use Local Link completed");
    } else if (shareIt != localShares_.end() && shareIt->second.status != "closing" && shareIt->second.activeConnections == 0 && shareIt->second.connectionsOpened >= shareIt->second.maxConnections) {
        closeLocalShare(shareId, true, "Local Link connection quota exhausted");
    }
}

void PeerSession::closeLocalShare(const QString& shareId, bool notifyPeer, const QString& reason) {
    auto it = localShares_.find(shareId.toStdString());
    if (it == localShares_.end()) {
        return;
    }
    const LocalShare snapshot = it->second;
    it->second.status = "closing";
    for (auto pendingIt = pendingLocalLinkOpens_.begin(); pendingIt != pendingLocalLinkOpens_.end();) {
        if (pendingIt->second.shareId == shareId) pendingIt = pendingLocalLinkOpens_.erase(pendingIt);
        else ++pendingIt;
    }
    std::vector<QString> streamIds;
    for (const auto& entry : tunnelStreams_) {
        if (entry.second.shareId == shareId) {
            streamIds.push_back(entry.second.id);
        }
    }
    for (const QString& streamId : streamIds) {
        closeTunnelStream(streamId, notifyPeer, reason);
    }
    if (snapshot.server) {
        snapshot.server->close();
        snapshot.server->deleteLater();
    }
    if (snapshot.udpServer) {
        snapshot.udpServer->close();
        snapshot.udpServer->deleteLater();
    }
    if (notifyPeer && secure_) {
        sendControl({{"action", "link_revoke"}, {"id", shareId}, {"capabilityToken", snapshot.capabilityToken}, {"reason", reason.left(180)}});
    }
    localShares_.erase(shareId.toStdString());
    emit localLinkRemoved(shareId, reason);
    emitLocalLinkAudit(snapshot, "removed", reason);
}

void PeerSession::clearLocalLinks(bool notifyPeer) {
    std::vector<QString> ids;
    for (const auto& entry : localShares_) {
        ids.push_back(entry.second.id);
    }
    for (const QString& id : ids) {
        closeLocalShare(id, notifyPeer, "Session ended");
    }
}

void PeerSession::expireLocalLinks() {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    std::vector<QString> expiredShares;
    std::vector<QString> idleStreams;
    std::vector<PendingLocalLinkOpen> expiredApprovals;
    for (const auto& entry : localShares_) {
        if (entry.second.expiresAt > 0 && entry.second.expiresAt <= now) {
            expiredShares.push_back(entry.second.id);
        }
    }
    for (const auto& entry : pendingLocalLinkOpens_) {
        if (entry.second.expiresAt <= now) expiredApprovals.push_back(entry.second);
    }
    for (const auto& entry : tunnelStreams_) {
        const auto shareIt = localShares_.find(entry.second.shareId.toStdString());
        if (shareIt != localShares_.end() && entry.second.lastActivityAt > 0 &&
            now - entry.second.lastActivityAt >= static_cast<qint64>(shareIt->second.idleTimeoutSeconds) * 1000LL) {
            idleStreams.push_back(entry.second.id);
        }
    }
    for (const PendingLocalLinkOpen& pending : expiredApprovals) {
        QString ignored;
        approveLocalLinkConnection(pending.shareId, pending.streamId, true, &ignored);
    }
    for (const QString& streamId : idleStreams) {
        closeTunnelStream(streamId, true, "Idle timeout");
    }
    for (const QString& id : expiredShares) {
        closeLocalShare(id, true, "Local Link expired");
    }
}

void PeerSession::emitLocalLinkState(const LocalShare& share, const QString& detail) {
    emit localLinkStateChanged({
        {"shareId", share.id},
        {"direction", share.outgoing ? "shared" : "mounted"},
        {"label", share.label},
        {"protocol", share.protocol},
        {"targetAddress", share.targetAddress},
        {"targetPort", share.targetPort},
        {"localPort", share.localPort},
        {"maxConnections", share.maxConnections},
        {"activeConnections", share.activeConnections},
        {"bandwidthKbps", QString::number(share.bandwidthKbps)},
        {"idleTimeoutSeconds", share.idleTimeoutSeconds},
        {"oneUse", share.oneUse},
        {"requireUserPresence", share.requireUserPresence},
        {"sourceKind", share.sourceKind},
        {"sourceFingerprint", share.sourceFingerprint},
        {"sourceGroupId", share.sourceGroupId},
        {"status", share.status},
        {"connectionsOpened", share.connectionsOpened},
        {"connectionsDenied", share.connectionsDenied},
        {"expiresAt", QString::number(share.expiresAt)},
        {"bytesUp", QString::number(share.bytesUp)},
        {"bytesDown", QString::number(share.bytesDown)},
        {"lastUsedAt", QString::number(share.lastUsedAt)},
        {"detail", detail}
    });
}

void PeerSession::emitLocalLinkCountersIfDue(LocalShare& share) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now - share.lastStateEmitAt < 1000) return;
    share.lastStateEmitAt = now;
    emitLocalLinkState(share, "Capability counters updated");
}

void PeerSession::emitLocalLinkAudit(const LocalShare& share, const QString& action, const QString& detail) {
    emit localLinkAudit({
        {"time", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
        {"shareId", share.id},
        {"action", action},
        {"protocol", share.protocol},
        {"port", share.targetPort},
        {"sourceKind", share.sourceKind},
        {"sourceGroupId", share.sourceGroupId},
        {"connectionsOpened", share.connectionsOpened},
        {"connectionsDenied", share.connectionsDenied},
        {"activeConnections", share.activeConnections},
        {"bytesUp", QString::number(share.bytesUp)},
        {"bytesDown", QString::number(share.bytesDown)},
        {"detail", detail.left(160)}
    });
}

