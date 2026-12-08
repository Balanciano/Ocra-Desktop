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
#include <QtGlobal>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <zstd.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <cstdint>
#include <exception>
#include <limits>
#include <iterator>
#include <stdexcept>
#include <utility>
#include <thread>
#include <variant>

QByteArray PeerSession::hmacSha256(const QByteArray& key, const QByteArray& data) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(data.constData()), static_cast<size_t>(data.size()), reinterpret_cast<unsigned char*>(output.data()), &length)) {
        return {};
    }
    output.resize(static_cast<int>(length));
    return output;
}

QString PeerSession::randomBase32(int characters) {
    static const QString alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    QByteArray random(characters, '\0');
    if (characters <= 0 || RAND_bytes(reinterpret_cast<unsigned char*>(random.data()), characters) != 1) {
        return {};
    }
    QString result;
    result.reserve(characters);
    for (int i = 0; i < random.size(); ++i) {
        result.append(alphabet.at(static_cast<unsigned char>(random.at(i)) & 31U));
    }
    return result;
}

bool PeerSession::constantTimeEqual(const QByteArray& left, const QByteArray& right) {
    return left.size() == right.size() && !left.isEmpty() && CRYPTO_memcmp(left.constData(), right.constData(), static_cast<size_t>(left.size())) == 0;
}

QJsonObject PeerSession::signalObject(const SignalBundle& bundle, bool includeSecret) {
    QJsonObject object;
    object.insert("version", 2);
    object.insert("kind", bundle.kind);
    object.insert("session", bundle.sessionId);
    if (includeSecret) {
        object.insert("secret", bundle.sessionSecret);
    }
    object.insert("descriptionType", QString::fromStdString(bundle.descriptionType));
    object.insert("sdp", QString::fromStdString(bundle.sdp));
    QJsonArray candidates;
    for (const auto& candidate : bundle.candidates) {
        QJsonObject item;
        item.insert("candidate", QString::fromStdString(candidate.candidate));
        item.insert("mid", QString::fromStdString(candidate.mid));
        candidates.append(item);
    }
    object.insert("candidates", candidates);
    return object;
}

QByteArray PeerSession::canonicalSignalJson(const SignalBundle& bundle, bool includeSecret) {
    return QJsonDocument(signalObject(bundle, includeSecret)).toJson(QJsonDocument::Compact);
}

bool PeerSession::createOffer(const AppConfig& config, QString* error) {
    if (config.torOnly) {
        if (error) {
            *error = "Strict Tor-only mode blocks Google STUN and direct WebRTC. Use an onion transport; calls and port access are intentionally unavailable until that Tor transport is active.";
        }
        return false;
    }
    const QString sessionId = randomBase32(20);
    const QString sessionSecret = randomBase32(52);
    if (sessionId.isEmpty() || sessionSecret.isEmpty()) {
        if (error) {
            *error = "Secure random connection-code generation failed";
        }
        return false;
    }
    if (!initialize(config, Role::Host, sessionId, sessionSecret, error)) {
        return false;
    }
    try {
        peerConnection_->setLocalDescription(rtc::Description::Type::Offer);
    } catch (const std::exception& ex) {
        if (error) *error = "Unable to create the local WebRTC offer: " + QString::fromUtf8(ex.what());
        stop();
        return false;
    }
    invokeStatus("Creating a direct P2P offer with Google STUN");
    invokeLog("Gathering direct connection routes; no API key or signaling server is being used");
    return true;
}

bool PeerSession::createOnionOffer(const AppConfig& config,
                                   const QString& onionAddress,
                                   int onionVirtualPort,
                                   int localListenPort,
                                   bool multiplexGateway,
                                   QString* inviteCode,
                                   QString* error) {
    const QString normalizedOnion = onionAddress.trimmed().toLower();
    static const QRegularExpression onionPattern("^[a-z2-7]{56}\\.onion$");
    if (!onionPattern.match(normalizedOnion).hasMatch()) {
        if (error) {
            *error = "Enter a valid Tor v3 onion address";
        }
        return false;
    }
    if (validPort(onionVirtualPort) == 0 || (!multiplexGateway && validPort(localListenPort) == 0) || (multiplexGateway && localListenPort != 0 && validPort(localListenPort) == 0)) {
        if (error) {
            *error = "The onion virtual port and local hidden-service target port must be between 1 and 65535";
        }
        return false;
    }

    const QString sessionId = randomBase32(20);
    const QString sessionSecret = randomBase32(52);
    if (sessionId.isEmpty() || sessionSecret.isEmpty()) {
        if (error) {
            *error = "Secure random onion invitation generation failed";
        }
        return false;
    }
    if (!initialize(config, Role::Host, sessionId, sessionSecret, error, false)) {
        return false;
    }
    // Tor onion circuits are latency/bandwidth constrained.  The direct-transport
    // "maximum" profile uses 1 MiB fixed cells, which can overwhelm an onion
    // stream before control/chat frames drain.  Keep the camouflage cadence, but
    // use the normal authenticated size buckets for onion sessions.
    if (crypto_ && !highPrivacyEnabled()) crypto_->setMaximumCellPadding(false);

    onionTransport_ = true;
    onionMultiplex_ = multiplexGateway;
    onionAddress_ = normalizedOnion;
    onionVirtualPort_ = onionVirtualPort;
    onionLocalListenPort_ = localListenPort;
    onionServer_ = new QTcpServer(this);
    const QHostAddress onionLoopback(QStringLiteral("127.1.0.1"));
    if (!onionServer_->listen(onionLoopback, static_cast<quint16>(localListenPort))) {
        if (error) {
            *error = "Unable to listen on the Tor hidden-service target port: " + onionServer_->errorString();
        }
        stop();
        return false;
    }
    onionLocalListenPort_ = static_cast<int>(onionServer_->serverPort());

    QPointer<PeerSession> self(this);
    connect(onionServer_, &QTcpServer::newConnection, this, [self] {
        if (!self || !self->onionServer_) {
            return;
        }
        while (self->onionServer_->hasPendingConnections()) {
            QTcpSocket* socket = self->onionServer_->nextPendingConnection();
            if (!socket) {
                continue;
            }
            if (self->onionSocket_ && self->onionSocket_->state() == QAbstractSocket::ConnectedState) {
                socket->disconnectFromHost();
                socket->deleteLater();
                self->invokeLog("Rejected an extra onion connection because this invitation is already in use");
                continue;
            }
            self->attachOnionSocket(socket);
            self->onionServer_->close();
            break;
        }
    });

    QString codeError;
    const QString code = buildOnionInvite(&codeError);
    if (code.isEmpty()) {
        if (error) {
            *error = codeError;
        }
        stop();
        return false;
    }
    if (inviteCode) {
        *inviteCode = code;
    }
    invokeStatus("Waiting for the peer through the Tor onion service");
    if (onionMultiplex_) {
        invokeLog(QString("Multiplexed onion session ready on isolated loopback port %1 behind %2:%3")
                      .arg(onionLocalListenPort_)
                      .arg(normalizedOnion)
                      .arg(onionVirtualPort));
    } else {
        invokeLog(QString("Onion listener ready on 127.1.0.1:%1; Tor must map %2:%3 to this port")
                      .arg(onionLocalListenPort_)
                      .arg(normalizedOnion)
                      .arg(onionVirtualPort));
    }
    return true;
}

bool PeerSession::joinOnion(const AppConfig& config, const QString& inviteCode, QString* error) {
    QString onionAddress;
    QString sessionId;
    QString sessionSecret;
    bool multiplexGateway = false;
    int onionPort = 0;
    if (!parseOnionInvite(inviteCode, &onionAddress, &onionPort, &sessionId, &sessionSecret, &multiplexGateway, error)) {
        return false;
    }
    if (!initialize(config, Role::Joiner, sessionId, sessionSecret, error, false)) {
        return false;
    }
    if (crypto_ && !highPrivacyEnabled()) crypto_->setMaximumCellPadding(false);

    onionTransport_ = true;
    onionMultiplex_ = multiplexGateway;
    onionAddress_ = onionAddress;
    onionVirtualPort_ = onionPort;
    onionConnectDeadlineMs_ = QDateTime::currentMSecsSinceEpoch() + 300000;
    onionConnectDeadlineTimer_.start(300000);
    onionReconnectAttempts_ = 0;
    connectOnionJoiner();
    return true;
}

void PeerSession::connectOnionJoiner() {
    if (stopping_ || role_ != Role::Joiner || !onionTransport_ || onionAddress_.isEmpty() || onionVirtualPort_ <= 0) {
        return;
    }
    if (onionConnectDeadlineMs_ > 0 && QDateTime::currentMSecsSinceEpoch() >= onionConnectDeadlineMs_) {
        invokeStatus("Tor onion service did not become reachable within five minutes");
        invokeLog(QString("Tor onion connection exhausted %1 publication retries").arg(onionReconnectAttempts_));
        secure_ = false;
        stop();
        emit disconnected();
        return;
    }
    if (onionSocket_) {
        onionSocket_->disconnect(this);
        onionSocket_->abort();
        onionSocket_->deleteLater();
        onionSocket_ = nullptr;
    }
    QTcpSocket* socket = new QTcpSocket(this);
    socket->setProxy(QNetworkProxy(QNetworkProxy::Socks5Proxy,
                                   config_.torSocksHost,
                                   static_cast<quint16>(config_.torSocksPort)));
    attachOnionSocket(socket);
    invokeStatus(onionReconnectAttempts_ == 0
                     ? "Connecting through Tor to the onion service"
                     : "Waiting for the Tor onion service to finish publishing");
    invokeLog(QString("Opening a strict Tor SOCKS connection to %1:%2 (attempt %3)")
                  .arg(onionAddress_)
                  .arg(onionVirtualPort_)
                  .arg(onionReconnectAttempts_ + 1));
    socket->connectToHost(onionAddress_, static_cast<quint16>(onionVirtualPort_));
    // A SOCKS server can accept TCP and leave negotiation pending indefinitely.
    // Give a stalled attempt room to build a circuit, then retry within the
    // existing overall deadline instead of spending all five minutes on it.
    QTimer::singleShot(90000, socket, [this, socket] {
        if (onionSocket_ != socket || secure_ || onionConnectDeadlineMs_ <= 0 ||
            socket->state() == QAbstractSocket::ConnectedState) return;
        invokeLog("Tor SOCKS negotiation stalled; retrying the onion connection");
        scheduleOnionReconnect(QAbstractSocket::ProxyConnectionTimeoutError);
    });
}

bool PeerSession::scheduleOnionReconnect(QAbstractSocket::SocketError error) {
    if (stopping_ || role_ != Role::Joiner || secure_ || !onionTransport_ || onionConnectDeadlineMs_ <= 0) {
        return false;
    }
    switch (error) {
    case QAbstractSocket::HostNotFoundError:
    case QAbstractSocket::ConnectionRefusedError:
    case QAbstractSocket::RemoteHostClosedError:
    case QAbstractSocket::SocketTimeoutError:
    case QAbstractSocket::NetworkError:
    case QAbstractSocket::ProxyConnectionRefusedError:
    case QAbstractSocket::ProxyConnectionClosedError:
    case QAbstractSocket::ProxyNotFoundError:
    case QAbstractSocket::ProxyConnectionTimeoutError:
    case QAbstractSocket::ProxyProtocolError:
        // Tor may report an unpublished/temporarily unreachable onion as a SOCKS
        // protocol failure such as "TTL expired". Before the secure handshake has
        // completed these are publication/reachability failures, not authenticated
        // protocol failures, so keep retrying until the existing five-minute deadline.
        break;
    default:
        return false;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now >= onionConnectDeadlineMs_) {
        return false;
    }
    ++onionReconnectAttempts_;
    const int delayMs = std::min(5000, 750 + onionReconnectAttempts_ * 250);
    if (!onionReconnectTimer_.isActive()) onionReconnectTimer_.start(delayMs);
    if (onionSocket_) onionSocket_->abort();
    invokeLog(QString("Tor onion service is not reachable yet; retrying in %1 ms").arg(delayMs));
    return true;
}

QString PeerSession::buildOnionInvite(QString* error) const {
    if (!onionTransport_ || role_ != Role::Host || onionAddress_.isEmpty() || onionVirtualPort_ <= 0 ||
        sessionId_.isEmpty() || sessionSecret_.isEmpty()) {
        if (error) {
            *error = "The onion invitation state is incomplete";
        }
        return {};
    }
    QJsonObject object{
        {"version", onionMultiplex_ ? 2 : 1},
        {"transport", onionMultiplex_ ? "onion-multiplex" : "onion"},
        {"onion", onionAddress_},
        {"port", onionVirtualPort_},
        {"session", sessionId_},
        {"secret", sessionSecret_}
    };
    const QByteArray canonical = QJsonDocument(object).toJson(QJsonDocument::Compact);
    const QByteArray auth = hmacSha256(sessionSecret_.toUtf8(), QByteArray(onionMultiplex_ ? "GPQ-ONION-INVITE/2|" : "GPQ-ONION-INVITE/1|") + canonical);
    if (auth.size() != 32) {
        if (error) {
            *error = "Unable to authenticate the onion invitation";
        }
        return {};
    }
    object.insert("auth", QString::fromLatin1(auth.toHex()));
    const QByteArray compressed = qCompress(QJsonDocument(object).toJson(QJsonDocument::Compact), 9);
    if (compressed.isEmpty()) {
        if (error) {
            *error = "Unable to encode the onion invitation";
        }
        return {};
    }
    return QString(onionMultiplex_ ? "GPQO2:" : "GPQO1:") + QString::fromLatin1(compressed.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

bool PeerSession::parseOnionInvite(const QString& code,
                                   QString* onionAddress,
                                   int* onionPort,
                                   QString* sessionId,
                                   QString* sessionSecret,
                                   bool* multiplexGateway,
                                   QString* error) const {
    QString compact = code.trimmed();
    compact.remove(QRegularExpression("[\\u200B\\u200C\\u200D\\u2060\\uFEFF`\"']"));
    compact.remove(QRegularExpression("\\s+"));
    const bool gpqo1 = compact.startsWith("GPQO1:", Qt::CaseInsensitive);
    const bool gpqo2 = compact.startsWith("GPQO2:", Qt::CaseInsensitive);
    if (!gpqo1 && !gpqo2) {
        if (error) {
            *error = "The onion invitation does not contain a GPQO1 or GPQO2 prefix";
        }
        return false;
    }
    QByteArray encoded = compact.mid(6).toLatin1();
    while ((encoded.size() % 4) != 0) {
        encoded.append('=');
    }
    if (encoded.isEmpty() || encoded.size() > 64 * 1024) {
        if (error) {
            *error = "The onion invitation has an invalid size";
        }
        return false;
    }
    const QByteArray compressed = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (compressed.size() < 4) {
        if (error) {
            *error = "The onion invitation is not valid Base64URL data";
        }
        return false;
    }
    const quint32 declaredSize = readU32be(compressed.constData());
    if (declaredSize == 0 || declaredSize > 32U * 1024U) {
        if (error) {
            *error = "The onion invitation declares an invalid expanded size";
        }
        return false;
    }
    const QByteArray serialized = qUncompress(compressed);
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(serialized, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error) {
            *error = "The onion invitation contains invalid JSON";
        }
        return false;
    }
    QJsonObject object = document.object();
    const QString suppliedAuthText = object.take("auth").toString();
    const QString onion = object.value("onion").toString().trimmed().toLower();
    const int port = object.value("port").toInt();
    const QString sid = object.value("session").toString();
    const QString secret = object.value("secret").toString();
    static const QRegularExpression onionPattern("^[a-z2-7]{56}\\.onion$");
    static const QRegularExpression idPattern("^[A-Z2-9]{20}$");
    static const QRegularExpression secretPattern("^[A-Z2-9]{52}$");
    const int version = object.value("version").toInt();
    const QString transport = object.value("transport").toString();
    const bool multiplex = version == 2 && transport == "onion-multiplex" && gpqo2;
    const bool legacy = version == 1 && transport == "onion" && gpqo1;
    if ((!legacy && !multiplex) ||
        !onionPattern.match(onion).hasMatch() || validPort(port) == 0 ||
        !idPattern.match(sid).hasMatch() || !secretPattern.match(secret).hasMatch()) {
        if (error) {
            *error = "The onion invitation contains invalid routing or session data";
        }
        return false;
    }
    const QByteArray suppliedAuth = QByteArray::fromHex(suppliedAuthText.toLatin1());
    const QByteArray canonical = QJsonDocument(object).toJson(QJsonDocument::Compact);
    const QByteArray expectedAuth = hmacSha256(secret.toUtf8(), QByteArray(multiplex ? "GPQ-ONION-INVITE/2|" : "GPQ-ONION-INVITE/1|") + canonical);
    if (!constantTimeEqual(suppliedAuth, expectedAuth)) {
        if (error) {
            *error = "The onion invitation failed its integrity check";
        }
        return false;
    }
    if (onionAddress) *onionAddress = onion;
    if (onionPort) *onionPort = port;
    if (sessionId) *sessionId = sid;
    if (sessionSecret) *sessionSecret = secret;
    if (multiplexGateway) *multiplexGateway = multiplex;
    return true;
}

bool PeerSession::sendOnionMultiplexHeader(QString* error) {
    if (!onionMultiplex_ || role_ != Role::Joiner || !onionSocket_ || onionSocket_->state() != QAbstractSocket::ConnectedState) {
        if (error) *error = "The multiplexed onion route is not connected";
        return false;
    }
    QByteArray nonce(16, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(nonce.data()), nonce.size()) != 1) {
        if (error) *error = "Secure random multiplex routing generation failed";
        return false;
    }
    const QByteArray session = sessionId_.toLatin1();
    QByteArray context("GooglePQShare/onion-mux/v2", 26);
    context.append('\0');
    const QByteArray auth = hmacSha256(sessionSecret_.toUtf8(), context + session + nonce);
    context.fill('\0');
    if (session.size() != 20 || auth.size() != 32) {
        nonce.fill('\0');
        if (error) *error = "The multiplexed onion routing header could not be authenticated";
        return false;
    }
    QByteArray header("GPQMUX2\n", 8);
    header.append(session);
    header.append(nonce);
    header.append(auth);
    nonce.fill('\0');
    if (onionSocket_->write(header) != header.size()) {
        header.fill('\0');
        if (error) *error = onionSocket_->errorString().isEmpty() ? "Unable to send the multiplexed onion routing header" : onionSocket_->errorString();
        return false;
    }
    header.fill('\0');
    return true;
}

void PeerSession::attachOnionSocket(QTcpSocket* socket) {
    if (!socket) {
        return;
    }
    if (onionSocket_ && onionSocket_ != socket) {
        onionSocket_->disconnect(this);
        onionSocket_->disconnectFromHost();
        onionSocket_->deleteLater();
    }
    clearOnionWriteQueue();
    onionSocket_ = socket;
    onionReadBuffer_.clear();
    QPointer<PeerSession> self(this);
    connect(socket, &QTcpSocket::connected, this, [self] {
        if (self) {
            self->onionReconnectTimer_.stop();
            self->onionConnectDeadlineTimer_.stop();
            self->onionConnectDeadlineMs_ = 0;
            self->invokeLog("Tor onion application stream connected");
            if (self->onionMultiplex_ && self->role_ == Role::Joiner) {
                QString error;
                if (!self->sendOnionMultiplexHeader(&error)) {
                    self->invokeLog(error);
                    self->stop();
                    emit self->disconnected();
                    return;
                }
            }
            self->handleDataChannelOpen();
        }
    });
    connect(socket, &QTcpSocket::readyRead, this, [self] {
        if (self) self->handleOnionReadyRead();
    });
    connect(socket, &QTcpSocket::bytesWritten, this, [self](qint64) {
        if (self) self->flushOnionWriteQueue();
    });
    connect(socket, &QTcpSocket::disconnected, this, [self] {
        if (self) {
            self->handleOnionDisconnected();
        }
    });
    connect(socket, &QTcpSocket::errorOccurred, this, [self](QAbstractSocket::SocketError error) {
        if (self && self->onionSocket_) {
            self->invokeLog("Tor onion stream error: " + self->onionSocket_->errorString());
            self->scheduleOnionReconnect(error);
        }
    });
    if (socket->state() == QAbstractSocket::ConnectedState) {
        invokeLog("Tor onion application stream accepted");
        handleDataChannelOpen();
    }
}

void PeerSession::handleOnionReadyRead() {
    if (!onionSocket_) {
        return;
    }
    if (onionSocket_->bytesAvailable() > 4 * 1024 * 1024 - onionReadBuffer_.size()) {
        invokeLog("Rejected an oversized onion transport buffer");
        stop();
        emit disconnected();
        return;
    }
    if (onionReadBuffer_.isEmpty()) {
        onionReadBuffer_ = onionSocket_->readAll();
    } else {
        onionReadBuffer_.append(onionSocket_->readAll());
    }
    qsizetype consumed = 0;
    while (onionReadBuffer_.size() - consumed >= 5) {
        const char* frame = onionReadBuffer_.constData() + consumed;
        const std::uint8_t kind = static_cast<std::uint8_t>(frame[0]);
        const std::uint32_t length = readU32be(frame + 1);
        if ((kind != 1U && kind != 2U) || length == 0U || length > 2U * 1024U * 1024U) {
            invokeLog("Rejected a malformed onion transport frame");
            stop();
            emit disconnected();
            return;
        }
        if (onionReadBuffer_.size() - consumed < 5 + static_cast<qsizetype>(length)) {
            break;
        }
        const QByteArray payload(frame + 5, length);
        consumed += 5 + length;
        if (kind == 1U) {
            handleTextMessage(payload);
        } else {
            handleBinaryMessage(payload);
        }
        if (stopping_) return;
    }
    if (consumed) onionReadBuffer_.remove(0, consumed);
}

void PeerSession::handleOnionDisconnected() {
    if (stopping_ || onionReconnectTimer_.isActive()) {
        return;
    }
    invokeStatus("Tor onion connection closed");
    secure_ = false;
    stop();
    emit disconnected();
}

void PeerSession::clearOnionWriteQueue() {
    for (auto& frame : onionWriteQueue_) frame.fill('\0');
    onionWriteQueue_.clear();
    onionWriteOffset_ = 0;
    onionWriteQueueBytes_ = 0;
    onionWriteFlushActive_ = false;
}

void PeerSession::flushOnionWriteQueue() {
    if (onionWriteFlushActive_) return;
    onionWriteFlushActive_ = true;

    // Keep only a bounded amount in Qt's opaque socket buffer so latency-sensitive
    // chat/control frames are not trapped behind a long media burst.
    constexpr qint64 socketBufferTarget = 256LL * 1024LL;
    while (onionSocket_ && onionSocket_->state() == QAbstractSocket::ConnectedState && !onionWriteQueue_.empty()) {
        const qint64 buffered = onionSocket_->bytesToWrite();
        if (buffered >= socketBufferTarget) break;
        const QByteArray& front = onionWriteQueue_.front();
        const qint64 allowance = std::max<qint64>(1, socketBufferTarget - buffered);
        const qint64 request = std::min<qint64>(allowance, front.size() - onionWriteOffset_);
        const qint64 written = onionSocket_->write(front.constData() + onionWriteOffset_, request);
        if (written < 0) {
            invokeLog("Tor onion write failed while draining the bounded send queue: " + onionSocket_->errorString());
            onionSocket_->abort();
            break;
        }
        if (written == 0) {
            QPointer<PeerSession> self(this);
            QTimer::singleShot(10, this, [self] { if (self) self->flushOnionWriteQueue(); });
            break;
        }
        onionWriteOffset_ += static_cast<qsizetype>(written);
        onionWriteQueueBytes_ -= written;
        if (onionWriteOffset_ == front.size()) {
            onionWriteQueue_.pop_front();
            onionWriteOffset_ = 0;
        }
    }

    onionWriteFlushActive_ = false;
}

bool PeerSession::sendOnionFrame(std::uint8_t kind, const QByteArray& payload, QString* error) {
    if (!onionSocket_ || onionSocket_->state() != QAbstractSocket::ConnectedState) {
        if (error) *error = "The Tor onion application stream is not connected";
        return false;
    }
    if ((kind != 1U && kind != 2U) || payload.isEmpty() || payload.size() > 2 * 1024 * 1024) {
        if (error) *error = "The Tor onion frame has an invalid size or type";
        return false;
    }

    QByteArray frame;
    frame.reserve(5 + payload.size());
    frame.append(static_cast<char>(kind));
    frame.append(u32be(static_cast<std::uint32_t>(payload.size())));
    frame.append(payload);

    constexpr qint64 hardQueueLimit = 8LL * 1024LL * 1024LL;
    const qint64 totalQueued = onionWriteQueueBytes_ + onionSocket_->bytesToWrite() + frame.size();
    if (totalQueued > hardQueueLimit) {
        frame.fill('\0');
        if (error) *error = "The Tor onion send queue reached its bounded backpressure limit";
        return false;
    }

    onionWriteQueueBytes_ += frame.size();
    onionWriteQueue_.push_back(std::move(frame));
    flushOnionWriteQueue();
    return true;
}

bool PeerSession::createAnswer(const AppConfig& config, const QString& offerCode, QString* error) {
    if (config.torOnly) {
        if (error) {
            *error = "Strict Tor-only mode blocks Google STUN and direct WebRTC. Use an onion transport instead of a GPQS2 direct invite.";
        }
        return false;
    }
    const auto bundle = parseConnectionCode(offerCode, "offer", QString(), QString(), error);
    if (!bundle) {
        return false;
    }
    if (!initialize(config, Role::Joiner, bundle->sessionId, bundle->sessionSecret, error)) {
        return false;
    }
    if (!applyRemoteBundle(*bundle, error)) {
        stop();
        return false;
    }
    if (!createNegotiatedDataChannel(error)) {
        stop();
        return false;
    }
    try {
        peerConnection_->setLocalDescription(rtc::Description::Type::Answer);
    } catch (const std::exception& ex) {
        if (error) *error = "Unable to create the local WebRTC answer: " + QString::fromUtf8(ex.what());
        stop();
        return false;
    }
    invokeStatus("Creating the answer with Google STUN");
    invokeLog("Offer accepted locally; gathering a direct P2P answer");
    return true;
}

bool PeerSession::applyAnswer(const QString& answerCode, QString* error) {
    if (config_.torOnly) {
        if (error) {
            *error = "Strict Tor-only mode refuses direct WebRTC answers.";
        }
        return false;
    }
    if (role_ != Role::Host || !peerConnection_) {
        if (error) {
            *error = "Create an offer before applying an answer";
        }
        return false;
    }
    if (remoteDescriptionApplied_) {
        if (error) {
            *error = "An answer has already been applied to this offer";
        }
        return false;
    }
    const auto bundle = parseConnectionCode(answerCode, "answer", sessionId_, sessionSecret_, error);
    if (!bundle) {
        return false;
    }
    if (!applyRemoteBundle(*bundle, error)) {
        return false;
    }
    invokeStatus("Answer applied; establishing the direct P2P connection");
    invokeLog("Remote answer applied without contacting a signaling service");
    return true;
}


bool PeerSession::createNegotiatedDataChannel(QString* error) {
    std::shared_ptr<rtc::PeerConnection> peer;
    {
        std::lock_guard lock(sessionMutex_);
        if (dataChannel_) return true;
        peer = peerConnection_;
    }
    if (!peer) {
        if (error) *error = "The peer connection is not initialized";
        return false;
    }
    try {
        rtc::DataChannelInit secureChannelInit;
        secureChannelInit.negotiated = true;
        secureChannelInit.id = static_cast<std::uint16_t>(0);
        attachDataChannel(peer->createDataChannel("google-pq-share", secureChannelInit));
        return true;
    } catch (const std::exception& ex) {
        if (error) *error = "Unable to create the negotiated secure data channel: " + QString::fromUtf8(ex.what());
        return false;
    }
}

void PeerSession::createPeerConnection() {
    rtc::Configuration rtcConfig;
    rtcConfig.disableAutoNegotiation = true;
    rtcConfig.maxMessageSize = 1024 * 1024;
    const bool sandboxExercise = qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1;
    if (sandboxExercise) {
        bool validBasePort = false;
        const int basePort = qEnvironmentVariableIntValue("GPQ_TEST_BASE_PORT", &validBasePort);
        if (validBasePort && basePort >= 10000 && basePort <= 64000) {
            rtcConfig.portRangeBegin = static_cast<std::uint16_t>(basePort + 20);
            rtcConfig.portRangeEnd = static_cast<std::uint16_t>(basePort + 39);
        }
        rtcConfig.enableIceTcp = true;
    } else {
        rtcConfig.iceServers.emplace_back("stun:stun.l.google.com:19302");
        rtcConfig.iceServers.emplace_back("stun:stun1.l.google.com:19302");
        rtcConfig.iceServers.emplace_back("stun:stun2.l.google.com:19302");
    }
    peerConnection_ = std::make_shared<rtc::PeerConnection>(rtcConfig);
    QPointer<PeerSession> self(this);
    peerConnection_->onLocalDescription([self](rtc::Description description) {
        if (self) {
            self->storeLocalDescription(description);
        }
    });
    peerConnection_->onLocalCandidate([self](rtc::Candidate candidate) {
        if (self) {
            self->storeLocalCandidate(candidate);
        }
    });
    peerConnection_->onGatheringStateChange([self](rtc::PeerConnection::GatheringState state) {
        if (self && state == rtc::PeerConnection::GatheringState::Complete) {
            self->markGatheringComplete();
        }
    });
    peerConnection_->onDataChannel([self](std::shared_ptr<rtc::DataChannel> channel) {
        if (channel) {
            channel->close();
        }
        if (self) {
            self->invokeLog("Rejected an unexpected in-band data channel; the secure channel is explicitly negotiated");
        }
    });
    peerConnection_->onStateChange([self](rtc::PeerConnection::State state) {
        if (!self) {
            return;
        }
        if (state == rtc::PeerConnection::State::Connected) {
            self->invokeStatus("Direct P2P transport connected");
            self->invokeLog("WebRTC peer connection established through Google STUN discovery");
        } else if (state == rtc::PeerConnection::State::Failed) {
            self->invokeStatus("Direct connection failed; this network may require a relay");
            self->invokeLog("The peers could not establish a direct route through their NAT or firewall");
            QMetaObject::invokeMethod(self.data(), [self] {
                if (self) {
                    emit self->disconnected();
                }
            }, Qt::QueuedConnection);
        } else if (state == rtc::PeerConnection::State::Disconnected || state == rtc::PeerConnection::State::Closed) {
            self->invokeStatus("Peer connection disconnected");
            QMetaObject::invokeMethod(self.data(), [self] {
                if (self) {
                    emit self->disconnected();
                }
            }, Qt::QueuedConnection);
        }
    });
}

void PeerSession::storeLocalDescription(const rtc::Description& description) {
    {
        std::lock_guard lock(signalingMutex_);
        if (stopping_ || localCodeEmitted_) {
            return;
        }
        localSdp_ = std::string(description);
        localDescriptionType_ = description.typeString();
    }
    maybeEmitLocalConnectionCode();
}

void PeerSession::storeLocalCandidate(const rtc::Candidate& candidate) {
    std::lock_guard lock(signalingMutex_);
    if (stopping_ || localCodeEmitted_) {
        return;
    }
    const SignalCandidate value{std::string(candidate), candidate.mid()};
    const auto duplicate = std::find_if(localCandidates_.begin(), localCandidates_.end(), [&value](const SignalCandidate& existing) {
        return existing.candidate == value.candidate && existing.mid == value.mid;
    });
    if (duplicate == localCandidates_.end()) {
        localCandidates_.push_back(value);
    }
}

void PeerSession::markGatheringComplete() {
    {
        std::lock_guard lock(signalingMutex_);
        gatheringComplete_ = true;
    }
    invokeLog("Direct-route discovery completed");
    maybeEmitLocalConnectionCode();
}

void PeerSession::maybeEmitLocalConnectionCode() {
    QString code;
    QString error;
    bool answer = false;
    {
        std::lock_guard lock(signalingMutex_);
        if (stopping_ || localCodeEmitted_ || !gatheringComplete_ || !localSdp_ || !localDescriptionType_) {
            return;
        }
        code = buildConnectionCodeLocked(&error);
        if (!code.isEmpty()) {
            localCodeEmitted_ = true;
            answer = role_ == Role::Joiner;
        }
    }
    if (code.isEmpty()) {
        if (!error.isEmpty()) {
            invokeLog("Unable to create the connection code: " + error);
            invokeStatus("Connection-code generation failed");
        }
        return;
    }
    QPointer<PeerSession> self(this);
    QMetaObject::invokeMethod(this, [self, code, answer] {
        if (self) {
            emit self->localConnectionCodeReady(code, answer);
        }
    }, Qt::QueuedConnection);
}

QString PeerSession::buildConnectionCodeLocked(QString* error) const {
    if (!localSdp_ || !localDescriptionType_ || sessionId_.isEmpty() || sessionSecret_.isEmpty()) {
        if (error) {
            *error = "Local signaling data is incomplete";
        }
        return {};
    }
    SignalBundle bundle;
    bundle.kind = role_ == Role::Host ? "offer" : "answer";
    bundle.sessionId = sessionId_;
    bundle.sessionSecret = sessionSecret_;
    bundle.sdp = *localSdp_;
    bundle.descriptionType = *localDescriptionType_;
    bundle.candidates = localCandidates_;
    const bool includeSecret = role_ == Role::Host;
    QJsonObject object = signalObject(bundle, includeSecret);
    const QByteArray canonical = QJsonDocument(object).toJson(QJsonDocument::Compact);
    const QByteArray authentication = hmacSha256(sessionSecret_.toUtf8(), QByteArray("GPQS2-SIGNAL|") + canonical);
    if (authentication.size() != 32) {
        if (error) {
            *error = "Unable to authenticate the connection code";
        }
        return {};
    }
    object.insert("auth", QString::fromLatin1(authentication.toHex()));
    const QByteArray serialized = QJsonDocument(object).toJson(QJsonDocument::Compact);
    const QByteArray compressed = qCompress(serialized, 9);
    if (compressed.isEmpty()) {
        if (error) {
            *error = "Unable to compress the connection code";
        }
        return {};
    }
    return "GPQS2:" + QString::fromLatin1(compressed.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

std::optional<PeerSession::SignalBundle> PeerSession::parseConnectionCode(const QString& code, const QString& expectedKind, const QString& expectedSessionId, const QString& expectedSecret, QString* error) {
    QString compact = code.trimmed();
    compact.remove(QRegularExpression("[\u200B\u200C\u200D\u2060\uFEFF`\"']"));
    compact.remove(QRegularExpression("\\s+"));
    const qsizetype prefixIndex = compact.indexOf("GPQS2:", 0, Qt::CaseInsensitive);
    if (prefixIndex < 0) {
        if (error) {
            *error = "The connection code does not contain the GPQS2 prefix";
        }
        return std::nullopt;
    }
    compact = compact.mid(prefixIndex);
    if (!compact.startsWith("GPQS2:", Qt::CaseInsensitive)) {
        if (error) {
            *error = "The connection code does not contain the GPQS2 prefix";
        }
        return std::nullopt;
    }
    compact.replace(0, 6, "GPQS2:");
    QByteArray encoded = compact.mid(6).toLatin1();
    while ((encoded.size() % 4) != 0) {
        encoded.append('=');
    }
    if (encoded.isEmpty() || encoded.size() > 4 * 1024 * 1024) {
        if (error) {
            *error = "The connection code has an invalid size";
        }
        return std::nullopt;
    }
    const QByteArray compressed = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (compressed.isNull() || compressed.size() < 4) {
        if (error) {
            *error = "The connection code is not valid Base64URL data";
        }
        return std::nullopt;
    }
    const quint32 declaredSize = (static_cast<quint32>(static_cast<unsigned char>(compressed.at(0))) << 24U) |
                                 (static_cast<quint32>(static_cast<unsigned char>(compressed.at(1))) << 16U) |
                                 (static_cast<quint32>(static_cast<unsigned char>(compressed.at(2))) << 8U) |
                                 static_cast<quint32>(static_cast<unsigned char>(compressed.at(3)));
    if (declaredSize == 0 || declaredSize > 2U * 1024U * 1024U) {
        if (error) {
            *error = "The connection code declares an invalid expanded size";
        }
        return std::nullopt;
    }
    const QByteArray serialized = qUncompress(compressed);
    if (serialized.isEmpty() || serialized.size() > 2 * 1024 * 1024) {
        if (error) {
            *error = "The connection code could not be decompressed";
        }
        return std::nullopt;
    }
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(serialized, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        if (error) {
            *error = "The connection code contains invalid JSON";
        }
        return std::nullopt;
    }
    const QJsonObject object = document.object();
    if (object.value("version").toInt() != 2) {
        if (error) {
            *error = "The connection code uses an unsupported version";
        }
        return std::nullopt;
    }
    SignalBundle bundle;
    bundle.kind = object.value("kind").toString();
    bundle.sessionId = object.value("session").toString();
    bundle.sessionSecret = expectedSecret.isEmpty() ? object.value("secret").toString() : expectedSecret;
    bundle.descriptionType = object.value("descriptionType").toString().toLower().toStdString();
    bundle.sdp = object.value("sdp").toString().toStdString();
    if (bundle.kind != expectedKind || bundle.descriptionType != expectedKind.toStdString()) {
        if (error) {
            if (bundle.kind == "offer" && expectedKind == "answer") {
                *error = "The pasted code is the original offer. Paste the answer returned by the other person";
            } else if (bundle.kind == "answer" && expectedKind == "offer") {
                *error = "The pasted code is an answer, but this device needs the host offer";
            } else {
                *error = "The connection code has the wrong offer or answer type";
            }
        }
        return std::nullopt;
    }
    const QRegularExpression idPattern("^[A-Z2-9]{20}$");
    const QRegularExpression secretPattern("^[A-Z2-9]{52}$");
    if (!idPattern.match(bundle.sessionId).hasMatch() || !secretPattern.match(bundle.sessionSecret).hasMatch()) {
        if (error) {
            *error = "The connection code contains an invalid session identifier or secret";
        }
        return std::nullopt;
    }
    if (!expectedSessionId.isEmpty() && bundle.sessionId != expectedSessionId) {
        if (error) {
            *error = "This answer belongs to a different offer";
        }
        return std::nullopt;
    }
    const QJsonArray candidates = object.value("candidates").toArray();
    if (candidates.size() > 64 || bundle.sdp.empty() || bundle.sdp.size() > 1024 * 1024) {
        if (error) {
            *error = "The connection code contains invalid SDP or too many routes";
        }
        return std::nullopt;
    }
    bundle.candidates.reserve(static_cast<size_t>(candidates.size()));
    for (const QJsonValue& value : candidates) {
        if (!value.isObject()) {
            if (error) {
                *error = "The connection code contains a malformed route";
            }
            return std::nullopt;
        }
        const QJsonObject item = value.toObject();
        const QString candidate = item.value("candidate").toString();
        const QString mid = item.value("mid").toString();
        if (candidate.isEmpty() || candidate.size() > 8192 || mid.size() > 256) {
            if (error) {
                *error = "The connection code contains an invalid route";
            }
            return std::nullopt;
        }
        bundle.candidates.push_back({candidate.toStdString(), mid.toStdString()});
    }
    const QByteArray suppliedAuthentication = QByteArray::fromHex(object.value("auth").toString().toLatin1());
    const bool includeSecret = bundle.kind == "offer";
    const QByteArray canonical = canonicalSignalJson(bundle, includeSecret);
    const QByteArray expectedAuthentication = hmacSha256(bundle.sessionSecret.toUtf8(), QByteArray("GPQS2-SIGNAL|") + canonical);
    if (!constantTimeEqual(suppliedAuthentication, expectedAuthentication)) {
        if (error) {
            *error = "The connection code failed its integrity check";
        }
        return std::nullopt;
    }
    return bundle;
}

bool PeerSession::applyRemoteBundle(const SignalBundle& bundle, QString* error) {
    std::shared_ptr<rtc::PeerConnection> peer;
    {
        std::lock_guard lock(sessionMutex_);
        peer = peerConnection_;
    }
    if (!peer) {
        if (error) {
            *error = "The peer connection is not initialized";
        }
        return false;
    }
    const auto state = peer->signalingState();
    if (bundle.kind == "answer" && state != rtc::PeerConnection::SignalingState::HaveLocalOffer) {
        if (error) *error = QString("WebRTC cannot apply an answer while the local signaling state is %1").arg(static_cast<int>(state));
        return false;
    }
    if (bundle.kind == "offer" && state != rtc::PeerConnection::SignalingState::Stable) {
        if (error) *error = QString("WebRTC cannot apply an offer while the local signaling state is %1").arg(static_cast<int>(state));
        return false;
    }
    try {
        peer->setRemoteDescription(rtc::Description(bundle.sdp, bundle.descriptionType));
        remoteDescriptionApplied_ = true;
    } catch (const std::exception& ex) {
        if (error) {
            *error = QString("WebRTC rejected the remote %1 description: %2").arg(bundle.kind, QString::fromUtf8(ex.what()));
        }
        return false;
    }
    int acceptedCandidates = 0;
    int rejectedCandidates = 0;
    for (const SignalCandidate& candidate : bundle.candidates) {
        try {
            peer->addRemoteCandidate(rtc::Candidate(candidate.candidate, candidate.mid));
            ++acceptedCandidates;
        } catch (const std::exception& ex) {
            ++rejectedCandidates;
            invokeLog(QString("Ignored one unusable remote route: %1").arg(QString::fromUtf8(ex.what())));
        }
    }
    if (rejectedCandidates > 0) {
        invokeLog(QString("Remote %1 accepted with %2 usable route(s) and %3 ignored route(s)").arg(bundle.kind).arg(acceptedCandidates).arg(rejectedCandidates));
    } else {
        invokeLog(QString("Remote %1 accepted with %2 route(s)").arg(bundle.kind).arg(acceptedCandidates));
    }
    return true;
}

void PeerSession::attachDataChannel(const std::shared_ptr<rtc::DataChannel>& channel) {
    if (!channel) {
        return;
    }
    {
        std::lock_guard lock(sessionMutex_);
        dataChannel_ = channel;
    }
    QPointer<PeerSession> self(this);
    channel->onOpen([self] {
        if (!self) {
            return;
        }
        QMetaObject::invokeMethod(self.data(), [self] {
            if (self) {
                self->handleDataChannelOpen();
            }
        }, Qt::QueuedConnection);
    });
    channel->onClosed([self] {
        if (self) {
            self->invokeStatus("P2P data channel closed");
            QMetaObject::invokeMethod(self.data(), [self] {
                // Check an active transfer immediately even if its pump is
                // sleeping until the piece acknowledgement deadline.
                if (self && self->transferPumpTimer_.isActive()) {
                    self->pumpOutgoingTransfer();
                }
            }, Qt::QueuedConnection);
        }
    });
    channel->onError([self](std::string error) {
        if (self) {
            self->invokeLog("Data channel error: " + QString::fromStdString(error));
        }
    });
    channel->onMessage([self](auto message) {
        if (!self) {
            return;
        }
        if (std::holds_alternative<std::string>(message)) {
            const std::string& text = std::get<std::string>(message);
            const QByteArray data(text.data(), static_cast<int>(text.size()));
            QMetaObject::invokeMethod(self.data(), [self, data] {
                if (self) {
                    self->handleTextMessage(data);
                }
            }, Qt::QueuedConnection);
        } else {
            const rtc::binary& binary = std::get<rtc::binary>(message);
            const QByteArray data(reinterpret_cast<const char*>(binary.data()), static_cast<qsizetype>(binary.size()));
            QMetaObject::invokeMethod(self.data(), [self, data] {
                if (self) {
                    self->handleBinaryMessage(data);
                }
            }, Qt::QueuedConnection);
        }
    });
}

void PeerSession::handleDataChannelOpen() {
    {
        std::lock_guard lock(sessionMutex_);
        handshakeError_.clear();
    }
    QString vaultError;
    if (!ensureVaultReadyForHandshake(&vaultError)) {
        {
            std::lock_guard lock(sessionMutex_);
            handshakeError_ = vaultError;
        }
        invokeLog("Secure vault readiness check failed: " + vaultError);
        invokeStatus("Secure handshake failed");
        return;
    }
    invokeStatus("Negotiating ML-KEM-768 + X25519 session keys");
    invokeLog("P2P data channel opened; starting the hybrid post-quantum handshake");
    if (role_ == Role::Host && crypto_) {
        const QByteArray hello = crypto_->beginHandshake();
        if (hello.isEmpty()) {
            {
                std::lock_guard lock(sessionMutex_);
                handshakeError_ = "Unable to start the ML-KEM-768 + X25519 handshake";
            }
            invokeLog("Unable to start the secure handshake");
            invokeStatus("Secure handshake failed");
            return;
        }
        if (!sendText(hello)) {
            {
                std::lock_guard lock(sessionMutex_);
                handshakeError_ = "Unable to send the secure-handshake hello";
            }
            invokeLog("Unable to send the secure-handshake hello");
            invokeStatus("Secure handshake failed");
        }
    }
}

