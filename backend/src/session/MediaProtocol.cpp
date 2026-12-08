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

void PeerSession::handleMediaSignal(const QByteArray& payload) {
    if (payload.isEmpty() || payload.size() > 65536) {
        invokeLog("Rejected oversized encrypted call signaling");
        return;
    }
    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(payload, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject()) {
        invokeLog("Rejected malformed encrypted call signaling");
        return;
    }
    const QJsonObject object = document.object();
    QString validationError;
    if (!validateMediaSignalObject(object, &validationError)) {
        invokeLog("Rejected invalid encrypted call signaling: " + validationError);
        return;
    }
    const QString type = object.value("type").toString();
    const QString transport = object.value("transport").toString();
    if (onionTransport_ && (type == "rtc-description" || type == "rtc-candidate" || (!transport.isEmpty() && transport != "onion-media-v1"))) {
        invokeLog("Rejected direct WebRTC signaling on the Tor onion application transport");
        return;
    }
    if (!onionTransport_ && transport == "onion-media-v1") {
        invokeLog("Rejected onion media signaling on a direct WebRTC transport");
        return;
    }
    if (highPrivacyEnabled() && transport != "onion-media-v1" && type != "call-invite" && type != "call-reject" && type != "call-end") {
        invokeLog("Rejected direct media signaling because high-privacy metadata mode requires Tor onion media");
        return;
    }
    emit mediaSignalReceived(object);
}

void PeerSession::handleOnionMediaChunk(const QByteArray& payload) {
    constexpr int fixedHeaderSize = 46;
    constexpr int maximumChunkBytes = 192 * 1024;
    if (!onionTransport_ || !callActive_ || payload.size() < fixedHeaderSize || payload.size() > fixedHeaderSize + 96 + maximumChunkBytes) {
        invokeLog("Rejected onion media outside an active onion call or with an invalid size");
        return;
    }
    const std::uint8_t version = static_cast<std::uint8_t>(payload.at(0));
    const std::uint8_t flags = static_cast<std::uint8_t>(payload.at(1));
    const std::uint8_t kindCode = static_cast<std::uint8_t>(payload.at(2));
    const std::uint8_t reserved = static_cast<std::uint8_t>(payload.at(3));
    if (version != 1U || (flags & ~0x03U) != 0U || reserved != 0U || kindCode < 1U || kindCode > 4U) {
        invokeLog("Rejected malformed onion media header");
        return;
    }
    const bool startsStream = (flags & 0x01U) != 0U;
    const bool endsStream = (flags & 0x02U) != 0U;
    const QString callId = QUuid::fromRfc4122(payload.mid(4, 16)).toString(QUuid::WithoutBraces);
    const QString streamId = QUuid::fromRfc4122(payload.mid(20, 16)).toString(QUuid::WithoutBraces);
    const quint64 sequence = readU64be(payload.constData() + 36);
    const quint16 mimeLength = (static_cast<quint16>(static_cast<unsigned char>(payload.at(44))) << 8U) |
                               static_cast<quint16>(static_cast<unsigned char>(payload.at(45)));
    if (!validUuid(callId) || !validUuid(streamId) || callId != activeCallId_ || sequence > 100000000ULL || mimeLength == 0U || mimeLength > 96U || payload.size() < fixedHeaderSize + mimeLength) {
        invokeLog("Rejected onion media identifiers, sequence, or MIME length");
        return;
    }
    const QString mime = QString::fromUtf8(payload.mid(fixedHeaderSize, mimeLength));
    static const QRegularExpression mimePattern("^(audio|video)/(webm|ogg)(;codecs=[A-Za-z0-9._,+-]+)?$");
    const bool controlKind = kindCode == 4U;
    if ((!controlKind && !mimePattern.match(mime).hasMatch()) || (controlKind && mime != "application/gpq-group-media-control")) {
        invokeLog("Rejected unsupported onion media MIME type");
        return;
    }
    const QByteArray data = payload.mid(fixedHeaderSize + mimeLength);
    const int maximumKindBytes = controlKind ? 4096 : maximumChunkBytes;
    if (data.size() > maximumKindBytes || ((startsStream || endsStream) && !data.isEmpty())) {
        invokeLog("Rejected oversized onion media fragment or non-empty stream marker");
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (incomingOnionMediaRateWindowStartMs_ == 0 || now - incomingOnionMediaRateWindowStartMs_ >= 1000) {
        incomingOnionMediaRateWindowStartMs_ = now;
        incomingOnionMediaRateBytes_ = 0;
        incomingOnionMediaRateChunks_ = 0;
    }
    if (incomingOnionMediaRateChunks_ >= 24 || incomingOnionMediaRateBytes_ + data.size() > 5LL * 1024LL * 1024LL) {
        invokeLog("Rejected onion media sender that exceeded the bounded receive rate");
        return;
    }
    incomingOnionMediaRateChunks_ += 1;
    incomingOnionMediaRateBytes_ += data.size();
    const QString kind = kindCode == 1U ? "audio" : kindCode == 2U ? "video" : kindCode == 3U ? "screen" : "control";
    const bool mimeMatchesKind = kind == "audio" ? mime.startsWith("audio/") : kind == "control" ? mime == "application/gpq-group-media-control" : mime.startsWith("video/");
    if (!mimeMatchesKind) {
        invokeLog("Rejected onion media kind and MIME mismatch");
        return;
    }
    const QString key = callId + ":" + streamId + ":" + kind;
    // Stream accounting is scoped to the currently active call. A failed or
    // raced teardown must never consume one of the next call's bounded slots.
    for (auto it = outgoingOnionMediaSequences_.begin(); it != outgoingOnionMediaSequences_.end();) {
        if (!it.key().startsWith(activeCallId_ + ":")) it = outgoingOnionMediaSequences_.erase(it);
        else ++it;
    }
    if (startsStream) {
        const bool mainSlot = kind == "audio" || kind == "video";
        for (auto it = incomingOnionMediaSequences_.begin(); it != incomingOnionMediaSequences_.end();) {
            const QString existingKey = it.key();
            const bool sameCall = existingKey.startsWith(callId + ":");
            const bool sameSlot = kind == "screen"
                ? existingKey.endsWith(":screen")
                : mainSlot
                    ? (existingKey.endsWith(":audio") || existingKey.endsWith(":video"))
                    : existingKey.endsWith(QStringLiteral(":") + kind);
            if (sameCall && sameSlot && existingKey != key) {
                incomingOnionMediaMimes_.remove(existingKey);
                it = incomingOnionMediaSequences_.erase(it);
            } else {
                ++it;
            }
        }
    }
    const auto existing = incomingOnionMediaSequences_.constFind(key);
    if (existing == incomingOnionMediaSequences_.constEnd()) {
        if (!startsStream || endsStream || sequence != 0U || incomingOnionMediaSequences_.size() >= 8) {
            invokeLog("Rejected onion media stream without a valid authenticated start marker or within the stream bound");
            return;
        }
        incomingOnionMediaMimes_.insert(key, mime);
    } else {
        if (startsStream || sequence != existing.value() + 1U || incomingOnionMediaMimes_.value(key) != mime) {
            invokeLog("Rejected replayed, out-of-order, or MIME-changing onion media fragment");
            return;
        }
    }
    if (endsStream) {
        incomingOnionMediaSequences_.remove(key);
        incomingOnionMediaMimes_.remove(key);
    } else {
        incomingOnionMediaSequences_.insert(key, sequence);
    }
    emit onionMediaChunkReceived(QJsonObject{
        {"version", 1},
        {"callId", callId},
        {"streamId", streamId},
        {"kind", kind},
        {"mime", mime},
        {"sequence", static_cast<qint64>(sequence)},
        {"start", startsStream},
        {"final", endsStream},
        {"receivedAt", QString::number(QDateTime::currentMSecsSinceEpoch())}
    }, data);
}

bool PeerSession::setCallActive(bool active, const QString& callId, QString* error) {
    if (active) {
        if (!secure_ || !validUuid(callId)) {
            if (error) {
                *error = "A valid secure call id is required";
            }
            return false;
        }
        if (highPrivacyEnabled() && !onionTransport_) {
            if (error) *error = "High-privacy metadata mode requires Tor onion media and blocks direct WebRTC calls";
            return false;
        }
        const bool newCall = !callActive_ || activeCallId_ != callId;
        if (newCall) {
            incomingOnionMediaSequences_.clear();
            incomingOnionMediaMimes_.clear();
            outgoingOnionMediaSequences_.clear();
            incomingOnionMediaRateWindowStartMs_ = 0;
            incomingOnionMediaRateBytes_ = 0;
            incomingOnionMediaRateChunks_ = 0;
            outgoingOnionMediaRateWindowStartMs_ = 0;
            outgoingOnionMediaRateBytes_ = 0;
            outgoingOnionMediaRateChunks_ = 0;
        }
        activeCallId_ = callId;
        if (highPrivacyEnabled()) {
            highPrivacyCallStartPaddingRemaining_ = secureRandomRange(2, std::max(2, config_.highPrivacyStartPaddingRecords));
        }
    } else {
        if (highPrivacyEnabled() && callActive_) {
            QString paddingError;
            const int paddingRecords = secureRandomRange(std::max(2, config_.highPrivacyStopPaddingRecords / 2), std::max(2, config_.highPrivacyStopPaddingRecords));
            if (!enqueueHighPrivacyPaddingRecords(paddingRecords, &paddingError) && !paddingError.isEmpty()) invokeLog("Unable to queue group-call stop padding: " + paddingError);
        }
        highPrivacyCallStartPaddingRemaining_ = 0;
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
    }
    callActive_ = active;
    emit diagnosticsUpdated(diagnostics());
    return true;
}

bool PeerSession::validateMediaSignalObject(const QJsonObject& signal, QString* error) {
    const auto reject = [error](const QString& message) {
        if (error) *error = message;
        return false;
    };
    static const QStringList allowedTypes{"call-invite", "call-accept", "call-reject", "call-end", "rtc-description", "rtc-candidate", "media-state", "quality-state", "screen-state"};
    const QString type = signal.value("type").toString();
    const QString callId = signal.value("callId").toString();
    const QString transport = signal.value("transport").toString();
    if (!allowedTypes.contains(type) || !validUuid(callId)) return reject("unknown type or invalid call identifier");
    if (transport != "direct-webrtc" && transport != "onion-media-v1") return reject("missing or unsupported call transport");

    if (type == "call-invite" || type == "call-accept") {
        const QString mode = signal.value("mode").toString();
        const QString suite = signal.value("mediaSuite").toString();
        if (mode != "voice" && mode != "video") return reject("unsupported call mode");
        if ((transport == "direct-webrtc" && suite != "GPQ-Media/2") ||
            (transport == "onion-media-v1" && suite != "GPQ-AEAD/3")) return reject("call media suite does not match its transport");
        if (transport == "onion-media-v1") {
            if (!signal.value("onionMediaTypes").isArray()) return reject("onion media capability list is missing");
            const QJsonArray types = signal.value("onionMediaTypes").toArray();
            if (types.isEmpty() || types.size() > 16) return reject("onion media capability list is outside bounds");
            QSet<QString> seen;
            static const QRegularExpression mediaTypePattern("^(audio|video)/(webm|ogg)(;codecs=[A-Za-z0-9._,+-]+)?$");
            bool hasModeType = false;
            for (const QJsonValue& value : types) {
                const QString mediaType = value.toString();
                if (!value.isString() || mediaType.size() > 96 || !mediaTypePattern.match(mediaType).hasMatch() || seen.contains(mediaType)) return reject("onion media capability is invalid or duplicated");
                seen.insert(mediaType);
                if ((mode == "voice" && mediaType.startsWith("audio/")) || (mode == "video" && mediaType.startsWith("video/"))) hasModeType = true;
            }
            if (!hasModeType) return reject("onion media capability list cannot carry the requested mode");
        } else if (signal.contains("onionMediaTypes")) {
            return reject("direct calls must not include onion media capabilities");
        }
    } else if (type == "call-reject") {
        if (signal.contains("reason") && !signal.value("reason").isString()) return reject("call rejection reason is invalid");
        const QString reason = signal.value("reason").toString();
        if (reason.size() > 256 || reason.toUtf8().size() > 1024) return reject("call rejection reason is oversized");
    } else if (type == "call-end") {
        if (signal.contains("reason") && !signal.value("reason").isString()) return reject("call end reason is invalid");
        const QString reason = signal.value("reason").toString();
        if (reason.size() > 512 || reason.toUtf8().size() > 2048) return reject("call end reason is oversized");
    } else if (type == "rtc-description") {
        if (transport != "direct-webrtc" || !signal.value("description").isObject()) return reject("RTC description requires direct WebRTC");
        const QJsonObject description = signal.value("description").toObject();
        const QString descriptionType = description.value("type").toString();
        const QString sdp = description.value("sdp").toString();
        if ((descriptionType != "offer" && descriptionType != "answer") || sdp.isEmpty() || sdp.size() > 49152 || sdp.toUtf8().size() > 65536) return reject("RTC description is malformed or oversized");
    } else if (type == "rtc-candidate") {
        if (transport != "direct-webrtc" || !signal.value("candidate").isObject()) return reject("RTC candidate requires direct WebRTC");
        const QJsonObject candidate = signal.value("candidate").toObject();
        const QString candidateText = candidate.value("candidate").toString();
        const QString sdpMid = candidate.value("sdpMid").toString();
        const QJsonValue lineValue = candidate.value("sdpMLineIndex");
        const QJsonValue usernameFragmentValue = candidate.value("usernameFragment");
        if (candidateText.isEmpty() || candidateText.size() > 8192 || candidateText.toUtf8().size() > 16384 || sdpMid.size() > 256) return reject("RTC candidate is malformed or oversized");
        if (!lineValue.isUndefined() && !lineValue.isNull() && (!lineValue.isDouble() || lineValue.toInt(-1) < 0 || lineValue.toInt() > 128)) return reject("RTC candidate media-line index is invalid");
        if (!usernameFragmentValue.isUndefined() && !usernameFragmentValue.isNull() && (!usernameFragmentValue.isString() || usernameFragmentValue.toString().size() > 512)) return reject("RTC candidate username fragment is invalid");
    } else if (type == "media-state") {
        if (!signal.value("camera").isBool()) return reject("media-state camera flag is missing");
        if (signal.contains("muted") && !signal.value("muted").isBool()) return reject("media-state muted flag is invalid");
        if (signal.contains("screen") && !signal.value("screen").isBool()) return reject("media-state screen flag is invalid");
    } else if (type == "quality-state") {
        if (transport != "direct-webrtc" || !signal.value("packetLoss").isDouble() || !signal.value("rtt").isDouble() || !signal.value("adaptive").isBool()) return reject("quality-state fields are invalid");
        const double loss = signal.value("packetLoss").toDouble(-1.0);
        const double rtt = signal.value("rtt").toDouble(-1.0);
        if (!std::isfinite(loss) || !std::isfinite(rtt) || loss < 0.0 || loss > 100.0 || rtt < 0.0 || rtt > 120000.0) return reject("quality-state values are outside bounds");
    } else if (type == "screen-state") {
        if (!signal.value("sharing").isBool()) return reject("screen-state sharing flag is missing");
        if (signal.contains("paused") && !signal.value("paused").isBool()) return reject("screen-state pause flag is invalid");
        if (signal.contains("quality")) {
            const QString quality = signal.value("quality").toString();
            if (quality != "data-saver" && quality != "auto" && quality != "balanced" && quality != "high") return reject("screen-state quality is invalid");
        }
        if (signal.contains("frameRate") && (!signal.value("frameRate").isDouble() || signal.value("frameRate").toInt() < 1 || signal.value("frameRate").toInt() > 120)) return reject("screen-state frame rate is invalid");
    }
    return true;
}

bool PeerSession::sendMediaSignal(const QJsonObject& signal, QString* error) {
    if (config_.torOnly && !onionTransport_) {
        if (error) {
            *error = "Strict Tor-only mode permits call signaling only after a Tor onion application session is established.";
        }
        return false;
    }
    if (!secure_) {
        if (error) {
            *error = "The encrypted session is not established yet";
        }
        return false;
    }
    QString validationError;
    if (!validateMediaSignalObject(signal, &validationError)) {
        if (error) *error = "The call signaling message is invalid: " + validationError;
        return false;
    }
    const QString type = signal.value("type").toString();
    const QString transport = signal.value("transport").toString();
    if (onionTransport_ && (type == "rtc-description" || type == "rtc-candidate" || (!transport.isEmpty() && transport != "onion-media-v1"))) {
        if (error) {
            *error = "Tor onion calls use onion-media-v1 and refuse ICE, RTP, and direct WebRTC signaling";
        }
        return false;
    }
    if (!onionTransport_ && transport == "onion-media-v1") {
        if (error) {
            *error = "Onion media signaling requires a Tor onion application session";
        }
        return false;
    }
    const QByteArray serialized = QJsonDocument(signal).toJson(QJsonDocument::Compact);
    if (serialized.isEmpty() || serialized.size() > 65536) {
        if (error) {
            *error = "Call signaling is limited to 64 KB";
        }
        return false;
    }
    return sendEncrypted(4, serialized, error);
}

bool PeerSession::sendOnionMediaChunk(const QJsonObject& metadata, const QByteArray& data, QString* error) {
    constexpr int maximumChunkBytes = 192 * 1024;
    if (!onionTransport_ || !secure_ || !callActive_) {
        if (error) *error = "An active verified Tor onion call is required before streaming media";
        return false;
    }
    const QString callId = metadata.value("callId").toString();
    const QString streamId = metadata.value("streamId").toString();
    const QString kind = metadata.value("kind").toString();
    const QString mime = metadata.value("mime").toString().trimmed();
    const quint64 sequence = metadata.value("sequence").toVariant().toULongLong();
    const bool startsStream = metadata.value("start").toBool(false);
    const bool endsStream = metadata.value("final").toBool(false);
    static const QRegularExpression mimePattern("^(audio|video)/(webm|ogg)(;codecs=[A-Za-z0-9._,+-]+)?$");
    const bool controlKind = kind == "control";
    const int maximumKindBytes = controlKind ? 4096 : maximumChunkBytes;
    const bool supportedMime = controlKind ? mime == "application/gpq-group-media-control" : mimePattern.match(mime).hasMatch();
    if (!validUuid(callId) || !validUuid(streamId) || callId != activeCallId_ ||
        (kind != "audio" && kind != "video" && kind != "screen" && !controlKind) || !supportedMime ||
        sequence > 100000000ULL || data.size() > maximumKindBytes) {
        if (error) *error = "The onion media fragment metadata or payload is invalid";
        return false;
    }
    if ((startsStream || endsStream) && !data.isEmpty()) {
        if (error) *error = "Onion media stream markers must not contain media bytes";
        return false;
    }
    const bool mimeMatchesKind = kind == "audio" ? mime.startsWith("audio/") : kind == "control" ? mime == "application/gpq-group-media-control" : mime.startsWith("video/");
    if (!mimeMatchesKind) {
        if (error) *error = "The onion media kind and MIME type do not match";
        return false;
    }
    const QString key = callId + ":" + streamId + ":" + kind;
    if (startsStream) {
        const bool mainSlot = kind == "audio" || kind == "video";
        for (auto it = outgoingOnionMediaSequences_.begin(); it != outgoingOnionMediaSequences_.end();) {
            const QString existingKey = it.key();
            const bool sameCall = existingKey.startsWith(callId + ":");
            const bool sameSlot = kind == "screen"
                ? existingKey.endsWith(":screen")
                : mainSlot
                    ? (existingKey.endsWith(":audio") || existingKey.endsWith(":video"))
                    : existingKey.endsWith(QStringLiteral(":") + kind);
            if (sameCall && sameSlot && existingKey != key) it = outgoingOnionMediaSequences_.erase(it);
            else ++it;
        }
    }
    const auto existing = outgoingOnionMediaSequences_.constFind(key);
    if (existing == outgoingOnionMediaSequences_.constEnd()) {
        // UI teardown can race with setCallActive(false), which clears the native
        // stream table before a MediaRecorder's empty final marker runs. Treat that
        // local close as an idempotent no-op: emit no ciphertext and do not advance
        // the ratchet. A real new stream must still begin at sequence zero.
        if (endsStream && !startsStream && data.isEmpty()) return true;
        if (!startsStream || endsStream || sequence != 0U || outgoingOnionMediaSequences_.size() >= 8) {
            if (error) *error = QString("The onion media stream must begin with sequence zero, a start marker, and an available stream slot (kind=%1 sequence=%2 start=%3 final=%4 slots=%5)").arg(kind).arg(sequence).arg(startsStream).arg(endsStream).arg(outgoingOnionMediaSequences_.size());
            return false;
        }
    } else if (startsStream || sequence != existing.value() + 1U) {
        if (error) *error = "The onion media fragment is replayed or out of order";
        return false;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (outgoingOnionMediaRateWindowStartMs_ == 0 || now - outgoingOnionMediaRateWindowStartMs_ >= 1000) {
        outgoingOnionMediaRateWindowStartMs_ = now;
        outgoingOnionMediaRateBytes_ = 0;
        outgoingOnionMediaRateChunks_ = 0;
    }
    if (outgoingOnionMediaRateChunks_ >= 24 || outgoingOnionMediaRateBytes_ + data.size() > 5LL * 1024LL * 1024LL) {
        if (error) *error = "The onion media sender exceeded the bounded real-time rate";
        return false;
    }
    // Media must never monopolize the ordered Tor ciphertext stream. Once a
    // modest amount of already-encrypted data is pending, stop admitting new
    // media before ratchet encryption so chat/control frames retain headroom.
    // Do not reorder or drop ciphertext after encryption: that would create a
    // ratchet-counter gap at the peer.
    if (!controlKind && onionSocket_) {
        constexpr qint64 mediaBacklogLimit = 384LL * 1024LL;
        const qint64 pendingBytes = onionWriteQueueBytes_ + onionSocket_->bytesToWrite();
        if (pendingBytes >= mediaBacklogLimit) {
            if (error) *error = "Tor onion media paused because the encrypted send queue is congested; chat and control traffic keep priority";
            return false;
        }
    }
    const QByteArray mimeBytes = mime.toUtf8();
    if (mimeBytes.isEmpty() || mimeBytes.size() > 96) {
        if (error) *error = "The onion media MIME type is invalid";
        return false;
    }
    const std::uint8_t flags = static_cast<std::uint8_t>((startsStream ? 0x01U : 0U) | (endsStream ? 0x02U : 0U));
    const std::uint8_t kindCode = kind == "audio" ? 1U : kind == "video" ? 2U : kind == "screen" ? 3U : 4U;
    QByteArray payload;
    payload.reserve(46 + mimeBytes.size() + data.size());
    payload.append(static_cast<char>(1));
    payload.append(static_cast<char>(flags));
    payload.append(static_cast<char>(kindCode));
    payload.append(static_cast<char>(0));
    payload.append(QUuid(callId).toRfc4122());
    payload.append(QUuid(streamId).toRfc4122());
    payload.append(u64be(sequence));
    payload.append(static_cast<char>((mimeBytes.size() >> 8) & 0xff));
    payload.append(static_cast<char>(mimeBytes.size() & 0xff));
    payload.append(mimeBytes);
    payload.append(data);
    if (!sendEncrypted(6, payload, error)) return false;
    outgoingOnionMediaRateChunks_ += 1;
    outgoingOnionMediaRateBytes_ += data.size();
    if (endsStream) outgoingOnionMediaSequences_.remove(key);
    else outgoingOnionMediaSequences_.insert(key, sequence);
    return true;
}

QJsonObject PeerSession::mediaKeyMaterial(const QString& callId, QString* error) const {
    if (!secure_ || !crypto_ || !crypto_->isEstablished() || !callActive_ || !validUuid(callId) || callId != activeCallId_) {
        if (error) {
            *error = "A verified secure call is required before deriving media keys";
        }
        return {};
    }
    const auto material = crypto_->mediaKeyMaterial(callId.toUtf8(), error);
    if (!material) {
        return {};
    }
    return {
        {"suite", "GPQ-Media/2 ML-KEM-768+X25519/HKDF-SHA-256/AES-256-GCM"},
        {"epoch", QString::number(material->epoch)},
        {"sendAudioKey", QString::fromLatin1(material->sendAudioKey.toBase64())},
        {"receiveAudioKey", QString::fromLatin1(material->receiveAudioKey.toBase64())},
        {"sendVideoKey", QString::fromLatin1(material->sendVideoKey.toBase64())},
        {"receiveVideoKey", QString::fromLatin1(material->receiveVideoKey.toBase64())},
        {"sendAudioNoncePrefix", QString::fromLatin1(material->sendAudioNoncePrefix.toBase64())},
        {"receiveAudioNoncePrefix", QString::fromLatin1(material->receiveAudioNoncePrefix.toBase64())},
        {"sendVideoNoncePrefix", QString::fromLatin1(material->sendVideoNoncePrefix.toBase64())},
        {"receiveVideoNoncePrefix", QString::fromLatin1(material->receiveVideoNoncePrefix.toBase64())}
    };
}

quint64 PeerSession::mediaEpoch() const {
    return crypto_ ? static_cast<quint64>(crypto_->mediaEpoch()) : 0;
}

