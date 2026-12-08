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

namespace {
constexpr int MaxChatCodeUnits = 4000;
constexpr int MaxChatUtf8Bytes = 16384;
constexpr int MaxChatLines = 128;
constexpr int MaxCombiningRun = 8;
constexpr int MaxZeroWidthRun = 4;
constexpr int MaxIncomingChatPerSecond = 20;

bool isBidiControl(uint codePoint) {
    return codePoint == 0x061cU || codePoint == 0x200eU || codePoint == 0x200fU ||
           (codePoint >= 0x202aU && codePoint <= 0x202eU) ||
           (codePoint >= 0x2066U && codePoint <= 0x2069U);
}

bool isZeroWidthFormat(uint codePoint) {
    return codePoint == 0x200bU || codePoint == 0x200cU || codePoint == 0x200dU ||
           codePoint == 0x2060U || codePoint == 0xfeffU;
}

bool validateChatText(const QString& text, QByteArray* utf8Out = nullptr) {
    if (text.isEmpty() || text.size() > MaxChatCodeUnits) {
        return false;
    }
    const QByteArray utf8 = text.toUtf8();
    if (utf8.isEmpty() || utf8.size() > MaxChatUtf8Bytes) {
        return false;
    }

    int lines = 1;
    int combiningRun = 0;
    int zeroWidthRun = 0;
    for (qsizetype index = 0; index < text.size(); ++index) {
        const QChar first = text.at(index);
        uint codePoint = first.unicode();
        if (first.isHighSurrogate() && index + 1 < text.size() && text.at(index + 1).isLowSurrogate()) {
            codePoint = QChar::surrogateToUcs4(first, text.at(++index));
        } else if (first.isHighSurrogate() || first.isLowSurrogate()) {
            return false;
        }

        if ((codePoint < 0x20U && codePoint != '\n' && codePoint != '\t') || codePoint == 0x7fU || isBidiControl(codePoint)) {
            return false;
        }
        if (codePoint == '\n' && ++lines > MaxChatLines) {
            return false;
        }

        const QChar::Category category = QChar::category(codePoint);
        const bool combining = category == QChar::Mark_NonSpacing || category == QChar::Mark_SpacingCombining || category == QChar::Mark_Enclosing;
        combiningRun = combining ? combiningRun + 1 : 0;
        if (combiningRun > MaxCombiningRun) {
            return false;
        }

        zeroWidthRun = isZeroWidthFormat(codePoint) ? zeroWidthRun + 1 : 0;
        if (zeroWidthRun > MaxZeroWidthRun) {
            return false;
        }
    }

    if (utf8Out) {
        *utf8Out = utf8;
    }
    return true;
}

bool validateReactionText(const QString& text) {
    if (text.isEmpty() || text.size() > 16) {
        return false;
    }
    const QByteArray utf8 = text.toUtf8();
    if (utf8.isEmpty() || utf8.size() > 64) {
        return false;
    }
    int scalarCount = 0;
    for (qsizetype index = 0; index < text.size(); ++index) {
        const QChar first = text.at(index);
        uint codePoint = first.unicode();
        if (first.isHighSurrogate() && index + 1 < text.size() && text.at(index + 1).isLowSurrogate()) {
            codePoint = QChar::surrogateToUcs4(first, text.at(++index));
        } else if (first.isHighSurrogate() || first.isLowSurrogate()) {
            return false;
        }
        if (codePoint < 0x20U || codePoint == 0x7fU || QChar::category(codePoint) == QChar::Other_Control) {
            return false;
        }
        if (++scalarCount > 12) {
            return false;
        }
    }
    return true;
}
}

bool PeerSession::sendControl(const QJsonObject& object, QString* error) {
    const QByteArray serialized = QJsonDocument(object).toJson(QJsonDocument::Compact);
    const QString action = object.value("action").toString();
    if (highPrivacyEnabled() && (action == "file_complete" || action == "file_verified")) {
        const int totalPadding = secureRandomRange(std::max(2, config_.highPrivacyFilePaddingRecords / 2), config_.highPrivacyFilePaddingRecords);
        const int before = totalPadding / 2;
        const int after = totalPadding - before;
        QString paddingError;
        if (!enqueueHighPrivacyPaddingRecords(before, &paddingError)) {
            invokeLog("Optional high-privacy completion padding was deferred before the control frame");
        }
        if (!sendEncrypted(1, serialized, error)) return false;
        paddingError.clear();
        if (!enqueueHighPrivacyPaddingRecords(after, &paddingError)) {
            invokeLog("Optional high-privacy completion padding was deferred after the control frame");
        }
        return true;
    }
    return sendEncrypted(1, serialized, error);
}

bool PeerSession::sendChatEvent(const QJsonObject& object, QString* error) {
    const QByteArray serialized = QJsonDocument(object).toJson(QJsonDocument::Compact);
    if (serialized.isEmpty() || serialized.size() > 20000) {
        if (error) {
            *error = "The chat event exceeds the encrypted message limit";
        }
        return false;
    }
    return sendEncrypted(3, serialized, error);
}

bool PeerSession::sendChatMessage(const QString& text, int expiresSeconds, const QString& replyTo, QString* messageId, QString* sentAt, QString* error) {
    if (!secure_) {
        if (error) {
            *error = "Connect to a peer and finish the secure handshake first";
        }
        return false;
    }
    const QString normalized = text.trimmed();
    if (!validateChatText(normalized)) {
        if (error) {
            *error = normalized.isEmpty() ? "Enter a message first" : "Message blocked: use at most 4,000 characters, 128 lines, and normal text formatting";
        }
        return false;
    }
    const int boundedExpiry = std::clamp(expiresSeconds, 0, 604800);
    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QDateTime now = QDateTime::currentDateTimeUtc();
    const QString timestamp = now.toString(Qt::ISODateWithMs);
    const qint64 expiresAt = boundedExpiry > 0 ? now.addSecs(boundedExpiry).toMSecsSinceEpoch() : 0;
    QJsonObject object;
    object.insert("kind", "message");
    object.insert("id", id);
    object.insert("text", normalized);
    object.insert("sentAt", timestamp);
    if (expiresAt > 0) {
        object.insert("expiresAt", QString::number(expiresAt));
    }
    if (validUuid(replyTo)) {
        object.insert("replyTo", replyTo);
    }
    if (!sendChatEvent(object, error)) {
        return false;
    }
    sentMessageIds_.insert(id);
    if (sentMessageIds_.size() > 4096) {
        sentMessageIds_.erase(sentMessageIds_.begin());
    }
    if (messageId) {
        *messageId = id;
    }
    if (sentAt) {
        *sentAt = timestamp;
    }
    return true;
}

bool PeerSession::editChatMessage(const QString& messageId, const QString& text, QString* editedAt, QString* error) {
    if (!secure_ || !validUuid(messageId) || !sentMessageIds_.contains(messageId)) {
        if (error) {
            *error = "Only your own current-session messages can be edited";
        }
        return false;
    }
    const QString normalized = text.trimmed();
    if (!validateChatText(normalized)) {
        if (error) {
            *error = "The edited message does not satisfy the chat safety limits";
        }
        return false;
    }
    const QString timestamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QJsonObject object{{"kind", "edit"}, {"id", QUuid::createUuid().toString(QUuid::WithoutBraces)}, {"targetId", messageId}, {"text", normalized}, {"editedAt", timestamp}};
    if (!sendChatEvent(object, error)) {
        return false;
    }
    if (editedAt) {
        *editedAt = timestamp;
    }
    return true;
}

bool PeerSession::reactToMessage(const QString& messageId, const QString& emoji, bool add, QString* error) {
    const QString normalized = emoji.trimmed();
    if (!secure_ || !validUuid(messageId) || !validateReactionText(normalized)) {
        if (error) {
            *error = "The reaction is invalid";
        }
        return false;
    }
    QJsonObject object{{"kind", "reaction"}, {"id", QUuid::createUuid().toString(QUuid::WithoutBraces)}, {"targetId", messageId}, {"emoji", normalized}, {"add", add}, {"sentAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
    return sendChatEvent(object, error);
}

bool PeerSession::sendTypingIndicator(bool typing, QString* error) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (!secure_) {
        if (error) *error = "The secure session is not established";
        return false;
    }
    if (typing && now - lastTypingSentAt_ < 750) return true;
    lastTypingSentAt_ = now;
    if (highPrivacyEnabled()) {
        pendingPrivacyTyping_ = typing;
        const qint64 batchDelay = std::max<qint64>(250, std::min<qint64>(1000, config_.highPrivacyMaxDeliveryDelayMs + config_.highPrivacyIntervalMs));
        if (highPrivacyMetadataDueAt_ == 0) highPrivacyMetadataDueAt_ = now + batchDelay;
        return true;
    }
    QJsonObject object{{"kind", "typing"}, {"typing", typing}, {"sentAt", QString::number(now)}};
    return sendChatEvent(object, error);
}

bool PeerSession::sendReadReceipt(const QString& messageId, QString* error) {
    if (!secure_ || !validUuid(messageId) || !receivedMessageIds_.contains(messageId)) {
        if (error) *error = "The message is not available for a read receipt";
        return false;
    }
    if (highPrivacyEnabled()) {
        pendingPrivacyReceipts_.insert(messageId, "read");
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        const qint64 batchDelay = std::max<qint64>(250, std::min<qint64>(1000, config_.highPrivacyMaxDeliveryDelayMs + config_.highPrivacyIntervalMs));
        if (highPrivacyMetadataDueAt_ == 0) highPrivacyMetadataDueAt_ = now + batchDelay;
        return true;
    }
    QJsonObject object{{"kind", "receipt"}, {"targetId", messageId}, {"status", "read"}, {"sentAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
    return sendChatEvent(object, error);
}

bool PeerSession::sendCollaborationEvent(const QJsonObject& event, QString* error) {
    if (!secure_) {
        if (error) *error = "The secure session is not established";
        return false;
    }
    const QString kind = event.value("kind").toString().trimmed();
    static const QSet<QString> allowed{
        "contact_card", "contact_consent", "contact_route_proposal", "contact_route_vote", "identity_transparency", "history_snapshot", "security_policy_hello",
        "group_invite", "group_vote", "group_intro", "group_transport", "group_delete",
        "delete_message", "delete_file", "delete_all_messages", "delete_all_files", "delete_all", "deletion_batch", "deletion_ack"
    };
    if (!allowed.contains(kind)) {
        if (error) *error = "Unsupported collaboration event";
        return false;
    }
    if (kind == "contact_card") {
        const QString username = event.value("username").toString();
        static const QRegularExpression usernamePattern("^[A-Za-z0-9._]{1,20}$");
        if (!usernamePattern.match(username).hasMatch()) {
            if (error) *error = "The first-meeting username is invalid";
            return false;
        }
    }
    if ((kind == "contact_consent" || kind == "contact_route_proposal" || kind == "contact_route_vote") && event.contains("username")) {
        if (error) *error = "Usernames may only be sent in the first-meeting contact card";
        return false;
    }
    if ((kind == "delete_message" || kind == "delete_file") && !validUuid(event.value("targetId").toString())) {
        if (error) *error = "The message deletion target is invalid";
        return false;
    }
    if (kind == "delete_file" && !validUuid(event.value("transferId").toString())) {
        if (error) *error = "The file deletion target is invalid";
        return false;
    }
    if (kind == "deletion_batch") {
        const QJsonArray operations = event.value("operations").toArray();
        if (operations.isEmpty() || operations.size() > 256) {
            if (error) *error = "The durable deletion batch is empty or exceeds 256 operations";
            return false;
        }
        static const QSet<QString> deletionKinds{"delete_message", "delete_file", "delete_all_messages", "delete_all_files", "delete_all"};
        QSet<QString> operationIds;
        for (const QJsonValue& value : operations) {
            const QJsonObject operation = value.toObject();
            const QString operationId = operation.value("id").toString();
            const QString operationKind = operation.value("kind").toString();
            if (!validUuid(operationId) || operationIds.contains(operationId) || !deletionKinds.contains(operationKind)) {
                if (error) *error = "The durable deletion batch contains an invalid operation";
                return false;
            }
            operationIds.insert(operationId);
            if ((operationKind == "delete_message" || operationKind == "delete_file") && !validUuid(operation.value("targetId").toString())) {
                if (error) *error = "The durable deletion batch contains an invalid target";
                return false;
            }
            if (operationKind == "delete_file" && !validUuid(operation.value("transferId").toString())) {
                if (error) *error = "The durable deletion batch contains an invalid file target";
                return false;
            }
        }
    }
    if (kind == "deletion_ack") {
        const QJsonArray ids = event.value("ids").toArray();
        if (ids.isEmpty() || ids.size() > 256) {
            if (error) *error = "The durable deletion acknowledgement is empty or exceeds 256 identifiers";
            return false;
        }
        QSet<QString> acknowledged;
        for (const QJsonValue& value : ids) {
            const QString operationId = value.toString();
            if (!validUuid(operationId) || acknowledged.contains(operationId)) {
                if (error) *error = "The durable deletion acknowledgement contains an invalid identifier";
                return false;
            }
            acknowledged.insert(operationId);
        }
    }
    if (kind == "contact_route_proposal" || kind == "contact_route_vote") {
        if (!validUuid(event.value("proposalId").toString())) { if (error) *error = "The contact route proposal identifier is invalid"; return false; }
        const double routeVersion = event.value("routeVersion").toDouble(-1);
        if (routeVersion < 0 || routeVersion > 1000000000 || std::floor(routeVersion) != routeVersion) { if (error) *error = "The contact route version is invalid"; return false; }
    }
    if (kind == "group_invite" || kind == "group_vote" || kind == "group_intro" || kind == "group_transport" || kind == "group_delete") {
        if (!validUuid(event.value("groupId").toString())) { if (error) *error = "The encrypted group identifier is invalid"; return false; }
        if (event.value("groupName").toString().size() > 64 || event.value("members").toArray().size() > 32) { if (error) *error = "The encrypted group event exceeds its safety bounds"; return false; }
        static const QRegularExpression mailboxSecretPattern("^[A-Za-z0-9_-]{43}$");
        static const QRegularExpression mailboxPubkeyPattern("^[0-9a-f]{64}$");
        static const QRegularExpression mailboxTopicPattern("^[0-9a-f]{64}$");
        const QString secret = event.value("mailboxSecret").toString();
        const QString routingSecret = event.value("mailboxRoutingSecret").toString();
        const QString bootstrapKemPublicKey = event.value("bootstrapKemPublicKey").toString();
        const QString bootstrapKemPrivateKey = event.value("bootstrapKemPrivateKey").toString();
        const QString pubkey = event.value("mailboxNostrPubkey").toString().toLower();
        const QString magnet = event.value("mailboxMagnetDht").toString();
        const QString inviterPubkey = event.value("inviterMailboxNostrPubkey").toString().toLower();
        const QString inviterMagnet = event.value("inviterMailboxMagnetDht").toString();
        const QString topic = event.value("mailboxTopic").toString().toLower();
        const int keyVersion = event.value("mailboxKeyVersion").toInt(1);
        const int governanceEpoch = event.value("governanceEpoch").toInt(0);
        const QString governanceStateHash = event.value("governanceStateHash").toString().toLower();
        const QJsonArray governanceCommits = event.value("governanceCommits").toArray();
        const QJsonObject admissionCommit = event.value("admissionCommit").toObject();
        const QJsonObject governanceProposal = event.value("governanceProposal").toObject();
        const QJsonObject governanceVote = event.value("governanceVote").toObject();
        if (governanceEpoch < 0 || governanceEpoch > 1000000) { if (error) *error = "The group governance epoch is invalid"; return false; }
        if (!governanceStateHash.isEmpty() && !mailboxTopicPattern.match(governanceStateHash).hasMatch()) { if (error) *error = "The group governance state hash is invalid"; return false; }
        if (governanceCommits.size() > 8) { if (error) *error = "The group governance history exceeds eight commits"; return false; }
        for (const QJsonValue& commit : governanceCommits) {
            if (!commit.isObject() || QJsonDocument(commit.toObject()).toJson(QJsonDocument::Compact).size() > 196608) { if (error) *error = "A group governance commit exceeds its safety bound"; return false; }
        }
        if (!admissionCommit.isEmpty() && QJsonDocument(admissionCommit).toJson(QJsonDocument::Compact).size() > 196608) { if (error) *error = "The group admission commit exceeds its safety bound"; return false; }
        if (!governanceProposal.isEmpty() && QJsonDocument(governanceProposal).toJson(QJsonDocument::Compact).size() > 196608) { if (error) *error = "The group governance proposal exceeds its safety bound"; return false; }
        if (!governanceVote.isEmpty() && QJsonDocument(governanceVote).toJson(QJsonDocument::Compact).size() > 196608) { if (error) *error = "The group governance vote exceeds its safety bound"; return false; }
        if (!secret.isEmpty() && (kind != "group_intro" || !mailboxSecretPattern.match(secret).hasMatch())) { if (error) *error = "The encrypted group mailbox secret is invalid"; return false; }
        if (!routingSecret.isEmpty() && (kind != "group_intro" || !mailboxSecretPattern.match(routingSecret).hasMatch())) { if (error) *error = "The encrypted group mailbox routing secret is invalid"; return false; }
        if (!bootstrapKemPublicKey.isEmpty() || !bootstrapKemPrivateKey.isEmpty()) {
            if (kind != "group_intro") { if (error) *error = "ML-KEM bootstrap keys are only valid in an encrypted group introduction"; return false; }
            const QByteArray publicEncoded = bootstrapKemPublicKey.toLatin1();
            const QByteArray privateEncoded = bootstrapKemPrivateKey.toLatin1();
            QByteArray publicBytes = QByteArray::fromBase64(publicEncoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
            QByteArray privateBytes = QByteArray::fromBase64(privateEncoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
            const bool validKemKeys = publicBytes.size() == 1184 && privateBytes.size() == 2400 && publicBytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == publicEncoded && privateBytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == privateEncoded;
            if (!privateBytes.isEmpty()) OPENSSL_cleanse(privateBytes.data(), static_cast<size_t>(privateBytes.size()));
            if (!validKemKeys) { if (error) *error = "The encrypted group ML-KEM-768 bootstrap key pair is invalid"; return false; }
        }
        if (!pubkey.isEmpty() && !mailboxPubkeyPattern.match(pubkey).hasMatch()) { if (error) *error = "The encrypted group mailbox author is invalid"; return false; }
        if (!magnet.isEmpty() && (!magnet.startsWith("magnet:?") || magnet.size() > 4096)) { if (error) *error = "The encrypted group mailbox DHT capability is invalid"; return false; }
        if (!inviterPubkey.isEmpty() && !mailboxPubkeyPattern.match(inviterPubkey).hasMatch()) { if (error) *error = "The group inviter mailbox author is invalid"; return false; }
        if (!inviterMagnet.isEmpty() && (!inviterMagnet.startsWith("magnet:?") || inviterMagnet.size() > 4096)) { if (error) *error = "The group inviter DHT capability is invalid"; return false; }
        if (!topic.isEmpty() && !mailboxTopicPattern.match(topic).hasMatch()) { if (error) *error = "The encrypted group mailbox topic is invalid"; return false; }
        if (keyVersion < 1 || keyVersion > 1000000) { if (error) *error = "The encrypted group mailbox key version is invalid"; return false; }
        for (const QJsonValue& value : event.value("members").toArray()) {
            const QJsonObject member = value.toObject();
            const QString memberPubkey = member.value("mailboxNostrPubkey").toString().toLower();
            const QString memberMagnet = member.value("mailboxMagnetDht").toString();
            if (!memberPubkey.isEmpty() && !mailboxPubkeyPattern.match(memberPubkey).hasMatch()) { if (error) *error = "A group member mailbox author is invalid"; return false; }
            if (!memberMagnet.isEmpty() && (!memberMagnet.startsWith("magnet:?") || memberMagnet.size() > 4096)) { if (error) *error = "A group member mailbox DHT capability is invalid"; return false; }
        }
    }
    if (kind == "history_snapshot") {
        const QJsonArray messages = event.value("messages").toArray();
        if (messages.size() > 500) {
            if (error) *error = "The history snapshot exceeds 500 messages";
            return false;
        }
        for (const QJsonValue& value : messages) {
            const QJsonObject message = value.toObject();
            const QString messageKind = message.value("kind").toString();
            if (messageKind != "message" && messageKind != "fileOffer") {
                if (error) *error = "The history snapshot contains an unsupported item";
                return false;
            }
            if (messageKind == "message" && (!validUuid(message.value("id").toString()) || !validateChatText(message.value("text").toString()))) {
                if (error) *error = "The history snapshot contains an invalid message";
                return false;
            }
            if (messageKind == "fileOffer") {
                const QString transferId = message.value("transferId").toString();
                if (!validUuid(transferId) || message.value("id").toString() != QString("file-%1").arg(transferId) || message.value("name").toString().trimmed().isEmpty() || message.value("name").toString().size() > 255) {
                    if (error) *error = "The history snapshot contains an invalid file card";
                    return false;
                }
            }
        }
    }
    QJsonObject outbound = event;
    outbound.insert("sentAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    const QByteArray serialized = QJsonDocument(outbound).toJson(QJsonDocument::Compact);
    if (serialized.isEmpty() || serialized.size() > 512 * 1024) {
        if (error) *error = "The encrypted collaboration event exceeds 512 KiB";
        return false;
    }
    return sendEncrypted(3, serialized, error);
}

void PeerSession::handleControlMessage(const QByteArray& payload) {
    QJsonParseError error;
    const QJsonDocument doc = QJsonDocument::fromJson(payload, &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject()) {
        invokeLog("Rejected invalid encrypted control message");
        return;
    }
    const QJsonObject object = doc.object();
    const QString action = object.value("action").toString();
    const QString id = object.value("id").toString();

    if (action == "device_identity") {
        handleDeviceIdentity(object);
        return;
    }

    if (action.startsWith("rotation_")) {
        handleRotationControl(object);
        return;
    }

    if (action == "diagnostic_ping") {
        sendControl({{"action", "diagnostic_pong"}, {"id", id}, {"sentAt", object.value("sentAt").toString()}});
        return;
    }

    if (action == "diagnostic_pong") {
        if (id == lastDiagnosticPingId_) {
            lastDiagnosticRttMs_ = std::max<qint64>(0, QDateTime::currentMSecsSinceEpoch() - lastDiagnosticPingSentAt_);
            emit diagnosticsUpdated(diagnostics());
        }
        return;
    }

    if (action == "peer_identity") {
        QString name = object.value("name").toString().trimmed().left(64);
        if (name.isEmpty()) {
            name = "Peer";
        }
        emit peerIdentityReceived(name);
        invokeLog("Securely connected to " + name);
        return;
    }

    if (action == "safety_confirmation") {
        const bool verified = object.value("verified").toBool(false);
        emit peerSafetyVerificationChanged(verified);
        invokeLog(verified ? "Peer confirmed the safety code" : "Peer withdrew safety-code confirmation");
        return;
    }

    if (action.startsWith("link_")) {
        handleLocalLinkControl(object);
        return;
    }

    if (action == "file_offer") {
        bool sizeOk = false;
        const qint64 size = object.value("size").toString().toLongLong(&sizeOk);
        const QString name = safeFileName(object.value("name").toString());
        const QString requestedKind = object.value("kind").toString().trimmed().toLower();
        const QString kind = requestedKind == "image" ? "image" : requestedKind == "voice" ? "voice" : "file";
        const QString mime = object.value("mime").toString().trimmed().toLower().left(120);
        const int width = object.value("width").toInt();
        const int height = object.value("height").toInt();
        const int binaryProtocol = object.value("binaryProtocol").toInt(0);
        bool pieceOk = false;
        bool blockOk = false;
        const qint64 pieceBytes = object.value("pieceBytes").toString().toLongLong(&pieceOk);
        const qint64 blockBytes = object.value("blockBytes").toString().toLongLong(&blockOk);
        const QString transferFormat = object.value("transferFormat").toString();
        const QString compression = object.value("compression").toString();
        const QString expectedHash = object.value("sha256").toString().trimmed().toLower();
        const QString detectedType = object.value("detectedType").toString().trimmed().left(80);
        const QString extension = object.value("extension").toString().trimmed().toLower().left(24);
        const bool extensionMismatch = object.value("extensionMismatch").toBool(false);
        const QString requestedRisk = object.value("risk").toString().trimmed().toLower().left(24);
        static const QStringList allowedFileRisks{"low", "medium", "high", "unknown"};
        const QString risk = allowedFileRisks.contains(requestedRisk) ? requestedRisk : QStringLiteral("unknown");
        const QRegularExpression hashPattern("^[0-9a-f]{64}$");
        bool valid = sizeOk && size >= 0 && validUuid(id) && !name.isEmpty() && binaryProtocol == 4 &&
                     transferFormat == "GPQSeed/2" && pieceOk && pieceBytes == SeedPieceBytes &&
                     blockOk && blockBytes == SeedBlockBytes && compression == "zstd-adaptive" &&
                     hashPattern.match(expectedHash).hasMatch();
        if (kind == "image") {
            static const QStringList allowedMimes{"image/png", "image/jpeg", "image/webp"};
            valid = valid && size > 0 && size <= 4LL * 1024LL * 1024LL && allowedMimes.contains(mime) &&
                    width > 0 && height > 0 && width <= 4096 && height <= 4096 &&
                    static_cast<qint64>(width) * static_cast<qint64>(height) <= 16777216LL;
        } else if (kind == "voice") {
            valid = valid && size > 0 && size <= 64LL * 1024LL * 1024LL &&
                    (mime.startsWith("audio/webm") || mime.startsWith("audio/ogg"));
        }
        if (!valid) {
            invokeLog("Rejected malformed GPQSeed/2 file offer");
            sendControl({{"action", "file_reject"}, {"id", id}, {"reason", "The transfer metadata did not satisfy the receiver safety checks"}});
            return;
        }
        QJsonObject publicOffer;
        {
            std::lock_guard lock(transferMutex_);
            if (incoming_) {
                invokeLog("Rejected a second file offer while a prior incoming file is pending");
                QTimer::singleShot(0, this, [this, id] {
                    sendControl({{"action", "file_reject"}, {"id", id}, {"reason", "The peer already has an incoming transfer awaiting completion. Accept or decline the earlier offer first."}});
                });
                return;
            }
            incoming_ = std::make_unique<IncomingTransfer>();
            incoming_->id = id;
            incoming_->name = name;
            incoming_->size = size;
            incoming_->kind = kind;
            incoming_->mime = mime;
            incoming_->expectedSha256 = expectedHash;
            incoming_->detectedType = detectedType;
            incoming_->extension = extension;
            incoming_->extensionMismatch = extensionMismatch;
            incoming_->risk = risk;
            incoming_->width = kind == "image" ? width : 0;
            incoming_->height = kind == "image" ? height : 0;
            incoming_->manifestPath = incomingManifestPath(id);
            incoming_->partialPath = incomingPartialPath(id, name);
            QString checkpointDetail;
            loadIncomingCheckpoint(*incoming_, &checkpointDetail);
            publicOffer = {
                {"transferId", id},
                {"fileName", name},
                {"size", QString::number(size)},
                {"kind", kind},
                {"mime", mime},
                {"width", width},
                {"height", height},
                {"sha256", expectedHash},
                {"detectedType", detectedType},
                {"extension", extension},
                {"extensionMismatch", extensionMismatch},
                {"risk", risk},
                {"resumableBytes", QString::number(incoming_->received)},
                {"pieceBytes", QString::number(SeedPieceBytes)},
                {"transferFormat", "GPQSeed/2"},
                {"compression", "zstd-adaptive"}
            };
        }
        invokeLog(QString("Incoming file offer: %1 (%2 bytes), awaiting explicit acceptance").arg(name).arg(size));
        emit incomingFileOffered(publicOffer);
        return;
    }

    if (action == "file_accept") {
        const QString format = object.value("transferFormat").toString();
        bool resumeOk = false;
        const qint64 resumeAt = object.value("resumeAt").toString().toLongLong(&resumeOk);
        bool limitOk = false;
        const qint64 peerLimit = object.value("downloadLimitKbps").toString().toLongLong(&limitOk);
        QString fileName;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || outgoing_->id != id || outgoing_->active || format != "GPQSeed/2" ||
                !resumeOk || resumeAt < 0 || resumeAt > outgoing_->size || resumeAt % SeedPieceBytes != 0) {
                return;
            }
            outgoing_->accepted = true;
            outgoing_->active = true;
            outgoing_->acknowledged = resumeAt;
            outgoing_->wireBytes = 0;
            outgoingOffset_ = resumeAt;
            outgoing_->peerDownloadLimitKbps = limitOk ? std::clamp<qint64>(peerLimit, 0, 10000000) : 0;
            fileName = outgoing_->name;
        }
        emit transferStateChanged(id, fileName, true, false, resumeAt > 0 ? QString("Peer resumed at %1 bytes").arg(resumeAt) : "Peer accepted; seeding compressed pieces");
        startOutgoingTransfer();
        return;
    }

    if (action == "file_pause") {
        const bool paused = object.value("paused").toBool(false);
        bool found = false;
        bool sending = false;
        bool effectivePaused = false;
        QString fileName;
        {
            std::lock_guard lock(transferMutex_);
            if (outgoing_ && outgoing_->id == id && outgoing_->active && !outgoing_->completionSent) {
                outgoing_->peerPaused = paused;
                effectivePaused = outgoing_->localPaused || outgoing_->peerPaused;
                if (!effectivePaused && outgoingPieceAwaitingAck_) {
                    outgoingAckWait_.start();
                }
                fileName = outgoing_->name;
                sending = true;
                found = true;
            } else if (incoming_ && incoming_->id == id && incoming_->file) {
                incoming_->peerPaused = paused;
                effectivePaused = incoming_->localPaused || incoming_->peerPaused;
                fileName = incoming_->name;
                sending = false;
                found = true;
            }
        }
        if (found) {
            if (sending) {
                if (effectivePaused) {
                    transferPumpTimer_.stop();
                } else {
                    wakeOutgoingTransferPump();
                }
            }
            const QString detail = effectivePaused
                ? (paused ? "Paused by peer" : "Still paused locally")
                : "Resumed";
            emit transferStateChanged(id, fileName, sending, effectivePaused, detail);
        }
        return;
    }

    if (action == "file_piece_ack") {
        bool pieceOk = false;
        bool receivedOk = false;
        const qint64 pieceIndex = object.value("piece").toString().toLongLong(&pieceOk);
        const qint64 received = object.value("received").toString().toLongLong(&receivedOk);
        QString progressName;
        QString progressKind;
        qint64 progressTotal = 0;
        bool accepted = false;
        bool resumePump = false;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || outgoing_->id != id || !outgoing_->active || outgoing_->completionSent || !outgoingPieceAwaitingAck_) {
                return;
            }
            const qint64 expectedEnd = outgoing_->acknowledged + std::min(SeedPieceBytes, outgoing_->size - outgoing_->acknowledged);
            if (!pieceOk || !receivedOk || pieceIndex != outgoingPieceIndex_ || pieceIndex != outgoing_->acknowledged / SeedPieceBytes || received != expectedEnd || received < outgoing_->acknowledged) {
                invokeLog("Ignored invalid GPQSeed/2 piece acknowledgement");
                return;
            }
            outgoing_->acknowledged = received;
            outgoing_->pieceRetries = 0;
            progressName = outgoing_->name;
            progressKind = outgoing_->kind;
            progressTotal = outgoing_->size;
            outgoingPiece_.clear();
            outgoingPieceHash_.clear();
            outgoingPieceOffset_ = 0;
            outgoingPieceAwaitingAck_ = false;
            outgoingOffset_ = received;
            accepted = true;
            resumePump = !outgoing_->localPaused && !outgoing_->peerPaused;
        }
        if (accepted) {
            emit transferProgress(id, progressName, received, progressTotal, true, progressKind, 0);
            if (resumePump) {
                wakeOutgoingTransferPump();
            }
        }
        return;
    }

    if (action == "file_piece_nack") {
        bool pieceOk = false;
        const qint64 pieceIndex = object.value("piece").toString().toLongLong(&pieceOk);
        OutgoingTransfer failedTransfer;
        QString reason;
        bool retry = false;
        bool resumePump = false;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || outgoing_->id != id || !outgoing_->active || !outgoingPieceAwaitingAck_ || !pieceOk || pieceIndex != outgoingPieceIndex_) {
                return;
            }
            outgoing_->pieceRetries += 1;
            if (outgoing_->pieceRetries > 3) {
                failedTransfer = *outgoing_;
                reason = "A piece failed cryptographic verification more than three times";
            } else {
                outgoingPieceOffset_ = 0;
                outgoingOffset_ = outgoing_->acknowledged;
                outgoingPieceAwaitingAck_ = false;
                retry = true;
                resumePump = !outgoing_->localPaused && !outgoing_->peerPaused;
            }
        }
        if (!reason.isEmpty()) {
            failOutgoingTransfer(failedTransfer, reason);
        } else if (retry) {
            invokeLog(QString("Re-seeding piece %1 after receiver verification failure").arg(pieceIndex));
            if (resumePump) {
                wakeOutgoingTransferPump();
            }
        }
        return;
    }

    if (action == "file_abort") {
        QString failedId;
        QString failedName;
        QString failedKind;
        QString failedMime;
        QString detail;
        int failedWidth = 0;
        int failedHeight = 0;
        {
            std::lock_guard lock(transferMutex_);
            if (!incoming_ || incoming_->id != id) {
                return;
            }
            failedId = incoming_->id;
            failedName = incoming_->name;
            failedKind = incoming_->kind;
            failedMime = incoming_->mime;
            failedWidth = incoming_->width;
            failedHeight = incoming_->height;
            detail = object.value("reason").toString("The sender aborted the transfer").left(512);
            if (incoming_->file) {
                incoming_->file->flush();
                incoming_->file->close();
                incoming_->file.reset();
            }
            if (incoming_->received > 0) {
                QString checkpointError;
                if (!saveIncomingCheckpoint(*incoming_, &checkpointError)) {
                    invokeLog("Unable to persist the aborted transfer checkpoint: " + checkpointError);
                }
            } else {
                removeIncomingCheckpoint(*incoming_);
            }
            incoming_.reset();
        }
        emit transferFinished(failedId, failedName, QString(), false, false, detail, failedKind, failedMime, failedWidth, failedHeight);
        invokeLog("Peer aborted incoming file transfer: " + detail);
        return;
    }

    if (action == "file_reject") {
        OutgoingTransfer transfer;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || outgoing_->id != id) {
                return;
            }
            transfer = *outgoing_;
            outgoing_.reset();
        }
        resetOutgoingTransferIo();
        const QString reason = object.value("reason").toString("The peer declined the transfer");
        emit transferFinished(id, transfer.name, QString(), true, false, reason, transfer.kind, transfer.mime, transfer.width, transfer.height);
        return;
    }

    if (action == "file_complete") {
        const QString senderHash = object.value("sha256").toString().trimmed().toLower();
        QJsonObject previousResult;
        {
            std::lock_guard lock(transferMutex_);
            if (recentCompletedIncoming_ && recentCompletedIncoming_->id == id &&
                recentCompletedIncoming_->senderHash == senderHash &&
                QDateTime::currentMSecsSinceEpoch() - recentCompletedIncoming_->finishedAtMs <= 300000) {
                previousResult = QJsonObject{{"action", "file_verified"}, {"id", id},
                    {"verified", recentCompletedIncoming_->verified}, {"detail", recentCompletedIncoming_->detail}};
            }
        }
        if (!previousResult.isEmpty()) {
            QString retryError;
            if (!sendControl(previousResult, &retryError)) {
                invokeLog("Unable to repeat the cached final transfer verification: " + retryError);
            } else {
                invokeLog("Repeated the cached final file verification after a duplicate completion request");
            }
            return;
        }
        QString completedId;
        QString completedName;
        QString completedPath;
        QString completedKind;
        QString completedMime;
        QString detail;
        int completedWidth = 0;
        int completedHeight = 0;
        bool verified = false;
        {
            std::lock_guard lock(transferMutex_);
            if (!incoming_ || incoming_->id != id || !incoming_->file || !incoming_->hash) {
                return;
            }
            const bool flushed = incoming_->file->flush();
            const QString actualHash = QString::fromLatin1(incoming_->hash->result().toHex());
            const bool sizeMatches = incoming_->received == incoming_->size && incoming_->pieceBuffer.isEmpty();
            const bool hashMatches = senderHash == incoming_->expectedSha256 && actualHash == incoming_->expectedSha256;
            verified = flushed && sizeMatches && hashMatches;
            completedId = incoming_->id;
            completedName = incoming_->name;
            completedPath = incoming_->path;
            completedKind = incoming_->kind;
            completedMime = incoming_->mime;
            completedWidth = incoming_->width;
            completedHeight = incoming_->height;
            incoming_->file->close();
            incoming_->file.reset();
            if (verified) {
                completedPath = uniqueReceivePath(incoming_->name, incoming_->kind);
                incoming_->path = completedPath;
                bool committed = !QFileInfo::exists(completedPath) && QFile::rename(incoming_->partialPath, completedPath);
                if (!committed && !QFileInfo::exists(completedPath) && QFile::copy(incoming_->partialPath, completedPath)) {
                    QFile copied(completedPath);
                    QCryptographicHash copyHash(QCryptographicHash::Sha256);
                    bool copyMatches = copied.open(QIODevice::ReadOnly);
                    qint64 copyLength = 0;
                    while (copyMatches && !copied.atEnd()) {
                        const QByteArray block = copied.read(1024 * 1024);
                        if (block.isEmpty()) {
                            copyMatches = false;
                            break;
                        }
                        copyHash.addData(block);
                        copyLength += block.size();
                    }
                    if (copyMatches && copyLength == incoming_->size && QString::fromLatin1(copyHash.result().toHex()) == incoming_->expectedSha256) {
                        committed = true;
                        if (!QFile::remove(incoming_->partialPath)) {
                            invokeLog("Final file verified and committed; temporary source cleanup was deferred");
                        }
                    }
                    copied.close();
                    if (!committed) QFile::remove(completedPath);
                }
                if (!committed) {
                    verified = false;
                    completedPath.clear();
                    detail = "Final file commit failed: the destination exists, a rename/copy was denied, or the copied SHA-256 differs; the verified partial file remains available for recovery";
                    QString checkpointError;
                    saveIncomingCheckpoint(*incoming_, &checkpointError);
                } else {
                    detail = "Every GPQSeed/2 piece and the final SHA-256 digest verified; final file committed";
                    removeIncomingCheckpoint(*incoming_);
                }
            } else {
                detail = !flushed ? "Final verification failed because the partial file could not be flushed"
                    : !sizeMatches ? QString("Final verification failed: %1 of %2 bytes verified; the partial file remains for recovery").arg(incoming_->received).arg(incoming_->size)
                    : "Final SHA-256 verification failed; the partial file remains for recovery";
                QString checkpointError;
                saveIncomingCheckpoint(*incoming_, &checkpointError);
            }
            recentCompletedIncoming_ = CompletedIncomingTransfer{completedId, senderHash, verified, detail, QDateTime::currentMSecsSinceEpoch()};
            incoming_.reset();
        }
        QJsonObject acknowledgement{{"action", "file_verified"}, {"id", completedId}, {"verified", verified}, {"detail", detail}};
        QString verificationError;
        if (!sendControl(acknowledgement, &verificationError)) {
            invokeLog("Unable to return the final file verification: " + verificationError);
        }
        emit transferFinished(completedId, completedName, verified ? completedPath : QString(), false, verified, detail, completedKind, completedMime, completedWidth, completedHeight);
        return;
    }

    if (action == "file_verified") {
        OutgoingTransfer transfer;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || outgoing_->id != id) {
                return;
            }
            transfer = *outgoing_;
            outgoing_.reset();
        }
        resetOutgoingTransferIo();
        const bool verified = object.value("verified").toBool(false);
        const QString detail = object.value("detail").toString(verified ? "Receiver verification passed" : "Receiver verification failed");
        emit transferFinished(id, transfer.name, QString(), true, verified, detail, transfer.kind, transfer.mime, transfer.width, transfer.height);
        return;
    }
}

void PeerSession::handleChatMessage(const QByteArray& payload) {
    if (payload.isEmpty() || payload.size() > 512 * 1024) {
        invokeLog("Rejected oversized encrypted chat event");
        return;
    }
    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(payload, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject()) {
        invokeLog("Rejected malformed encrypted chat event");
        return;
    }
    QJsonObject object = document.object();
    const QString kind = object.value("kind").toString("message");
    const qint64 receivedNow = QDateTime::currentMSecsSinceEpoch();
    if (chatRateWindowStartMs_ == 0 || receivedNow - chatRateWindowStartMs_ >= 1000) {
        chatRateWindowStartMs_ = receivedNow;
        chatRateCount_ = 0;
    }
    if (++chatRateCount_ > MaxIncomingChatPerSecond) {
        if (receivedNow - chatRateLogAtMs_ >= 1000) {
            chatRateLogAtMs_ = receivedNow;
            invokeLog("Peer chat-event rate was limited to keep the interface responsive");
        }
        return;
    }

    if (kind == "message") {
        const QString id = object.value("id").toString().trimmed();
        const QString text = object.value("text").toString().trimmed();
        QString sentAt = object.value("sentAt").toString().trimmed();
        const QString replyTo = object.value("replyTo").toString().trimmed();
        bool expiryOk = false;
        const qint64 expiresAt = object.value("expiresAt").toString().toLongLong(&expiryOk);
        if (!validUuid(id) || !validateChatText(text) || receivedMessageIds_.contains(id) || (!replyTo.isEmpty() && !validUuid(replyTo))) {
            invokeLog("Rejected invalid encrypted chat message");
            return;
        }
        if (!QDateTime::fromString(sentAt, Qt::ISODateWithMs).isValid()) {
            sentAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        }
        const qint64 boundedExpiresAt = expiryOk && expiresAt > receivedNow && expiresAt <= receivedNow + 604800000LL ? expiresAt : 0;
        object.insert("kind", "message");
        object.insert("sentAt", sentAt);
        if (boundedExpiresAt > 0) {
            object.insert("expiresAt", QString::number(boundedExpiresAt));
        } else {
            object.remove("expiresAt");
        }
        object.insert("direction", "incoming");
        receivedMessageIds_.insert(id);
        if (receivedMessageIds_.size() > 4096) {
            receivedMessageIds_.erase(receivedMessageIds_.begin());
        }
        emit chatEventReceived(object);
        if (highPrivacyEnabled()) {
            if (pendingPrivacyReceipts_.value(id) != "read") pendingPrivacyReceipts_.insert(id, "delivered");
            const qint64 batchDelay = std::max<qint64>(250, std::min<qint64>(1000, config_.highPrivacyMaxDeliveryDelayMs + config_.highPrivacyIntervalMs));
            if (highPrivacyMetadataDueAt_ == 0) highPrivacyMetadataDueAt_ = receivedNow + batchDelay;
        } else {
            QJsonObject receipt{{"kind", "receipt"}, {"targetId", id}, {"status", "delivered"}, {"sentAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
            QString receiptError;
            if (!sendChatEvent(receipt, &receiptError)) invokeLog("Unable to return the encrypted delivery receipt: " + receiptError);
        }
        return;
    }

    if (kind == "edit") {
        const QString eventId = object.value("id").toString();
        const QString targetId = object.value("targetId").toString();
        const QString text = object.value("text").toString().trimmed();
        QString editedAt = object.value("editedAt").toString();
        if (!validUuid(eventId) || !validUuid(targetId) || !receivedMessageIds_.contains(targetId) || !validateChatText(text)) {
            invokeLog("Rejected invalid encrypted message edit");
            return;
        }
        if (!QDateTime::fromString(editedAt, Qt::ISODateWithMs).isValid()) {
            editedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        }
        emit chatEventReceived(QJsonObject{{"kind", "edit"}, {"targetId", targetId}, {"text", text}, {"editedAt", editedAt}, {"direction", "incoming"}});
        return;
    }

    if (kind == "reaction") {
        const QString eventId = object.value("id").toString();
        const QString targetId = object.value("targetId").toString();
        const QString emoji = object.value("emoji").toString().trimmed();
        if (!validUuid(eventId) || !validUuid(targetId) || !validateReactionText(emoji) || (!receivedMessageIds_.contains(targetId) && !sentMessageIds_.contains(targetId))) {
            invokeLog("Rejected invalid encrypted message reaction");
            return;
        }
        emit chatEventReceived(QJsonObject{{"kind", "reaction"}, {"targetId", targetId}, {"emoji", emoji}, {"add", object.value("add").toBool(true)}, {"direction", "incoming"}});
        return;
    }

    if (kind == "metadata_batch") {
        const QString batchId = object.value("id").toString();
        const QJsonArray receipts = object.value("receipts").toArray();
        if (!validUuid(batchId) || receipts.size() > 256 || (!object.contains("typing") && receipts.isEmpty())) return;
        QSet<QString> seen;
        for (const QJsonValue& value : receipts) {
            const QJsonObject receipt = value.toObject();
            const QString targetId = receipt.value("targetId").toString();
            const QString status = receipt.value("status").toString();
            if (!validUuid(targetId) || seen.contains(targetId) || !sentMessageIds_.contains(targetId) || (status != "delivered" && status != "read")) return;
            seen.insert(targetId);
        }
        for (const QJsonValue& value : receipts) {
            const QJsonObject receipt = value.toObject();
            emit chatEventReceived(QJsonObject{
                {"kind", "receipt"},
                {"targetId", receipt.value("targetId").toString()},
                {"status", receipt.value("status").toString()},
                {"direction", "incoming"}
            });
        }
        if (object.contains("typing") && object.value("typing").isBool()) {
            emit chatEventReceived(QJsonObject{{"kind", "typing"}, {"typing", object.value("typing").toBool(false)}, {"direction", "incoming"}});
        }
        return;
    }

    if (kind == "receipt") {
        const QString targetId = object.value("targetId").toString();
        const QString status = object.value("status").toString();
        if (!validUuid(targetId) || !sentMessageIds_.contains(targetId) || (status != "delivered" && status != "read")) {
            return;
        }
        emit chatEventReceived(QJsonObject{
            {"kind", "receipt"},
            {"targetId", targetId},
            {"status", status},
            {"direction", "incoming"}
        });
        return;
    }

    if (kind == "typing") {
        const bool typing = object.value("typing").toBool(false);
        emit chatEventReceived(QJsonObject{{"kind", "typing"}, {"typing", typing}, {"direction", "incoming"}});
        return;
    }


    if (kind == "deletion_batch") {
        const QJsonArray input = object.value("operations").toArray();
        if (input.isEmpty() || input.size() > 256) return;
        static const QSet<QString> deletionKinds{"delete_message", "delete_file", "delete_all_messages", "delete_all_files", "delete_all"};
        QSet<QString> seen;
        QJsonArray operations;
        for (const QJsonValue& value : input) {
            const QJsonObject operation = value.toObject();
            const QString operationId = operation.value("id").toString();
            const QString operationKind = operation.value("kind").toString();
            const QString targetId = operation.value("targetId").toString();
            const QString transferId = operation.value("transferId").toString();
            if (!validUuid(operationId) || seen.contains(operationId) || !deletionKinds.contains(operationKind)) return;
            if ((operationKind == "delete_message" || operationKind == "delete_file") && !validUuid(targetId)) return;
            if (operationKind == "delete_file" && !validUuid(transferId)) return;
            QJsonObject clean{{"id", operationId}, {"kind", operationKind}};
            if (!targetId.isEmpty()) clean.insert("targetId", targetId);
            if (!transferId.isEmpty()) clean.insert("transferId", transferId);
            clean.insert("createdAt", operation.value("createdAt").toString().left(64));
            operations.append(clean);
            seen.insert(operationId);
        }
        QJsonObject clean{{"kind", kind}, {"operations", operations}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "deletion_ack") {
        const QJsonArray input = object.value("ids").toArray();
        if (input.isEmpty() || input.size() > 256) return;
        QSet<QString> seen;
        QJsonArray ids;
        for (const QJsonValue& value : input) {
            const QString operationId = value.toString();
            if (!validUuid(operationId) || seen.contains(operationId)) return;
            ids.append(operationId);
            seen.insert(operationId);
        }
        QJsonObject clean{{"kind", kind}, {"ids", ids}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "delete_message" || kind == "delete_file") {
        const QString targetId = object.value("targetId").toString();
        const QString transferId = object.value("transferId").toString();
        if (!validUuid(targetId) || (kind == "delete_file" && !validUuid(transferId))) return;
        object = QJsonObject{{"kind", kind}, {"targetId", targetId}, {"transferId", transferId}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(object);
        return;
    }

    if (kind == "delete_all_messages" || kind == "delete_all_files" || kind == "delete_all") {
        object = QJsonObject{{"kind", kind}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(object);
        return;
    }

    if (kind == "contact_card") {
        const QString username = object.value("username").toString().remove(QRegularExpression("[^A-Za-z0-9._]")).left(20);
        if (username.isEmpty()) return;
        QJsonObject clean{{"kind", kind}, {"username", username}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "contact_consent") {
        QJsonObject clean{{"kind", kind}, {"action", object.value("action").toString().left(16)}, {"contactId", object.value("contactId").toString()}, {"endpoints", object.value("endpoints").toObject()}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "contact_route_proposal" || kind == "contact_route_vote") {
        const QString proposalId = object.value("proposalId").toString();
        if (!validUuid(proposalId)) return;
        QJsonObject clean{{"kind", kind}, {"proposalId", proposalId}, {"accepted", object.value("accepted").toBool(false)}, {"routeVersion", object.value("routeVersion").toInt(0)}, {"endpoints", object.value("endpoints").toObject()}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "security_policy_hello") {
        const double protocolVersionValue = object.value("protocolVersion").toDouble(-1);
        const QJsonObject securityPolicy = object.value("securityPolicy").toObject();
        if (protocolVersionValue < 0 || protocolVersionValue > 999999 || std::floor(protocolVersionValue) != protocolVersionValue || securityPolicy.isEmpty()) {
            invokeLog("Rejected invalid encrypted security-policy hello");
            return;
        }
        QJsonObject clean{{"kind", kind}, {"protocolVersion", static_cast<int>(protocolVersionValue)}, {"securityPolicy", securityPolicy}, {"direction", "incoming"}, {"sentAt", object.value("sentAt").toString().left(64)}};
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "identity_transparency") {
        const QString protocol = object.value("protocol").toString();
        const QJsonArray historyTail = object.value("historyTail").toArray();
        const QJsonArray claims = object.value("claims").toArray();
        const QJsonObject presentedRoutes = object.value("presentedRoutes").toObject();
        const QJsonValue witnessBundle = object.value("witnessBundle");
        if (protocol != "GPQ-IdentityLog/1" || historyTail.size() > 16 || claims.size() > 64 || !object.value("presentedRoutes").isObject() || (!witnessBundle.isNull() && !witnessBundle.isObject())) {
            invokeLog("Rejected invalid encrypted identity-transparency event");
            return;
        }
        QJsonObject clean{{"kind", kind}, {"protocol", protocol}, {"historyTail", historyTail}, {"presentedRoutes", presentedRoutes}, {"claims", claims}, {"witnessBundle", witnessBundle}, {"direction", "incoming"}, {"sentAt", object.value("sentAt").toString().left(64)}};
        if (QJsonDocument(clean).toJson(QJsonDocument::Compact).size() > 512 * 1024) {
            invokeLog("Rejected oversized encrypted identity-transparency event");
            return;
        }
        emit chatEventReceived(clean);
        return;
    }

    if (kind == "group_invite" || kind == "group_vote" || kind == "group_intro" || kind == "group_transport" || kind == "group_delete") {
        const QString groupId = object.value("groupId").toString();
        if (!validUuid(groupId)) return;
        QJsonArray members;
        for (const QJsonValue& value : object.value("members").toArray()) {
            if (members.size() >= 32) break;
            const QJsonObject member = value.toObject();
            members.append(QJsonObject{{"username", member.value("username").toString().remove(QRegularExpression("[^A-Za-z0-9._]")).left(20)}, {"fingerprint", member.value("fingerprint").toString().left(256)}, {"approved", member.value("approved").toBool(false)}, {"endpoints", member.value("endpoints").toObject()}, {"mailboxNostrPubkey", member.value("mailboxNostrPubkey").toString().toLower().left(64)}, {"mailboxMagnetDht", member.value("mailboxMagnetDht").toString().left(4096)}, {"addedAt", member.value("addedAt").toString().left(64)}});
        }
        QJsonArray governanceCommits;
        for (const QJsonValue& value : object.value("governanceCommits").toArray()) {
            if (governanceCommits.size() >= 8 || !value.isObject()) break;
            const QJsonObject commit = value.toObject();
            if (QJsonDocument(commit).toJson(QJsonDocument::Compact).size() <= 196608) governanceCommits.append(commit);
        }
        QJsonObject admissionCommit = object.value("admissionCommit").toObject();
        if (QJsonDocument(admissionCommit).toJson(QJsonDocument::Compact).size() > 196608) admissionCommit = QJsonObject();
        QJsonObject governanceProposal = object.value("governanceProposal").toObject();
        if (QJsonDocument(governanceProposal).toJson(QJsonDocument::Compact).size() > 196608) governanceProposal = QJsonObject();
        QJsonObject governanceVote = object.value("governanceVote").toObject();
        if (QJsonDocument(governanceVote).toJson(QJsonDocument::Compact).size() > 196608) governanceVote = QJsonObject();
        QJsonArray bootstrapRelays;
        for (const QJsonValue& relayValue : object.value("bootstrapRelays").toArray()) {
            if (bootstrapRelays.size() >= 8) break;
            const QString relay = relayValue.toString().trimmed().left(2048);
            if (relay.startsWith("wss://", Qt::CaseInsensitive) || relay.startsWith("ws://", Qt::CaseInsensitive)) bootstrapRelays.append(relay);
        }
        QJsonObject clean{{"kind", kind}, {"groupId", groupId}, {"groupName", object.value("groupName").toString().trimmed().left(64)}, {"accepted", object.value("accepted").toBool(false)}, {"ownerFingerprint", object.value("ownerFingerprint").toString().left(256)}, {"inviterFingerprint", object.value("inviterFingerprint").toString().left(256)}, {"inviterMailboxNostrPubkey", object.value("inviterMailboxNostrPubkey").toString().toLower().left(64)}, {"inviterMailboxMagnetDht", object.value("inviterMailboxMagnetDht").toString().left(4096)}, {"endpoints", object.value("endpoints").toObject()}, {"mailboxSecret", object.value("mailboxSecret").toString().left(43)}, {"mailboxRoutingSecret", object.value("mailboxRoutingSecret").toString().left(43)}, {"mailboxTopic", object.value("mailboxTopic").toString().toLower().left(64)}, {"mailboxKeyVersion", object.value("mailboxKeyVersion").toInt(1)}, {"mailboxNostrPubkey", object.value("mailboxNostrPubkey").toString().toLower().left(64)}, {"mailboxMagnetDht", object.value("mailboxMagnetDht").toString().left(4096)}, {"bootstrapEnabled", object.value("bootstrapEnabled").toBool(false)}, {"bootstrapKemPublicKey", object.value("bootstrapKemPublicKey").toString().left(1600)}, {"bootstrapKemPrivateKey", object.value("bootstrapKemPrivateKey").toString().left(3300)}, {"bootstrapRelays", bootstrapRelays}, {"bootstrapInviteExpiresAt", object.value("bootstrapInviteExpiresAt").toDouble(0)}, {"governanceEpoch", object.value("governanceEpoch").toInt(0)}, {"governanceStateHash", object.value("governanceStateHash").toString().toLower().left(64)}, {"governanceCommits", governanceCommits}, {"admissionCommit", admissionCommit}, {"governanceProposal", governanceProposal}, {"governanceVote", governanceVote}, {"members", members}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(clean);
        return;
    }
    if (kind == "history_snapshot") {
        const QJsonArray input = object.value("messages").toArray();
        if (input.size() > 500) return;
        const bool directionAware = object.value("snapshotVersion").toInt(1) >= 2;
        QJsonArray safeMessages;
        QSet<QString> seen;
        for (const QJsonValue& value : input) {
            QJsonObject message = value.toObject();
            const QString messageKind = message.value("kind").toString();
            const QString id = message.value("id").toString();
            const bool authoredBySender = message.value("authoredBySender").toBool(false);
            const QString restoredDirection = directionAware ? (authoredBySender ? "incoming" : "outgoing") : "incoming";
            if (messageKind == "message") {
                const QString text = message.value("text").toString().trimmed();
                const QString replyTo = validUuid(message.value("replyTo").toString()) ? message.value("replyTo").toString() : QString();
                if (!validUuid(id) || seen.contains(id) || !validateChatText(text)) continue;
                message = QJsonObject{{"kind", "message"}, {"id", id}, {"text", text}, {"sentAt", message.value("sentAt").toString().left(64)}, {"replyTo", replyTo}, {"editedAt", message.value("editedAt").toString().left(64)}, {"direction", restoredDirection}, {"historyOnly", true}};
            } else if (messageKind == "fileOffer") {
                const QString transferId = message.value("transferId").toString();
                if (!validUuid(transferId) || id != QString("file-%1").arg(transferId) || seen.contains(id)) continue;
                message = QJsonObject{{"kind", "fileOffer"}, {"id", id}, {"transferId", transferId}, {"name", message.value("name").toString().left(255)}, {"size", message.value("size").toString().left(32)}, {"sentAt", message.value("sentAt").toString().left(64)}, {"direction", restoredDirection}, {"historyOnly", true}};
            } else continue;
            seen.insert(id);
            safeMessages.append(message);
        }
        QJsonObject snapshot{{"kind", "history_snapshot"}, {"messages", safeMessages}, {"direction", "incoming"}, {"receivedAt", QString::number(receivedNow)}};
        emit chatEventReceived(snapshot);
        return;
    }

    invokeLog("Rejected unknown encrypted chat event type");
}

