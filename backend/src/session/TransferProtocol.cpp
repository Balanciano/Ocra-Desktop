#include "../PeerSession.hpp"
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

bool PeerSession::offerFile(const QString& path,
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
                            QString* transferId,
                            QString* error) {
    if (!secure_) {
        if (error) {
            *error = "Connect to a peer and finish the secure handshake first";
        }
        return false;
    }
    const QFileInfo info(path);
    if (!info.exists() || !info.isFile() || !info.isReadable()) {
        if (error) {
            *error = "The selected file is not readable";
        }
        return false;
    }
    const QString normalizedKind = kind == "image" ? "image" : kind == "voice" ? "voice" : "file";
    const QString normalizedMime = mime.trimmed().toLower().left(120);
    const QString normalizedHash = expectedSha256.trimmed().toLower();
    const QString requestedRisk = risk.trimmed().toLower().left(24);
    static const QStringList allowedRisks{"low", "medium", "high", "unknown"};
    const QString normalizedRisk = allowedRisks.contains(requestedRisk) ? requestedRisk : QStringLiteral("unknown");
    const QRegularExpression hashPattern("^[0-9a-f]{64}$");
    if (!hashPattern.match(normalizedHash).hasMatch()) {
        if (error) {
            *error = "A SHA-256 digest is required before offering a file";
        }
        return false;
    }
    if (normalizedKind == "image") {
        static const QStringList allowedMimes{"image/png", "image/jpeg", "image/webp"};
        if (!allowedMimes.contains(normalizedMime) || info.size() <= 0 || info.size() > 4LL * 1024LL * 1024LL || width < 1 || height < 1 || width > 4096 || height > 4096 || static_cast<qint64>(width) * static_cast<qint64>(height) > 16777216LL) {
            if (error) {
                *error = "Inline images must be sanitized PNG, JPEG, or WebP data no larger than 4 MiB and 4096 by 4096 pixels";
            }
            return false;
        }
    } else if (normalizedKind == "voice") {
        const bool allowedVoice = normalizedMime.startsWith("audio/webm") || normalizedMime.startsWith("audio/ogg");
        if (!allowedVoice || info.size() <= 0 || info.size() > 64LL * 1024LL * 1024LL) {
            if (error) {
                *error = "Voice clips must be Opus WebM or Ogg data no larger than 64 MiB";
            }
            return false;
        }
    }

    OutgoingTransfer transfer;
    {
        std::lock_guard lock(transferMutex_);
        if (outgoing_) {
            if (error) {
                *error = "The native transfer slot is busy; this item remains in the persistent queue";
            }
            return false;
        }
        const QString candidateId = requestedTransferId.trimmed();
        transfer.id = validUuid(candidateId) ? candidateId : QUuid::createUuid().toString(QUuid::WithoutBraces);
        transfer.path = info.absoluteFilePath();
        transfer.name = info.fileName();
        transfer.kind = normalizedKind;
        transfer.mime = normalizedMime;
        transfer.expectedSha256 = normalizedHash;
        transfer.detectedType = detectedType.trimmed().left(80);
        transfer.extension = extension.trimmed().toLower().left(24);
        transfer.extensionMismatch = extensionMismatch;
        transfer.risk = normalizedRisk;
        transfer.width = normalizedKind == "image" ? width : 0;
        transfer.height = normalizedKind == "image" ? height : 0;
        transfer.size = info.size();
        transfer.modifiedAt = info.lastModified().toMSecsSinceEpoch();
        transfer.startedAt = QDateTime::currentMSecsSinceEpoch();
        outgoing_ = transfer;
    }

    QJsonObject offer{
        {"action", "file_offer"},
        {"id", transfer.id},
        {"name", transfer.name},
        {"size", QString::number(transfer.size)},
        {"kind", transfer.kind},
        {"mime", transfer.mime},
        {"width", transfer.width},
        {"height", transfer.height},
        {"binaryProtocol", 4},
        {"transferFormat", "GPQSeed/2"},
        {"pieceBytes", QString::number(SeedPieceBytes)},
        {"blockBytes", QString::number(SeedBlockBytes)},
        {"compression", "zstd-adaptive"},
        {"zstdLevel", 3},
        {"sha256", transfer.expectedSha256},
        {"detectedType", transfer.detectedType},
        {"extension", transfer.extension},
        {"extensionMismatch", transfer.extensionMismatch},
        {"risk", transfer.risk}
    };
    if (!sendControl(offer, error)) {
        if (error && error->isEmpty()) *error = "The encrypted file offer could not be queued on the secure application channel";
        std::lock_guard lock(transferMutex_);
        outgoing_.reset();
        return false;
    }
    if (transferId) {
        *transferId = transfer.id;
    }
    const QString offeredId = transfer.id;
    QTimer::singleShot(300000, this, [this, offeredId] {
        OutgoingTransfer expired;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || outgoing_->id != offeredId || outgoing_->accepted || outgoing_->active) return;
            expired = *outgoing_;
        }
        failOutgoingTransfer(expired, "The peer did not accept the file offer within five minutes. Retry the file after confirming the offer appears on the receiving client.");
    });
    invokeLog(QString("Offered %1 (%2 bytes) with GPQSeed/2 resumable pieces").arg(info.fileName()).arg(info.size()));
    return true;
}

bool PeerSession::acceptIncoming(const QString& transferId, QString* error) {
    QString acceptedId;
    QString acceptedName;
    qint64 acceptedSize = 0;
    qint64 resumeAt = 0;
    {
        std::lock_guard lock(transferMutex_);
        if (!incoming_ || incoming_->id != transferId) {
            if (error) {
                *error = "The incoming transfer no longer exists";
            }
            return false;
        }
        if (incoming_->file) {
            if (error) {
                *error = "The incoming transfer was already accepted";
            }
            return false;
        }
        if (!QDir().mkpath(config_.receiveDirectory) || !QDir().mkpath(transferStateDirectory())) {
            if (error) {
                *error = "The receive or transfer-state folder could not be created";
            }
            return false;
        }
        const QStorageInfo storage(config_.receiveDirectory);
        const qint64 required = std::max<qint64>(0, incoming_->size - incoming_->received);
        if (storage.isValid() && storage.isReady() && storage.bytesAvailable() >= 0 && required > storage.bytesAvailable()) {
            if (error) {
                *error = QString("Not enough free space. The remaining transfer needs %1 bytes but %2 bytes are available.").arg(required).arg(storage.bytesAvailable());
            }
            return false;
        }
        if (incoming_->path.isEmpty()) {
            incoming_->path = uniqueReceivePath(incoming_->name, incoming_->kind);
        }
        if (incoming_->partialPath.isEmpty()) {
            incoming_->partialPath = incomingPartialPath(incoming_->id, incoming_->name);
        }
        if (incoming_->manifestPath.isEmpty()) {
            incoming_->manifestPath = incomingManifestPath(incoming_->id);
        }
        auto file = std::make_unique<QFile>(incoming_->partialPath);
        if (!file->open(QIODevice::ReadWrite)) {
            if (error) {
                *error = file->errorString();
            }
            return false;
        }
        if (file->size() < incoming_->received || !file->resize(incoming_->received) || !file->seek(incoming_->received)) {
            if (error) {
                *error = "The resumable partial file is inconsistent";
            }
            return false;
        }
        incoming_->file = std::move(file);
        if (!initializeIncomingHash(*incoming_, error)) {
            incoming_->file.reset();
            return false;
        }
        incoming_->pieceBuffer.clear();
        incoming_->pieceBuffer.reserve(static_cast<int>(std::min<qint64>(SeedPieceBytes, std::max<qint64>(0, incoming_->size - incoming_->received))));
        acceptedId = incoming_->id;
        acceptedName = incoming_->name;
        acceptedSize = incoming_->size;
        resumeAt = incoming_->received;
        QString checkpointError;
        if (!saveIncomingCheckpoint(*incoming_, &checkpointError)) {
            invokeLog("Unable to update transfer checkpoint: " + checkpointError);
        }
    }

    QJsonObject accept{
        {"action", "file_accept"},
        {"id", acceptedId},
        {"resumeAt", QString::number(resumeAt)},
        {"transferFormat", "GPQSeed/2"},
        {"downloadLimitKbps", QString::number(config_.downloadLimitKbps)}
    };
    QString sendError;
    if (!sendControl(accept, &sendError)) {
        std::lock_guard lock(transferMutex_);
        if (incoming_ && incoming_->id == acceptedId) {
            incoming_->file.reset();
        }
        if (error) {
            *error = sendError;
        }
        return false;
    }
    emit transferStateChanged(acceptedId, acceptedName, false, false, resumeAt > 0 ? QString("Resuming at %1 of %2 bytes").arg(resumeAt).arg(acceptedSize) : QString("Accepted %1 bytes; waiting for verified pieces").arg(acceptedSize));
    return true;
}

void PeerSession::rejectIncoming(const QString& transferId) {
    QString rejectedId;
    QString rejectedName;
    {
        std::lock_guard lock(transferMutex_);
        if (!incoming_ || incoming_->id != transferId) {
            return;
        }
        rejectedId = incoming_->id;
        rejectedName = incoming_->name;
        if (incoming_->file) {
            incoming_->file->close();
        }
        removeIncomingCheckpoint(*incoming_);
        incoming_.reset();
    }
    QJsonObject reject{{"action", "file_reject"}, {"id", rejectedId}, {"reason", "The receiver declined the transfer"}};
    sendControl(reject);
    invokeLog("Declined incoming file: " + rejectedName);
}

bool PeerSession::setTransferPaused(const QString& transferId, bool paused, QString* error) {
    QString fileName;
    bool sending = false;
    bool found = false;
    bool effectivePaused = false;
    {
        std::lock_guard lock(transferMutex_);
        if (outgoing_ && outgoing_->id == transferId && outgoing_->active && !outgoing_->completionSent) {
            outgoing_->localPaused = paused;
            effectivePaused = outgoing_->localPaused || outgoing_->peerPaused;
            if (!effectivePaused && outgoingPieceAwaitingAck_) {
                outgoingAckWait_.start();
            }
            fileName = outgoing_->name;
            sending = true;
            found = true;
        } else if (incoming_ && incoming_->id == transferId && incoming_->file) {
            incoming_->localPaused = paused;
            effectivePaused = incoming_->localPaused || incoming_->peerPaused;
            fileName = incoming_->name;
            sending = false;
            found = true;
        }
    }
    if (!found) {
        if (error) {
            *error = "The active transfer was not found";
        }
        return false;
    }

    QJsonObject control;
    control.insert("action", "file_pause");
    control.insert("id", transferId);
    control.insert("paused", paused);
    QString sendError;
    if (!sendControl(control, &sendError)) {
        std::lock_guard lock(transferMutex_);
        if (sending && outgoing_ && outgoing_->id == transferId) {
            outgoing_->localPaused = !paused;
        } else if (!sending && incoming_ && incoming_->id == transferId) {
            incoming_->localPaused = !paused;
        }
        if (error) {
            *error = sendError;
        }
        return false;
    }

    if (sending) {
        if (effectivePaused) {
            transferPumpTimer_.stop();
        } else {
            wakeOutgoingTransferPump();
        }
    }
    const QString detail = effectivePaused
        ? (paused ? "Paused locally" : "Still paused by peer")
        : "Resumed";
    emit transferStateChanged(transferId, fileName, sending, effectivePaused, detail);
    return true;
}

void PeerSession::handleFileChunk(const QByteArray& payload) {
    constexpr int baseHeaderSize = 38;
    constexpr int pieceHashSize = 32;
    constexpr std::uint8_t binaryChunkVersion = 4;
    constexpr std::uint8_t flagCompressed = 0x01;
    constexpr std::uint8_t flagFinalBlock = 0x02;
    constexpr std::uint32_t maximumRawBlockSize = static_cast<std::uint32_t>(SeedBlockBytes);

    if (payload.size() < baseHeaderSize || static_cast<std::uint8_t>(payload.at(0)) != binaryChunkVersion) {
        invokeLog("Rejected malformed encrypted GPQSeed/2 block");
        return;
    }
    const std::uint8_t flags = static_cast<std::uint8_t>(payload.at(1));
    if ((flags & ~(flagCompressed | flagFinalBlock)) != 0) {
        invokeLog("Rejected GPQSeed/2 block with unsupported flags");
        return;
    }
    const bool compressed = (flags & flagCompressed) != 0;
    const bool finalBlock = (flags & flagFinalBlock) != 0;
    const QString id = QUuid::fromRfc4122(payload.mid(2, 16)).toString(QUuid::WithoutBraces);
    const std::uint64_t pieceIndexRaw = readU64be(payload.constData() + 18);
    const std::uint32_t pieceOffset = readU32be(payload.constData() + 26);
    const std::uint32_t rawSize = readU32be(payload.constData() + 30);
    const std::uint32_t storedSize = readU32be(payload.constData() + 34);
    if (!validUuid(id) || pieceIndexRaw > static_cast<std::uint64_t>(std::numeric_limits<qint64>::max()) ||
        rawSize == 0 || rawSize > maximumRawBlockSize || storedSize == 0 ||
        storedSize > ZSTD_compressBound(maximumRawBlockSize)) {
        invokeLog("Rejected invalid GPQSeed/2 block metadata");
        return;
    }
    const int optionalHashBytes = finalBlock ? pieceHashSize : 0;
    if (payload.size() != baseHeaderSize + optionalHashBytes + static_cast<int>(storedSize)) {
        invokeLog("Rejected truncated GPQSeed/2 block");
        return;
    }
    const QByteArray expectedPieceHash = finalBlock ? payload.mid(baseHeaderSize, pieceHashSize) : QByteArray();
    const char* stored = payload.constData() + baseHeaderSize + optionalHashBytes;
    const char* data = stored;
    QByteArray decompressed;
    if (compressed) {
        decompressed.resize(rawSize);
        const size_t result = ZSTD_decompress(decompressed.data(), rawSize, stored, storedSize);
        if (ZSTD_isError(result) || result != rawSize) {
            invokeLog("Rejected a GPQSeed/2 block that failed Zstandard decompression");
            return;
        }
        data = decompressed.constData();
    } else if (storedSize != rawSize) {
        invokeLog("Rejected an uncompressed GPQSeed/2 block with inconsistent sizes");
        return;
    }

    const qint64 pieceIndex = static_cast<qint64>(pieceIndexRaw);
    QString failedId;
    QString failedName;
    QString failedKind;
    QString failedMime;
    QString failureDetail;
    int failedWidth = 0;
    int failedHeight = 0;
    QString progressId;
    QString progressName;
    QString progressKind;
    qint64 progressReceived = 0;
    qint64 progressTotal = 0;
    qint64 progressWire = 0;
    QString acknowledgementId;
    qint64 acknowledgementReceived = 0;
    qint64 acknowledgementPiece = -1;
    QString negativeAcknowledgementId;
    qint64 negativeAcknowledgementPiece = -1;

    {
        std::lock_guard lock(transferMutex_);
        if (!incoming_ || incoming_->id != id || !incoming_->file || !incoming_->hash) {
            return;
        }
        const qint64 expectedPieceIndex = incoming_->received / SeedPieceBytes;
        const qint64 expectedPieceOffset = incoming_->pieceBuffer.size();
        const qint64 expectedPieceLength = std::min(SeedPieceBytes, incoming_->size - incoming_->received);
        if (pieceIndex != expectedPieceIndex || static_cast<qint64>(pieceOffset) != expectedPieceOffset ||
            expectedPieceOffset + rawSize > expectedPieceLength) {
            invokeLog("Rejected out-of-order GPQSeed/2 piece data");
            return;
        }

        incoming_->wireBytes += payload.size();
        incoming_->pieceBuffer.append(data, rawSize);
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (incoming_->received + incoming_->pieceBuffer.size() == incoming_->size ||
            incoming_->lastProgressAt == 0 || now - incoming_->lastProgressAt >= 100) {
            incoming_->lastProgressAt = now;
            progressId = incoming_->id;
            progressName = incoming_->name;
            progressKind = incoming_->kind;
            progressReceived = incoming_->received + incoming_->pieceBuffer.size();
            progressTotal = incoming_->size;
            progressWire = incoming_->wireBytes;
        }

        if (finalBlock) {
            const QByteArray actualPieceHash = QCryptographicHash::hash(incoming_->pieceBuffer, QCryptographicHash::Sha256);
            if (incoming_->pieceBuffer.size() != expectedPieceLength || expectedPieceHash.size() != pieceHashSize ||
                !constantTimeEqual(actualPieceHash, expectedPieceHash)) {
                incoming_->pieceBuffer.clear();
                negativeAcknowledgementId = incoming_->id;
                negativeAcknowledgementPiece = pieceIndex;
            } else {
                const qint64 written = incoming_->file->write(incoming_->pieceBuffer);
                if (written != incoming_->pieceBuffer.size() || !incoming_->file->flush()) {
                    failureDetail = incoming_->file->errorString().isEmpty() ? QString("The partial file could not be written") : incoming_->file->errorString();
                    failedId = incoming_->id;
                    failedName = incoming_->name;
                    failedKind = incoming_->kind;
                    failedMime = incoming_->mime;
                    failedWidth = incoming_->width;
                    failedHeight = incoming_->height;
                    incoming_->file->close();
                    incoming_->file.reset();
                } else {
                    incoming_->hash->addData(incoming_->pieceBuffer);
                    incoming_->received += written;
                    incoming_->pieceHashes.append(QString::fromLatin1(actualPieceHash.toHex()));
                    incoming_->pieceBuffer.clear();
                    acknowledgementId = incoming_->id;
                    acknowledgementPiece = pieceIndex;
                    acknowledgementReceived = incoming_->received;
                    progressId = incoming_->id;
                    progressName = incoming_->name;
                    progressKind = incoming_->kind;
                    progressReceived = incoming_->received;
                    progressTotal = incoming_->size;
                    progressWire = incoming_->wireBytes;
                    QString checkpointError;
                    if (!saveIncomingCheckpoint(*incoming_, &checkpointError)) {
                        invokeLog("Unable to persist the transfer checkpoint: " + checkpointError);
                    }
                }
            }
        }
    }

    if (!progressId.isEmpty()) {
        emit transferProgress(progressId, progressName, progressReceived, progressTotal, false, progressKind, progressWire);
    }
    if (!negativeAcknowledgementId.isEmpty()) {
        sendControl({{"action", "file_piece_nack"}, {"id", negativeAcknowledgementId}, {"piece", QString::number(negativeAcknowledgementPiece)}, {"reason", "Piece SHA-256 mismatch"}});
    }
    if (!acknowledgementId.isEmpty()) {
        sendControl({{"action", "file_piece_ack"}, {"id", acknowledgementId}, {"piece", QString::number(acknowledgementPiece)}, {"received", QString::number(acknowledgementReceived)}});
    }
    if (!failedId.isEmpty()) {
        sendControl({{"action", "file_reject"}, {"id", failedId}, {"reason", failureDetail}});
        emit transferFinished(failedId, failedName, QString(), false, false, failureDetail, failedKind, failedMime, failedWidth, failedHeight);
    }
}

void PeerSession::resetOutgoingTransferIo() {
    transferPumpTimer_.stop();
    if (outgoingFile_) {
        outgoingFile_->close();
    }
    outgoingFile_.reset();
    outgoingHash_.reset();
    outgoingPiece_.clear();
    outgoingCompressionBuffer_.clear();
    outgoingPieceHash_.clear();
    outgoingPieceIndex_ = 0;
    outgoingPieceOffset_ = 0;
    outgoingPieceAwaitingAck_ = false;
    outgoingOffset_ = 0;
    outgoingHashedUntil_ = 0;
    outgoingLastProgressAt_ = 0;
    outgoingAckWait_.invalidate();
}

void PeerSession::failOutgoingTransfer(const OutgoingTransfer& transfer, const QString& detail) {
    resetOutgoingTransferIo();
    bool active = false;
    {
        std::lock_guard lock(transferMutex_);
        active = outgoing_ && outgoing_->id == transfer.id;
        if (active) {
            outgoing_.reset();
        }
    }
    if (active) {
        QString ignored;
        sendControl({{"action", "file_abort"}, {"id", transfer.id}, {"reason", detail.left(512)}}, &ignored);
        emit transferFinished(transfer.id, transfer.name, QString(), true, false, detail, transfer.kind, transfer.mime, transfer.width, transfer.height);
        emit logMessage("File transfer failed safely: " + detail);
    }
}

void PeerSession::startOutgoingTransfer() {
    OutgoingTransfer transfer;
    {
        std::lock_guard lock(transferMutex_);
        if (!outgoing_ || !outgoing_->active || outgoing_->completionSent) {
            return;
        }
        outgoing_->wireBytes = 0;
        outgoing_->pieceRetries = 0;
        transfer = *outgoing_;
    }
    resetOutgoingTransferIo();
    const QFileInfo currentInfo(transfer.path);
    if (!currentInfo.exists() || !currentInfo.isFile() || !currentInfo.isReadable() ||
        currentInfo.size() != transfer.size || currentInfo.lastModified().toMSecsSinceEpoch() != transfer.modifiedAt) {
        failOutgoingTransfer(transfer, "The source file changed after it was offered");
        return;
    }
    outgoingFile_ = std::make_unique<QFile>(transfer.path);
    if (!outgoingFile_->open(QIODevice::ReadOnly)) {
        failOutgoingTransfer(transfer, outgoingFile_->errorString());
        return;
    }
    outgoingHash_ = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256);
    qint64 remainingPrefix = transfer.acknowledged;
    while (remainingPrefix > 0) {
        const QByteArray prefix = outgoingFile_->read(std::min<qint64>(4LL * 1024LL * 1024LL, remainingPrefix));
        if (prefix.isEmpty()) {
            failOutgoingTransfer(transfer, "The source file could not be re-hashed for resume");
            return;
        }
        outgoingHash_->addData(prefix);
        remainingPrefix -= prefix.size();
    }
    if (!outgoingFile_->seek(transfer.acknowledged)) {
        failOutgoingTransfer(transfer, "The source file could not seek to the resume point");
        return;
    }
    outgoingOffset_ = transfer.acknowledged;
    outgoingHashedUntil_ = transfer.acknowledged;
    transferBudgetUpdatedAt_ = QDateTime::currentMSecsSinceEpoch();
    transferBudgetBytes_ = 0.0;
    wakeOutgoingTransferPump();
    emit transferProgress(transfer.id, transfer.name, transfer.acknowledged, transfer.size, true, transfer.kind, transfer.wireBytes);
    invokeLog("Starting GPQSeed/2 resumable piece pump with adaptive Zstandard compression for " + transfer.name);
}

void PeerSession::wakeOutgoingTransferPump() {
    transferPumpTimer_.start(2);
    QTimer::singleShot(0, this, &PeerSession::pumpOutgoingTransfer);
}

void PeerSession::pumpOutgoingTransfer() {
    OutgoingTransfer transfer;
    try {
        if (stopping_) {
            resetOutgoingTransferIo();
            return;
        }

        qint64 acknowledged = 0;
        bool paused = false;
        {
            std::lock_guard lock(transferMutex_);
            if (!outgoing_ || !outgoing_->active || outgoing_->completionSent) {
                resetOutgoingTransferIo();
                return;
            }
            transfer = *outgoing_;
            acknowledged = outgoing_->acknowledged;
            paused = outgoing_->localPaused || outgoing_->peerPaused;
        }

        if (paused) {
            transferPumpTimer_.stop();
            return;
        }
        if (!outgoingFile_ || !outgoingHash_) {
            failOutgoingTransfer(transfer, "The transfer stream was not initialized");
            return;
        }

        const bool onionTransfer = onionTransport_;
        std::shared_ptr<rtc::DataChannel> channel;
        if (onionTransfer) {
            if (!onionSocket_ || onionSocket_->state() != QAbstractSocket::ConnectedState) {
                failOutgoingTransfer(transfer, "The secure Tor onion channel closed during file transfer");
                return;
            }
        } else {
            {
                std::lock_guard lock(sessionMutex_);
                channel = dataChannel_;
            }
            if (!channel || !channel->isOpen()) {
                failOutgoingTransfer(transfer, "The secure WebRTC data channel closed during file transfer");
                return;
            }
        }

        constexpr qint64 channelQueueCeiling = 96LL * 1024LL;
        constexpr std::uint8_t binaryChunkVersion = 4;
        constexpr std::uint8_t flagCompressed = 0x01;
        constexpr std::uint8_t flagFinalBlock = 0x02;
        // Keep the same deadline without polling every 2 ms while waiting.
        constexpr int directAckTimeoutMs = 60000;
        constexpr int onionAckTimeoutMs = 300000;
        const int acknowledgementTimeoutMs = onionTransfer ? onionAckTimeoutMs : directAckTimeoutMs;

        if (outgoingPieceAwaitingAck_) {
            // Onion circuits can take over a minute to deliver and verify a
            // full piece. Keep a bounded deadline without rejecting slow Tor.
            const qint64 remaining = acknowledgementTimeoutMs - outgoingAckWait_.elapsed();
            if (remaining <= 0) {
                failOutgoingTransfer(transfer, "The receiver stopped acknowledging verified pieces");
            } else {
                transferPumpTimer_.start(static_cast<int>(remaining));
            }
            return;
        }
        const qint64 transportQueued = onionTransfer
            ? onionWriteQueueBytes_ + onionSocket_->bytesToWrite()
            : static_cast<qint64>(channel->bufferedAmount());
        if (transportQueued > channelQueueCeiling) {
            return;
        }
        if (highPrivacyEnabled() || config_.trafficCamouflage == "constant") {
            std::lock_guard queueLock(constantQueueMutex_);
            constexpr qint64 privacyQueueCeiling = 512LL * 1024LL;
            if ((highPrivacyEnabled() && highPrivacyQueueBytes_ >= privacyQueueCeiling) ||
                (config_.trafficCamouflage == "constant" && constantQueueBytes_ >= privacyQueueCeiling)) {
                return;
            }
        }

        if (outgoingPiece_.isEmpty() && acknowledged < transfer.size) {
            const qint64 pieceLength = std::min(SeedPieceBytes, transfer.size - acknowledged);
            if (!outgoingFile_->seek(acknowledged)) {
                failOutgoingTransfer(transfer, "The source file could not seek to the next piece");
                return;
            }
            outgoingPiece_ = outgoingFile_->read(pieceLength);
            if (outgoingPiece_.size() != pieceLength) {
                failOutgoingTransfer(transfer, outgoingFile_->errorString().isEmpty() ? QString("The source file ended before its advertised size") : outgoingFile_->errorString());
                return;
            }
            outgoingPieceHash_ = QCryptographicHash::hash(outgoingPiece_, QCryptographicHash::Sha256);
            if (acknowledged >= outgoingHashedUntil_) {
                outgoingHash_->addData(outgoingPiece_);
                outgoingHashedUntil_ = acknowledged + outgoingPiece_.size();
            }
            outgoingPieceIndex_ = acknowledged / SeedPieceBytes;
            outgoingPieceOffset_ = 0;
        }

        if (!outgoingPiece_.isEmpty()) {
            // Leave room for the file metadata, largest ratchet header, AEAD
            // tag, and length prefix inside the 256 KiB padding bucket. A full
            // 256 KiB random block otherwise expands into a 1 MiB ciphertext.
            // Maximum/constant profiles retain their fixed 1 MiB cell policy.
            const bool maximumPadding = !onionTransfer && (config_.trafficCamouflage == "maximum" || config_.trafficCamouflage == "constant");
            const qint64 payloadBlockBytes = maximumPadding || highPrivacyEnabled() ? SeedBlockBytes : SeedBlockBytes - 8192 - 128;
            const qint64 blockLength = std::min(payloadBlockBytes, static_cast<qint64>(outgoingPiece_.size()) - outgoingPieceOffset_);
            if (blockLength <= 0) {
                failOutgoingTransfer(transfer, "The piece pump reached an invalid block boundary");
                return;
            }
            const char* raw = outgoingPiece_.constData() + outgoingPieceOffset_;
            if (!transferBudgetAllows(blockLength + 256, transfer.peerDownloadLimitKbps)) {
                return;
            }
            const size_t rawSize = static_cast<size_t>(blockLength);
            const size_t bound = ZSTD_compressBound(rawSize);
            if (static_cast<size_t>(outgoingCompressionBuffer_.size()) < bound) {
                outgoingCompressionBuffer_.resize(static_cast<qsizetype>(bound));
            }
            const size_t compressedSize = ZSTD_compress(outgoingCompressionBuffer_.data(), bound, raw, rawSize, 3);
            if (ZSTD_isError(compressedSize)) {
                failOutgoingTransfer(transfer, "Zstandard compression failed: " + QString::fromUtf8(ZSTD_getErrorName(compressedSize)));
                return;
            }
            const bool useCompressed = compressedSize + 8 < rawSize;
            const char* stored = useCompressed ? outgoingCompressionBuffer_.constData() : raw;
            const qsizetype storedSize = static_cast<qsizetype>(useCompressed ? compressedSize : rawSize);
            const bool finalBlock = outgoingPieceOffset_ + blockLength == outgoingPiece_.size();
            std::uint8_t flags = useCompressed ? flagCompressed : 0;
            if (finalBlock) {
                flags |= flagFinalBlock;
            }

            QByteArray block;
            block.reserve(38 + (finalBlock ? outgoingPieceHash_.size() : 0) + storedSize);
            block.append(static_cast<char>(binaryChunkVersion));
            block.append(static_cast<char>(flags));
            block.append(QUuid(transfer.id).toRfc4122());
            block.append(u64be(static_cast<std::uint64_t>(outgoingPieceIndex_)));
            block.append(u32be(static_cast<std::uint32_t>(outgoingPieceOffset_)));
            block.append(u32be(static_cast<std::uint32_t>(rawSize)));
            block.append(u32be(static_cast<std::uint32_t>(storedSize)));
            if (finalBlock) {
                block.append(outgoingPieceHash_);
            }
            block.append(stored, storedSize);

            QString sendError;
            if (!sendEncrypted(2, block, &sendError)) {
                failOutgoingTransfer(transfer, sendError.isEmpty() ? QString("Unable to queue an encrypted GPQSeed/2 block") : sendError);
                return;
            }
            {
                std::lock_guard lock(transferMutex_);
                if (outgoing_ && outgoing_->id == transfer.id) {
                    outgoing_->wireBytes += block.size();
                }
            }
            outgoingPieceOffset_ += blockLength;
            outgoingOffset_ = acknowledged + outgoingPieceOffset_;
            const qint64 progressNow = QDateTime::currentMSecsSinceEpoch();
            if (outgoingOffset_ == transfer.size || outgoingLastProgressAt_ == 0 || progressNow - outgoingLastProgressAt_ >= 100) {
                outgoingLastProgressAt_ = progressNow;
                emit transferProgress(transfer.id, transfer.name, outgoingOffset_, transfer.size, true, transfer.kind, transfer.wireBytes);
            }
            if (finalBlock) {
                outgoingPieceAwaitingAck_ = true;
                outgoingAckWait_.start();
                transferPumpTimer_.start(acknowledgementTimeoutMs);
            }
            return;
        }

        if (acknowledged < transfer.size) {
            return;
        }

        const QString actualHash = QString::fromLatin1(outgoingHash_->result().toHex());
        if (!transfer.expectedSha256.isEmpty() && actualHash != transfer.expectedSha256) {
            failOutgoingTransfer(transfer, "The source SHA-256 changed after the file was queued");
            return;
        }
        QJsonObject complete;
        complete.insert("action", "file_complete");
        complete.insert("id", transfer.id);
        complete.insert("sha256", actualHash);
        complete.insert("transferFormat", "GPQSeed/2");
        QString sendError;
        if (!sendControl(complete, &sendError)) {
            failOutgoingTransfer(transfer, sendError.isEmpty() ? QString("Unable to send the encrypted completion frame") : sendError);
            return;
        }
        {
            std::lock_guard lock(transferMutex_);
            if (outgoing_ && outgoing_->id == transfer.id) {
                outgoing_->completionSent = true;
            }
        }
        const QString completionTransferId = transfer.id;
        QTimer::singleShot(30000, this, [this, completionTransferId] {
            retryOutgoingCompletion(completionTransferId, 1);
        });
        QTimer::singleShot(180000, this, [this, completionTransferId] {
            OutgoingTransfer timedOut;
            {
                std::lock_guard lock(transferMutex_);
                if (!outgoing_ || outgoing_->id != completionTransferId || !outgoing_->completionSent) {
                    return;
                }
                timedOut = *outgoing_;
            }
            failOutgoingTransfer(timedOut, "The receiver did not return final transfer verification within 180 seconds; check the receiving client before retrying");
        });
        transferPumpTimer_.stop();
        if (outgoingFile_) {
            outgoingFile_->close();
        }
        outgoingFile_.reset();
        outgoingHash_.reset();
        outgoingPiece_.clear();
        outgoingCompressionBuffer_.clear();
        outgoingPieceHash_.clear();
        emit transferProgress(transfer.id, transfer.name, transfer.size, transfer.size, true, transfer.kind, transfer.wireBytes);
        emit transferStateChanged(transfer.id, transfer.name, true, false, "All pieces acknowledged; waiting for receiver SHA-256 verification and final file commit");
        emit logMessage("All compressed pieces were acknowledged; waiting for the receiver's final SHA-256 result");
    } catch (const std::exception& ex) {
        transferPumpTimer_.stop();
        if (!transfer.id.isEmpty()) {
            failOutgoingTransfer(transfer, QString("Transfer pump exception: %1").arg(QString::fromUtf8(ex.what())));
        } else {
            resetOutgoingTransferIo();
            invokeLog("Transfer pump exception before transfer state was available: " + QString::fromUtf8(ex.what()));
        }
    } catch (...) {
        transferPumpTimer_.stop();
        if (!transfer.id.isEmpty()) {
            failOutgoingTransfer(transfer, "Transfer pump encountered an unknown native exception");
        } else {
            resetOutgoingTransferIo();
            invokeLog("Transfer pump encountered an unknown native exception before transfer state was available");
        }
    }
}

void PeerSession::retryOutgoingCompletion(const QString& transferId, int attempt) {
    QString expectedHash;
    {
        std::lock_guard lock(transferMutex_);
        if (!outgoing_ || outgoing_->id != transferId || !outgoing_->completionSent) {
            return;
        }
        expectedHash = outgoing_->expectedSha256;
    }
    if (secure_) {
        QString sendError;
        const QJsonObject completion{{"action", "file_complete"}, {"id", transferId},
            {"sha256", expectedHash}, {"transferFormat", "GPQSeed/2"}};
        if (sendControl(completion, &sendError)) {
            invokeLog(QString("Repeated final file verification request (%1 of 5)").arg(attempt));
        } else {
            invokeLog("Final file verification request could not be requeued: " + sendError);
        }
    }
    if (attempt < 5) {
        QTimer::singleShot(30000, this, [this, transferId, attempt] {
            retryOutgoingCompletion(transferId, attempt + 1);
        });
    }
}

QString PeerSession::safeFileName(const QString& fileName) {
    QString name = QFileInfo(fileName).fileName();
    name.replace(QRegularExpression("[\\x00-\\x1f<>:\"/\\\\|?*]"), "_");
    while (name.endsWith('.') || name.endsWith(' ')) {
        name.chop(1);
    }
    if (name.isEmpty()) {
        name = "received_file";
    }
    return name.left(220);
}

QString PeerSession::uniqueReceivePath(const QString& fileName, const QString& kind) const {
    QString directory = config_.receiveDirectory;
    if (kind == "image") {
        directory = QDir(SandboxPaths::tempDirectory()).filePath("received-images");
    }
    QDir().mkpath(directory);
    QDir dir(directory);
    const QString safe = safeFileName(fileName);
    QString path = dir.filePath(safe);
    if (!QFileInfo::exists(path)) {
        return path;
    }
    const QFileInfo info(safe);
    const QString base = info.completeBaseName();
    const QString suffix = info.suffix();
    for (int i = 1; i < 10000; ++i) {
        const QString candidate = suffix.isEmpty() ? QString("%1 (%2)").arg(base).arg(i) : QString("%1 (%2).%3").arg(base).arg(i).arg(suffix);
        path = dir.filePath(candidate);
        if (!QFileInfo::exists(path)) {
            return path;
        }
    }
    return dir.filePath(QString::number(QDateTime::currentMSecsSinceEpoch()) + "_" + safe);
}

QString PeerSession::transferStateDirectory() const {
    const QString root = SandboxPaths::appDataDirectory();
    const QString directory = QDir(root).filePath("transfer-state");
    QDir().mkpath(directory);
    return directory;
}

QString PeerSession::incomingManifestPath(const QString& transferId) const {
    return QDir(transferStateDirectory()).filePath(transferId + ".json");
}

QString PeerSession::incomingPartialPath(const QString& transferId, const QString& fileName) const {
    QDir().mkpath(config_.receiveDirectory);
    return QDir(config_.receiveDirectory).filePath("." + safeFileName(fileName) + ".gpqpart-" + transferId);
}

bool PeerSession::loadIncomingCheckpoint(IncomingTransfer& transfer, QString* detail) {
    transfer.received = 0;
    transfer.pieceHashes.clear();
    QFile manifest(transfer.manifestPath);
    if (!manifest.open(QIODevice::ReadOnly)) {
        return false;
    }
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(manifest.readAll(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        return false;
    }
    const QJsonObject object = document.object();
    bool sizeOk = false;
    bool receivedOk = false;
    const qint64 size = object.value("size").toString().toLongLong(&sizeOk);
    const qint64 received = object.value("received").toString().toLongLong(&receivedOk);
    bool pieceBytesOk = false;
    const qint64 pieceBytes = object.value("pieceBytes").toString().toLongLong(&pieceBytesOk);
    if (object.value("version").toInt() != 2 ||
        object.value("id").toString() != transfer.id ||
        object.value("sha256").toString().toLower() != transfer.expectedSha256 ||
        object.value("name").toString() != transfer.name ||
        object.value("partialPath").toString() != transfer.partialPath ||
        !pieceBytesOk || pieceBytes != SeedPieceBytes ||
        !sizeOk || size != transfer.size || !receivedOk || received < 0 || received > size ||
        received % SeedPieceBytes != 0 || !QFileInfo::exists(transfer.partialPath) ||
        QFileInfo(transfer.partialPath).size() != received) {
        return false;
    }
    const QJsonArray hashes = object.value("pieceHashes").toArray();
    if (hashes.size() != received / SeedPieceBytes) {
        return false;
    }
    for (const QJsonValue& value : hashes) {
        const QString hash = value.toString().toLower();
        if (!QRegularExpression("^[0-9a-f]{64}$").match(hash).hasMatch()) {
            return false;
        }
        transfer.pieceHashes.append(hash);
    }
    transfer.received = received;
    transfer.path = uniqueReceivePath(transfer.name, transfer.kind);
    if (detail) {
        *detail = QString("Found %1 verified resumable bytes").arg(received);
    }
    return received > 0;
}

bool PeerSession::saveIncomingCheckpoint(const IncomingTransfer& transfer, QString* error) const {
    QJsonArray hashes;
    for (const QString& hash : transfer.pieceHashes) {
        hashes.append(hash);
    }
    const QJsonObject object{
        {"version", 2},
        {"id", transfer.id},
        {"name", transfer.name},
        {"size", QString::number(transfer.size)},
        {"received", QString::number(transfer.received)},
        {"sha256", transfer.expectedSha256},
        {"partialPath", transfer.partialPath},
        {"pieceBytes", QString::number(SeedPieceBytes)},
        {"pieceHashes", hashes}
    };
    QSaveFile file(transfer.manifestPath);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
    const QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
    if (file.write(bytes) != bytes.size() || !file.commit()) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
    return true;
}

void PeerSession::removeIncomingCheckpoint(const IncomingTransfer& transfer) {
    if (transfer.file) {
        transfer.file->close();
    }
    QFile::remove(transfer.manifestPath);
    QFile::remove(transfer.partialPath);
}

bool PeerSession::initializeIncomingHash(IncomingTransfer& transfer, QString* error) {
    transfer.hash = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256);
    if (transfer.received <= 0) {
        return true;
    }
    QFile source(transfer.partialPath);
    if (!source.open(QIODevice::ReadOnly)) {
        if (error) {
            *error = source.errorString();
        }
        return false;
    }
    qint64 remaining = transfer.received;
    qint64 pieceIndex = 0;
    while (remaining > 0) {
        const qint64 length = std::min(SeedPieceBytes, remaining);
        const QByteArray piece = source.read(length);
        if (piece.size() != length) {
            if (error) {
                *error = "The resumable partial file ended unexpectedly";
            }
            return false;
        }
        const QString actualPieceHash = QString::fromLatin1(QCryptographicHash::hash(piece, QCryptographicHash::Sha256).toHex());
        if (pieceIndex >= transfer.pieceHashes.size() || actualPieceHash != transfer.pieceHashes.at(pieceIndex)) {
            if (error) {
                *error = "A previously verified resumable piece no longer matches its SHA-256 digest";
            }
            return false;
        }
        transfer.hash->addData(piece);
        remaining -= piece.size();
        ++pieceIndex;
    }
    return true;
}

qint64 PeerSession::effectiveUploadLimitBytesPerSecond(qint64 peerDownloadLimitKbps) const {
    const qint64 localLimit = config_.uploadLimitKbps <= 0 ? 0 : config_.uploadLimitKbps * 1000LL / 8LL;
    const qint64 peerLimit = peerDownloadLimitKbps <= 0 ? 0 : peerDownloadLimitKbps * 1000LL / 8LL;
    qint64 limit = 0;
    if (localLimit > 0 && peerLimit > 0) {
        limit = std::min(localLimit, peerLimit);
    } else {
        limit = std::max(localLimit, peerLimit);
    }
    if (callActive_) {
        const qint64 callFriendly = 512LL * 1024LL;
        limit = limit <= 0 ? callFriendly : std::min(limit, callFriendly);
    }
    return limit;
}

bool PeerSession::transferBudgetAllows(qint64 bytes, qint64 peerDownloadLimitKbps) {
    const qint64 limit = effectiveUploadLimitBytesPerSecond(peerDownloadLimitKbps);
    if (limit <= 0) {
        return true;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (transferBudgetUpdatedAt_ <= 0) {
        transferBudgetUpdatedAt_ = now;
    }
    const qint64 elapsed = std::max<qint64>(0, now - transferBudgetUpdatedAt_);
    transferBudgetUpdatedAt_ = now;
    const double burst = static_cast<double>(std::max<qint64>(SeedBlockBytes * 4, limit));
    transferBudgetBytes_ = std::min(burst, transferBudgetBytes_ + static_cast<double>(limit) * static_cast<double>(elapsed) / 1000.0);
    if (transferBudgetBytes_ < static_cast<double>(bytes)) {
        return false;
    }
    transferBudgetBytes_ -= static_cast<double>(bytes);
    return true;
}

