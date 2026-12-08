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

void PeerSession::handleHighPrivacyRecord(const QByteArray& payload) {
    constexpr int headerBytes = 36;
    constexpr std::uint32_t maximumLogicalBytes = 2U * 1024U * 1024U;
    constexpr std::uint32_t maximumFragments = 4096U;
    if (payload.size() < headerBytes || payload.left(4) != QByteArray("HPV1", 4) || static_cast<unsigned char>(payload.at(4)) != 1U) {
        invokeLog("Rejected malformed high-privacy transport record");
        return;
    }
    const std::uint8_t recordKind = static_cast<std::uint8_t>(static_cast<unsigned char>(payload.at(5)));
    const std::uint8_t originalType = static_cast<std::uint8_t>(static_cast<unsigned char>(payload.at(6)));
    if (recordKind == 0U) {
        if (originalType != 0U || payload.at(7) != '\0' || payload.size() != 68 || payload.mid(24, 12) != QByteArray(12, '\0')) invokeLog("Rejected malformed high-privacy cover record");
        return;
    }
    if (recordKind != 1U || originalType < 1U || originalType > 6U || payload.at(7) != '\0') {
        invokeLog("Rejected unsupported high-privacy transport record");
        return;
    }
    const QByteArray rawId = payload.mid(8, 16);
    const QString messageId = QUuid::fromRfc4122(rawId).toString(QUuid::WithoutBraces);
    const std::uint32_t index = readU32be(payload.constData() + 24);
    const std::uint32_t count = readU32be(payload.constData() + 28);
    const std::uint32_t totalSize = readU32be(payload.constData() + 32);
    const QByteArray chunk = payload.mid(headerBytes);
    if (!validUuid(messageId) || count == 0U || count > maximumFragments || index >= count || totalSize == 0U || totalSize > maximumLogicalBytes || chunk.isEmpty() || chunk.size() > static_cast<int>(totalSize)) {
        invokeLog("Rejected invalid high-privacy fragmentation metadata");
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto it = incomingPrivacyMessages_.begin(); it != incomingPrivacyMessages_.end();) {
        const qint64 reassemblyTimeoutMs = onionTransport_ ? 180000 : 30000;
        if (now - it->createdAtMs > reassemblyTimeoutMs) it = incomingPrivacyMessages_.erase(it);
        else ++it;
    }
    if (!incomingPrivacyMessages_.contains(messageId)) {
        if (incomingPrivacyMessages_.size() >= 64) {
            invokeLog("Rejected high-privacy fragment because the reassembly bound is full");
            return;
        }
        IncomingPrivacyMessage incoming;
        incoming.originalType = originalType;
        incoming.fragmentCount = count;
        incoming.totalSize = totalSize;
        incoming.createdAtMs = now;
        incoming.fragments.resize(static_cast<int>(count));
        incomingPrivacyMessages_.insert(messageId, incoming);
    }
    auto it = incomingPrivacyMessages_.find(messageId);
    if (it == incomingPrivacyMessages_.end() || it->originalType != originalType || it->fragmentCount != count || it->totalSize != totalSize || !it->fragments.at(static_cast<int>(index)).isEmpty()) {
        incomingPrivacyMessages_.remove(messageId);
        invokeLog("Rejected inconsistent or duplicate high-privacy fragments");
        return;
    }
    it->fragments[static_cast<int>(index)] = chunk;
    ++it->receivedCount;
    it->receivedBytes += chunk.size();
    if (it->receivedBytes > it->totalSize) {
        incomingPrivacyMessages_.remove(messageId);
        invokeLog("Rejected oversized high-privacy reassembly");
        return;
    }
    if (it->receivedCount != it->fragmentCount) return;
    QByteArray logical;
    logical.reserve(static_cast<int>(it->totalSize));
    for (const QByteArray& fragment : it->fragments) {
        if (fragment.isEmpty()) {
            incomingPrivacyMessages_.remove(messageId);
            return;
        }
        logical.append(fragment);
    }
    const std::uint8_t completedType = it->originalType;
    const std::uint32_t expectedSize = it->totalSize;
    incomingPrivacyMessages_.remove(messageId);
    if (logical.size() != static_cast<int>(expectedSize)) {
        invokeLog("Rejected incomplete high-privacy reassembly");
        return;
    }
    deliverDecryptedFrame(completedType, logical);
}

bool PeerSession::highPrivacyEnabled() const {
    return config_.trafficCamouflage == "high-privacy";
}

int PeerSession::secureRandomRange(int minimum, int maximum) const {
    if (maximum <= minimum) return minimum;
    const std::uint32_t span = static_cast<std::uint32_t>(maximum - minimum + 1);
    const std::uint64_t sourceRange = 1ULL << 32U;
    const std::uint64_t limit = sourceRange - (sourceRange % span);
    std::uint32_t randomValue = 0;
    do {
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&randomValue), sizeof(randomValue)) != 1) return minimum;
    } while (static_cast<std::uint64_t>(randomValue) >= limit);
    return minimum + static_cast<int>(randomValue % span);
}

qint64 PeerSession::highPrivacyNotBefore() const {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (config_.highPrivacyMaxDeliveryDelayMs <= 0) return now;
    return now + secureRandomRange(0, config_.highPrivacyMaxDeliveryDelayMs);
}

QByteArray PeerSession::buildHighPrivacyEnvelope(std::uint8_t originalType,
                                                 const QByteArray& messageId,
                                                 std::uint32_t index,
                                                 std::uint32_t count,
                                                 std::uint32_t totalSize,
                                                 const QByteArray& chunk) const {
    if (originalType < 1U || originalType > 6U || messageId.size() != 16 || count == 0U || index >= count || totalSize == 0U || chunk.isEmpty()) return {};
    QByteArray envelope("HPV1", 4);
    envelope.append(static_cast<char>(1));
    envelope.append(static_cast<char>(1));
    envelope.append(static_cast<char>(originalType));
    envelope.append('\0');
    envelope.append(messageId);
    envelope.append(u32be(index));
    envelope.append(u32be(count));
    envelope.append(u32be(totalSize));
    envelope.append(chunk);
    return envelope;
}

QByteArray PeerSession::buildHighPrivacyCoverEnvelope() const {
    QByteArray envelope("HPV1", 4);
    envelope.append(static_cast<char>(1));
    envelope.append(static_cast<char>(0));
    envelope.append(static_cast<char>(0));
    envelope.append('\0');
    envelope.append(QUuid::createUuid().toRfc4122());
    envelope.append(QByteArray(12, '\0'));
    QByteArray noise(32, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(noise.data()), noise.size()) == 1) envelope.append(noise);
    return envelope;
}

bool PeerSession::enqueueHighPrivacyLogicalFrame(std::uint8_t type,
                                                 const QByteArray& payload,
                                                 QString* error,
                                                 bool applyDeliveryDelay) {
    constexpr qint64 maximumQueueBytes = 64LL * 1024LL * 1024LL;
    constexpr std::size_t maximumQueueRecords = 4096U;
    constexpr int privacyHeaderBytes = 36;
    if (!highPrivacyEnabled() || !crypto_ || !crypto_->isEstablished() || !secure_) {
        if (error) *error = "The high-privacy application channel is not open";
        return false;
    }
    if (type < 1U || type > 6U || payload.isEmpty() || payload.size() > 2 * 1024 * 1024) {
        if (error) *error = "The logical high-privacy frame has an invalid type or size";
        return false;
    }
    // GPQ-AsyncRatchet headers grow when a fresh ML-KEM ciphertext is included.
    // Reserve the full allowed header plus AEAD tag and cell length prefix;
    // the former 33-byte allowance could not carry a bulk fragment at rekey.
    const int chunkBytes = config_.highPrivacyRecordBytes - 8192 - 16 - 4 - privacyHeaderBytes;
    if (chunkBytes <= 0) {
        if (error) *error = "The configured high-privacy record size is too small";
        return false;
    }
    const std::uint32_t count = static_cast<std::uint32_t>((payload.size() + chunkBytes - 1) / chunkBytes);
    if (count == 0U || count > maximumQueueRecords) {
        if (error) *error = "The logical high-privacy frame requires too many records";
        return false;
    }
    const qint64 reservation = static_cast<qint64>(count) * config_.highPrivacyRecordBytes;
    const qint64 notBefore = applyDeliveryDelay ? highPrivacyNotBefore() : QDateTime::currentMSecsSinceEpoch();
    const QByteArray messageId = QUuid::createUuid().toRfc4122();
    std::vector<PendingPrivacyRecord> records;
    records.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        const int offset = static_cast<int>(index) * chunkBytes;
        const int remaining = static_cast<int>(payload.size()) - offset;
        const QByteArray chunk = payload.mid(offset, std::min(chunkBytes, remaining));
        QByteArray envelope = buildHighPrivacyEnvelope(type, messageId, index, count, static_cast<std::uint32_t>(payload.size()), chunk);
        if (envelope.isEmpty()) {
            if (error) *error = "Unable to construct a high-privacy transport record";
            return false;
        }
        records.push_back(PendingPrivacyRecord{std::move(envelope), notBefore});
    }
    std::lock_guard queueLock(constantQueueMutex_);
    if (highPrivacyQueueBytes_ + reservation > maximumQueueBytes || highPrivacyQueue_.size() + records.size() > maximumQueueRecords) {
        if (error) *error = "The high-privacy constant-rate queue reached its bounded backpressure limit";
        return false;
    }
    for (auto& record : records) highPrivacyQueue_.push_back(std::move(record));
    highPrivacyQueueBytes_ += reservation;
    return true;
}

bool PeerSession::enqueueHighPrivacyPaddingRecords(int count, QString* error) {
    if (!highPrivacyEnabled() || count <= 0) return true;
    constexpr qint64 maximumQueueBytes = 64LL * 1024LL * 1024LL;
    constexpr std::size_t maximumQueueRecords = 4096U;
    const int bounded = std::clamp(count, 1, 64);
    const qint64 reservation = static_cast<qint64>(bounded) * config_.highPrivacyRecordBytes;
    std::vector<PendingPrivacyRecord> records;
    records.reserve(static_cast<std::size_t>(bounded));
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (int i = 0; i < bounded; ++i) records.push_back(PendingPrivacyRecord{buildHighPrivacyCoverEnvelope(), now});
    std::lock_guard queueLock(constantQueueMutex_);
    if (highPrivacyQueueBytes_ + reservation > maximumQueueBytes || highPrivacyQueue_.size() + records.size() > maximumQueueRecords) {
        if (error) *error = "The high-privacy padding queue reached its bounded backpressure limit";
        return false;
    }
    for (auto& record : records) highPrivacyQueue_.push_back(std::move(record));
    highPrivacyQueueBytes_ += reservation;
    return true;
}

void PeerSession::flushHighPrivacyMetadata() {
    if (!highPrivacyEnabled() || highPrivacyMetadataDueAt_ == 0 || QDateTime::currentMSecsSinceEpoch() < highPrivacyMetadataDueAt_) return;
    if (pendingPrivacyReceipts_.isEmpty() && !pendingPrivacyTyping_.has_value()) {
        highPrivacyMetadataDueAt_ = 0;
        return;
    }
    QJsonObject batch{{"kind", "metadata_batch"}, {"id", QUuid::createUuid().toString(QUuid::WithoutBraces)}, {"sentAt", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
    if (pendingPrivacyTyping_.has_value()) batch.insert("typing", *pendingPrivacyTyping_);
    QJsonArray receipts;
    int included = 0;
    for (auto it = pendingPrivacyReceipts_.cbegin(); it != pendingPrivacyReceipts_.cend() && included < 256; ++it, ++included) {
        receipts.append(QJsonObject{{"targetId", it.key()}, {"status", it.value()}});
    }
    if (!receipts.isEmpty()) batch.insert("receipts", receipts);
    const QByteArray serialized = QJsonDocument(batch).toJson(QJsonDocument::Compact);
    QString error;
    if (!enqueueHighPrivacyLogicalFrame(3, serialized, &error, false)) {
        invokeLog("Unable to queue the high-privacy metadata batch: " + error);
        highPrivacyMetadataDueAt_ = QDateTime::currentMSecsSinceEpoch() + config_.highPrivacyIntervalMs;
        return;
    }
    pendingPrivacyTyping_.reset();
    for (const QJsonValue& value : receipts) pendingPrivacyReceipts_.remove(value.toObject().value("targetId").toString());
    highPrivacyMetadataDueAt_ = pendingPrivacyReceipts_.isEmpty() ? 0 : QDateTime::currentMSecsSinceEpoch() + std::max(250, config_.highPrivacyIntervalMs * 2);
}

void PeerSession::constantCadenceTick() {
    if (!secure_ || stopping_ || (config_.trafficCamouflage != "constant" && !highPrivacyEnabled())) return;
    if (highPrivacyEnabled()) {
        if (onionTransport_) {
            if (!onionSocket_ || onionSocket_->state() != QAbstractSocket::ConnectedState) return;
            const qint64 outstandingBytes = onionWriteQueueBytes_ + onionSocket_->bytesToWrite();
            // Keep at most two records ahead of interactive controls. A 1 MiB
            // minimum put safety checks/ACKs behind many seconds of Tor cover.
            const qint64 maximumBacklog = 2LL * config_.highPrivacyRecordBytes;
            if (outstandingBytes >= maximumBacklog) {
                const qint64 now = QDateTime::currentMSecsSinceEpoch();
                if (now - highPrivacyLastCongestionLogAt_ >= 15000) {
                    highPrivacyLastCongestionLogAt_ = now;
                    invokeLog(QString("High-privacy Tor congestion: deferred a fixed-rate record without removing queued encrypted file data (%1 bytes waiting)").arg(outstandingBytes));
                }
                return;
            }
        }
        flushHighPrivacyMetadata();
        QByteArray envelope;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        {
            std::lock_guard queueLock(constantQueueMutex_);
            if (highPrivacyStartPaddingRemaining_ > 0) {
                --highPrivacyStartPaddingRemaining_;
            } else if (highPrivacyCallStartPaddingRemaining_ > 0) {
                --highPrivacyCallStartPaddingRemaining_;
            } else if (!highPrivacyQueue_.empty() && highPrivacyQueue_.front().notBeforeMs <= now) {
                envelope = std::move(highPrivacyQueue_.front().envelope);
                highPrivacyQueue_.pop_front();
                highPrivacyQueueBytes_ = std::max<qint64>(0, highPrivacyQueueBytes_ - config_.highPrivacyRecordBytes);
            }
        }
        if (envelope.isEmpty()) envelope = buildHighPrivacyCoverEnvelope();
        QString error;
        QByteArray encrypted;
        {
            std::lock_guard sendLock(sendMutex_);
            if (!crypto_ || !crypto_->isEstablished()) return;
            encrypted = crypto_->encrypt(126, envelope, &error);
        }
        if (encrypted.size() != config_.highPrivacyRecordBytes) {
            invokeLog(error.isEmpty() ? "High-privacy record size invariant failed" : "High-privacy record encryption failed: " + error);
            secure_ = false;
            QPointer<PeerSession> self(this);
            QMetaObject::invokeMethod(this, [self] { if (self) { self->stop(); emit self->disconnected(); } }, Qt::QueuedConnection);
            return;
        }
        if (!transmitEncryptedFrame(126, encrypted, &error) && !error.isEmpty()) invokeLog("High-privacy constant-rate transmission failed: " + error);
        return;
    }
    if (onionTransport_ && onionSocket_ && onionWriteQueueBytes_ + onionSocket_->bytesToWrite() >= 1024LL * 1024LL) {
        // Apply backpressure before popping an encrypted frame or generating a
        // cover record. Never drop/reorder already-encrypted ratchet counters.
        return;
    }
    PendingCipherFrame frame;
    {
        std::lock_guard queueLock(constantQueueMutex_);
        if (!constantQueue_.empty()) {
            frame = std::move(constantQueue_.front());
            constantQueue_.pop_front();
            constantQueueBytes_ = std::max<qint64>(0, constantQueueBytes_ - frame.encrypted.size());
        }
    }
    QString error;
    std::lock_guard sendLock(sendMutex_);
    if (frame.encrypted.isEmpty()) {
        if (!crypto_ || !crypto_->isEstablished()) return;
        frame.type = 127;
        frame.encrypted = crypto_->encrypt(127, QByteArray(1, '\0'), &error);
        if (frame.encrypted.isEmpty()) {
            invokeLog("Constant-cadence cover encryption failed: " + error);
            return;
        }
    }
    if (!transmitEncryptedFrame(frame.type, frame.encrypted, &error) && !error.isEmpty()) invokeLog("Constant-cadence transmission failed: " + error);
}

void PeerSession::sendHighPrivacyStopPadding() {
    if (!highPrivacyEnabled() || suppressStopPadding_ || !secure_ || !crypto_ || !crypto_->isEstablished()) return;
    const int count = secureRandomRange(std::max(2, config_.highPrivacyStopPaddingRecords / 2), config_.highPrivacyStopPaddingRecords);
    for (int index = 0; index < count; ++index) {
        QString error;
        QByteArray encrypted;
        {
            std::lock_guard sendLock(sendMutex_);
            encrypted = crypto_->encrypt(126, buildHighPrivacyCoverEnvelope(), &error);
        }
        if (encrypted.size() != config_.highPrivacyRecordBytes || !transmitEncryptedFrame(126, encrypted, &error)) {
            if (!error.isEmpty()) invokeLog("High-privacy stop padding ended early: " + error);
            break;
        }
        if (index + 1 < count) std::this_thread::sleep_for(std::chrono::milliseconds(config_.highPrivacyIntervalMs));
    }
}

