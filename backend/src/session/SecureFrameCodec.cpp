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

void PeerSession::handleTextMessage(const QByteArray& message) {
    if (!crypto_ || crypto_->isEstablished()) {
        invokeLog("Rejected unexpected unencrypted message");
        return;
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
    const CryptoSession::HandshakeResult result = crypto_->handleHandshakeMessage(message);
    if (!result.ok) {
        {
            std::lock_guard lock(sessionMutex_);
            handshakeError_ = result.error;
        }
        invokeLog("Secure handshake failed: " + result.error);
        invokeStatus("Secure handshake failed");
        return;
    }
    if (result.reply && !sendText(*result.reply)) {
        {
            std::lock_guard lock(sessionMutex_);
            handshakeError_ = "Unable to send the next secure-handshake message";
        }
        invokeLog("Unable to send the next secure-handshake message");
        invokeStatus("Secure handshake failed");
        return;
    }
    if (result.established) {
        {
            std::lock_guard lock(sessionMutex_);
            handshakeError_.clear();
        }
        secure_ = true;
        constantCadenceTimer_.stop();
        if (highPrivacyEnabled()) {
            coverTrafficTimer_.stop();
            highPrivacyStartPaddingRemaining_ = secureRandomRange(std::max(2, config_.highPrivacyStartPaddingRecords / 2), config_.highPrivacyStartPaddingRecords);
            constantCadenceTimer_.start(config_.highPrivacyIntervalMs);
            invokeLog(QString("High-privacy metadata mode active: fixed %1-byte records every %2 ms with authenticated idle cover traffic").arg(config_.highPrivacyRecordBytes).arg(config_.highPrivacyIntervalMs));
        } else if (config_.trafficCamouflage == "constant") {
            coverTrafficTimer_.stop();
            constantCadenceTimer_.start(500);
        } else if (config_.trafficCamouflage == "maximum") {
            coverTrafficTimer_.start(750);
        } else if (config_.trafficCamouflage == "balanced") {
            coverTrafficTimer_.start(3000);
        } else {
            coverTrafficTimer_.stop();
        }
        const QString code = crypto_->safetyCode();
        const QByteArray binding = crypto_->sessionBinding();
        agreedRotationHours_ = 1;
        nextRotationAt_ = QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(agreedRotationHours_) * 60LL * 60LL * 1000LL;
        invokeStatus("Post-quantum encrypted P2P session established");
        invokeLog("Every chat message, file request, response, and chunk now uses application-layer authenticated encryption");
        sendDeviceIdentity();
        QJsonObject rotationPolicy;
        rotationPolicy.insert("action", "rotation_policy");
        rotationPolicy.insert("hours", agreedRotationHours_);
        rotationPolicy.insert("nextRotationAt", QString::number(nextRotationAt_));
        QString rotationError;
        if (!sendControl(rotationPolicy, &rotationError)) {
            invokeLog("Unable to announce the encrypted key-rotation policy: " + rotationError);
        }
        emit secureEstablished(code, QString::fromLatin1(binding.toBase64()));
        updateRotationState("active");
    }
}

void PeerSession::handleBinaryMessage(const QByteArray& message) {
    try {
        if (!crypto_ || !crypto_->isEstablished()) {
            invokeLog("Rejected encrypted data before the handshake completed");
            return;
        }
        const CryptoSession::DecryptedFrame frame = crypto_->decrypt(message);
        if (!frame.ok) {
            invokeLog("Encrypted frame rejected: " + frame.error);
            const QStringList ratchetWarnings = crypto_->takeRatchetWarnings();
            for (const QString& warning : ratchetWarnings) invokeLog("Session reset warning: " + warning);
            if (!crypto_->isEstablished()) {
                secure_ = false;
                invokeStatus("Secure session reset required");
                QPointer<PeerSession> self(this);
                QMetaObject::invokeMethod(this, [self] { if (self) { self->stop(); emit self->disconnected(); } }, Qt::QueuedConnection);
            }
            return;
        }
        if (highPrivacyEnabled() && frame.type != 126) {
            invokeLog("The peer violated the authenticated high-privacy outer-record profile");
            secure_ = false;
            QPointer<PeerSession> self(this);
            QMetaObject::invokeMethod(this, [self] { if (self) { self->stop(); emit self->disconnected(); } }, Qt::QueuedConnection);
            return;
        }
        if (frame.type == 126) {
            handleHighPrivacyRecord(frame.payload);
            return;
        }
        deliverDecryptedFrame(frame.type, frame.payload);
    } catch (const std::exception& ex) {
        invokeLog("Encrypted frame processing failed safely: " + QString::fromUtf8(ex.what()));
    } catch (...) {
        invokeLog("Encrypted frame processing failed safely with an unknown native error");
    }
}

void PeerSession::deliverDecryptedFrame(std::uint8_t type, const QByteArray& payload) {
    if (type == 1) handleControlMessage(payload);
    else if (type == 2) handleFileChunk(payload);
    else if (type == 3) handleChatMessage(payload);
    else if (type == 4) handleMediaSignal(payload);
    else if (type == 5) handleTunnelData(payload);
    else if (type == 6) handleOnionMediaChunk(payload);
    else if (type != 127) invokeLog("Rejected unknown encrypted frame type");
}

bool PeerSession::sendText(const QByteArray& message) {
    if (onionTransport_) {
        return sendOnionFrame(1U, message, nullptr);
    }
    std::shared_ptr<rtc::DataChannel> channel;
    {
        std::lock_guard lock(sessionMutex_);
        channel = dataChannel_;
    }
    if (!channel || !channel->isOpen()) {
        return false;
    }
    // libdatachannel returns false when it accepted the message into its
    // asynchronous send queue. It is not a rejection and must not be retried.
    channel->send(std::string(message.constData(), static_cast<size_t>(message.size())));
    return true;
}

bool PeerSession::transmitEncryptedFrame(std::uint8_t type, const QByteArray& encrypted, QString* error) {
    if (encrypted.isEmpty()) {
        if (error) *error = "The encrypted frame is empty";
        return false;
    }
    if (onionTransport_) {
        if (!crypto_ || !crypto_->isEstablished() || !onionSocket_ || onionSocket_->state() != QAbstractSocket::ConnectedState) {
            if (error) *error = "The secure Tor onion channel is not open";
            return false;
        }
        QString transportError;
        if (!sendOnionFrame(2U, encrypted, &transportError)) {
            secure_ = false;
            if (error) *error = transportError;
            invokeLog("Encrypted onion send failed; closing the session to protect ratchet state");
            QPointer<PeerSession> self(this);
            QMetaObject::invokeMethod(this, [self] {
                if (self) {
                    self->stop();
                    emit self->disconnected();
                }
            }, Qt::QueuedConnection);
            return false;
        }
        return true;
    }
    std::shared_ptr<rtc::DataChannel> channel;
    {
        std::lock_guard lock(sessionMutex_);
        channel = dataChannel_;
    }
    if (!channel || !channel->isOpen() || !crypto_ || !crypto_->isEstablished()) {
        if (error) *error = "The secure P2P channel is not open";
        return false;
    }
    try {
        constexpr std::size_t safeBufferedAmount = 256U * 1024U;
        if (type != 126) {
            const auto drainDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(type == 2 ? 250 : 1000);
            while (!stopping_ && channel->isOpen() && channel->bufferedAmount() > safeBufferedAmount && std::chrono::steady_clock::now() < drainDeadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
        if (stopping_ || !channel->isOpen()) {
            if (error) *error = "The secure P2P channel closed before the encrypted frame could be queued";
            return false;
        }
        rtc::binary binary(static_cast<size_t>(encrypted.size()));
        std::memcpy(binary.data(), encrypted.constData(), static_cast<size_t>(encrypted.size()));
        if (type == 126 && channel->bufferedAmount() > safeBufferedAmount)
            throw std::runtime_error("The data channel cannot maintain the authenticated high-privacy cadence without queueing drift");
        const bool sentImmediately = channel->send(binary);
        // A false result means this exact encrypted frame was buffered by
        // libdatachannel. Resubmission duplicates its ratchet sequence number.
        if (type == 126 && !sentImmediately)
            throw std::runtime_error("The data channel buffered a high-privacy record beyond its scheduled cadence");
        return true;
    } catch (const std::exception& ex) {
        secure_ = false;
        if (error) *error = "The WebRTC send path failed safely: " + QString::fromUtf8(ex.what());
    } catch (...) {
        secure_ = false;
        if (error) *error = "The WebRTC send path failed safely with an unknown native error";
    }
    invokeLog("Encrypted send could not recover; closing the session to protect ratchet state");
    QPointer<PeerSession> self(this);
    QMetaObject::invokeMethod(this, [self] {
        if (self) {
            self->stop();
            emit self->disconnected();
        }
    }, Qt::QueuedConnection);
    return false;
}

bool PeerSession::sendEncrypted(std::uint8_t type, const QByteArray& payload, QString* error) {
    if (!crypto_ || !crypto_->isEstablished() || !secure_) {
        if (error) *error = "The secure application channel is not open";
        return false;
    }
    if (highPrivacyEnabled()) return enqueueHighPrivacyLogicalFrame(type, payload, error, true);
    QByteArray encrypted;
    std::lock_guard sendLock(sendMutex_);
    if (config_.trafficCamouflage == "constant") {
        std::lock_guard queueLock(constantQueueMutex_);
        constexpr qint64 reservationLimitBytes = 62LL * 1024LL * 1024LL;
        if (constantQueueBytes_ >= reservationLimitBytes || constantQueue_.size() >= 60U) {
            if (error) *error = "The constant-cadence encrypted queue reached its bounded backpressure limit";
            return false;
        }
    }
    QString cryptoError;
    encrypted = crypto_->encrypt(type, payload, &cryptoError);
    if (encrypted.isEmpty()) {
        if (error) *error = cryptoError;
        return false;
    }
    if (config_.trafficCamouflage != "constant") return transmitEncryptedFrame(type, encrypted, error);
    constexpr qint64 maximumQueuedCipherBytes = 64LL * 1024LL * 1024LL;
    {
        std::lock_guard queueLock(constantQueueMutex_);
        if (constantQueueBytes_ + encrypted.size() > maximumQueuedCipherBytes || constantQueue_.size() >= 64U) {
            encrypted.fill('\0');
            secure_ = false;
            if (error) *error = "The constant-cadence queue reservation was exceeded after ratchet advancement; the session was closed safely";
            QPointer<PeerSession> self(this);
            QMetaObject::invokeMethod(this, [self] {
                if (self) {
                    self->stop();
                    emit self->disconnected();
                }
            }, Qt::QueuedConnection);
            return false;
        }
        constantQueueBytes_ += encrypted.size();
        constantQueue_.push_back(PendingCipherFrame{type, std::move(encrypted)});
    }
    return true;
}

QByteArray PeerSession::u32be(std::uint32_t value) {
    QByteArray output(4, '\0');
    for (int i = 3; i >= 0; --i) {
        output[i] = static_cast<char>(value & 0xffU);
        value >>= 8U;
    }
    return output;
}

std::uint32_t PeerSession::readU32be(const char* data) {
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
        value = (value << 8U) | static_cast<unsigned char>(data[i]);
    }
    return value;
}

QByteArray PeerSession::u64be(std::uint64_t value) {
    QByteArray output(8, '\0');
    for (int i = 7; i >= 0; --i) {
        output[i] = static_cast<char>(value & 0xffU);
        value >>= 8U;
    }
    return output;
}

std::uint64_t PeerSession::readU64be(const char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8U) | static_cast<unsigned char>(data[i]);
    }
    return value;
}

