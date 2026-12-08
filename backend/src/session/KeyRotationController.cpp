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

bool PeerSession::validRotationHours(int value) {
    static const int allowed[] = {1, 3, 6, 9, 12, 15, 18, 21, 24};
    return std::find(std::begin(allowed), std::end(allowed), value) != std::end(allowed);
}

bool PeerSession::proposeKeyRotation(int hours, QString* proposalId, QString* error) {
    if (!secure_ || !validRotationHours(hours)) {
        if (error) {
            *error = "Choose 1, 3, 6, 9, 12, 15, 18, 21, or 24 hours while connected";
        }
        return false;
    }
    if (rotationProposal_) {
        if (error) {
            *error = "A key-rotation vote is already in progress";
        }
        return false;
    }
    RotationProposal proposal;
    proposal.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    proposal.hours = hours;
    proposal.outgoing = true;
    proposal.createdAt = QDateTime::currentMSecsSinceEpoch();
    if (!sendControl({{"action", "rotation_proposal"}, {"id", proposal.id}, {"hours", hours}}, error)) {
        return false;
    }
    rotationProposal_ = proposal;
    if (proposalId) {
        *proposalId = proposal.id;
    }
    updateRotationState("awaiting peer vote");
    return true;
}

bool PeerSession::voteKeyRotation(const QString& proposalId, bool accept, QString* error) {
    if (!secure_ || !rotationProposal_ || rotationProposal_->outgoing || rotationProposal_->id != proposalId) {
        if (error) {
            *error = "The key-rotation proposal is no longer available";
        }
        return false;
    }
    const int hours = rotationProposal_->hours;
    if (!sendControl({{"action", "rotation_vote"}, {"id", proposalId}, {"hours", hours}, {"accepted", accept}}, error)) {
        return false;
    }
    if (accept) {
        agreedRotationHours_ = hours;
        nextRotationAt_ = QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(hours) * 3600000LL;
    }
    rotationProposal_.reset();
    updateRotationState(accept ? "accepted; waiting for rekey" : "proposal declined");
    return true;
}

bool PeerSession::commitRotation(int hours, const QString& reason, QString* error) {
    if (!secure_ || !crypto_ || !crypto_->isEstablished() || !validRotationHours(hours)) {
        if (error) {
            *error = "The secure session cannot rotate keys right now";
        }
        return false;
    }
    QByteArray secret(32, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(secret.data()), secret.size()) != 1) {
        if (error) {
            *error = "Secure random key-rotation generation failed";
        }
        return false;
    }
    const QString epoch = QUuid::createUuid().toString(QUuid::WithoutBraces);
    QJsonObject message{{"action", "rotation_commit"}, {"id", epoch}, {"hours", hours}, {"secret", QString::fromLatin1(secret.toBase64())}, {"reason", reason.left(80)}};
    if (!sendControl(message, error)) {
        OPENSSL_cleanse(secret.data(), static_cast<size_t>(secret.size()));
        return false;
    }
    QString rekeyError;
    if (!crypto_->rekey(secret, &rekeyError)) {
        OPENSSL_cleanse(secret.data(), static_cast<size_t>(secret.size()));
        if (error) {
            *error = rekeyError;
        }
        return false;
    }
    OPENSSL_cleanse(secret.data(), static_cast<size_t>(secret.size()));
    agreedRotationHours_ = hours;
    nextRotationAt_ = QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(hours) * 3600000LL;
    pendingRotationAckId_ = epoch;
    pendingRotationAckDeadline_ = QDateTime::currentMSecsSinceEpoch() + 60000LL;
    updateRotationState("rotated; awaiting peer confirmation");
    return true;
}

void PeerSession::handleRotationControl(const QJsonObject& object) {
    const QString action = object.value("action").toString();
    if (action == "rotation_policy") {
        const int hours = object.value("hours").toInt(1);
        if (validRotationHours(hours) && hours == agreedRotationHours_) {
            updateRotationState("policy agreed");
        } else if (validRotationHours(hours)) {
            updateRotationState(QString("peer prefers %1 hours").arg(hours));
        }
        return;
    }
    if (action == "rotation_proposal") {
        const QString id = object.value("id").toString();
        const int hours = object.value("hours").toInt();
        if (!validUuid(id) || !validRotationHours(hours) || rotationProposal_) {
            return;
        }
        rotationProposal_ = RotationProposal{id, hours, false, QDateTime::currentMSecsSinceEpoch()};
        emit keyRotationProposalReceived(id, hours);
        updateRotationState("vote requested");
        return;
    }
    if (action == "rotation_vote") {
        const QString id = object.value("id").toString();
        const int hours = object.value("hours").toInt();
        const bool accepted = object.value("accepted").toBool(false);
        if (!rotationProposal_ || !rotationProposal_->outgoing || rotationProposal_->id != id || rotationProposal_->hours != hours) {
            return;
        }
        rotationProposal_.reset();
        if (!accepted) {
            updateRotationState("proposal declined");
            return;
        }
        QString error;
        if (!commitRotation(hours, "mutually approved interval", &error)) {
            invokeLog("Key rotation failed: " + error);
        }
        return;
    }
    if (action == "rotation_commit") {
        const QString epoch = object.value("id").toString();
        const int hours = object.value("hours").toInt();
        QByteArray secret = QByteArray::fromBase64(object.value("secret").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
        if (!validUuid(epoch) || !validRotationHours(hours) || secret.size() != 32 || !crypto_) {
            invokeLog("Rejected malformed encrypted key-rotation commit");
            return;
        }
        QString error;
        if (!crypto_->rekey(secret, &error)) {
            OPENSSL_cleanse(secret.data(), static_cast<size_t>(secret.size()));
            invokeLog("Peer key rotation failed: " + error);
            return;
        }
        OPENSSL_cleanse(secret.data(), static_cast<size_t>(secret.size()));
        agreedRotationHours_ = hours;
        nextRotationAt_ = QDateTime::currentMSecsSinceEpoch() + static_cast<qint64>(hours) * 3600000LL;
        QString acknowledgementError;
        if (!sendControl({{"action", "rotation_ack"}, {"id", epoch}, {"hours", hours}}, &acknowledgementError)) {
            invokeLog("Unable to confirm the peer key rotation: " + acknowledgementError);
        }
        updateRotationState("rotated by peer and confirmed");
        return;
    }
    if (action == "rotation_ack") {
        const QString epoch = object.value("id").toString();
        const int hours = object.value("hours").toInt();
        if (epoch == pendingRotationAckId_ && hours == agreedRotationHours_) {
            pendingRotationAckId_.clear();
            pendingRotationAckDeadline_ = 0;
            updateRotationState("rotation confirmed by peer");
        }
    }
}

void PeerSession::rotationTimerTick() {
    if (!secure_) {
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (rotationProposal_ && now - rotationProposal_->createdAt > 5LL * 60LL * 1000LL) {
        rotationProposal_.reset();
        updateRotationState("vote expired");
    }
    if (!pendingRotationAckId_.isEmpty() && pendingRotationAckDeadline_ > 0 && now >= pendingRotationAckDeadline_) {
        invokeLog("The peer did not confirm the new key epoch; closing the session to avoid silent cryptographic desynchronization");
        stop();
        return;
    }
    if (role_ == Role::Host && nextRotationAt_ > 0 && now >= nextRotationAt_ && !rotationProposal_ && pendingRotationAckId_.isEmpty()) {
        QString error;
        if (!commitRotation(agreedRotationHours_, "scheduled rotation", &error)) {
            invokeLog("Scheduled key rotation was deferred: " + error);
            nextRotationAt_ = now + 60000;
        }
    }
}

QJsonObject PeerSession::keyRotationInfo() const {
    QJsonObject object{
        {"hours", agreedRotationHours_},
        {"nextRotationAt", QString::number(nextRotationAt_)},
        {"proposalActive", rotationProposal_.has_value()},
        {"awaitingConfirmation", !pendingRotationAckId_.isEmpty()}
    };
    if (rotationProposal_) {
        object.insert("proposalId", rotationProposal_->id);
        object.insert("proposalHours", rotationProposal_->hours);
        object.insert("proposalOutgoing", rotationProposal_->outgoing);
    }
    return object;
}

void PeerSession::updateRotationState(const QString& status) {
    QJsonObject object = keyRotationInfo();
    object.insert("status", status);
    emit keyRotationStateChanged(object);
}

