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
QByteArray ratchetPrekeyBinding(const QString& fingerprint, const QJsonObject& bundle) {
    QByteArray binding("GooglePQShare/AsyncRatchet/PrekeyBundle/v1\0", 43);
    binding.append(fingerprint.trimmed().toLower().toLatin1());
    binding.append('\0');
    binding.append(QJsonDocument(bundle).toJson(QJsonDocument::Compact));
    return binding;
}
}

QByteArray PeerSession::identityBinding() const {
    QByteArray binding("GooglePQShare/device-identity/v1\0", 34);
    binding.append(sessionId_.toUtf8());
    binding.append('\0');
    if (crypto_) {
        binding.append(crypto_->sessionBinding());
    }
    return QCryptographicHash::hash(binding, QCryptographicHash::Sha256);
}

void PeerSession::sendDeviceIdentity() {
    if (!secure_ || !identity_.isValid()) {
        invokeLog("Persistent ML-DSA device identity is unavailable; the session remains protected but cannot be remembered as trusted");
        return;
    }
    QString signError;
    const QByteArray signature = identity_.sign(identityBinding(), &signError);
    if (signature.isEmpty()) {
        invokeLog("Unable to sign the device identity: " + signError);
        return;
    }
    QJsonObject object{
        {"action", "device_identity"},
        {"algorithm", identity_.algorithm()},
        {"fingerprint", identity_.fingerprint()},
        {"publicKey", QString::fromLatin1(identity_.publicKey().toBase64())},
        {"signature", QString::fromLatin1(signature.toBase64())}
    };
    if (crypto_) {
        QString prekeyError;
        const QJsonObject prekeyBundle = crypto_->localPrekeyBundle(&prekeyError);
        if (!prekeyBundle.isEmpty()) {
            const QByteArray prekeyBinding = ratchetPrekeyBinding(identity_.fingerprint(), prekeyBundle);
            const QByteArray prekeySignature = identity_.sign(prekeyBinding, &prekeyError);
            if (!prekeySignature.isEmpty()) {
                object.insert("ratchetPrekeys", prekeyBundle);
                object.insert("ratchetPrekeySignature", QString::fromLatin1(prekeySignature.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)));
            }
        }
        if (!prekeyError.isEmpty()) invokeLog("Unable to publish the vault-backed asynchronous-ratchet prekeys: " + prekeyError);
    }
    if (config_.shareDisplayName && !config_.displayName.trimmed().isEmpty()) {
        object.insert("displayName", config_.displayName.trimmed().left(64));
    }
    QString error;
    if (!sendControl(object, &error)) {
        invokeLog("Unable to send the encrypted device identity: " + error);
    }
}

void PeerSession::handleDeviceIdentity(const QJsonObject& object) {
    const QString algorithm = object.value("algorithm").toString();
    const QString fingerprint = object.value("fingerprint").toString().trimmed().toLower();
    const QByteArray publicKey = QByteArray::fromBase64(object.value("publicKey").toString().toLatin1());
    const QByteArray signature = QByteArray::fromBase64(object.value("signature").toString().toLatin1());
    const QString calculated = QString::fromLatin1(QCryptographicHash::hash(publicKey, QCryptographicHash::Sha256).toHex());
    QString verifyError;
    const bool valid = algorithm == identity_.algorithm() && calculated == fingerprint &&
                       identity_.verify(publicKey, identityBinding(), signature, &verifyError);
    const bool changed = !peerFingerprint_.isEmpty() && peerFingerprint_ != fingerprint;
    peerFingerprint_ = valid ? fingerprint : QString();
    peerIdentityPublicKey_ = valid ? publicKey : QByteArray();
    peerIdentitySignatureValid_ = valid;
    peerIdentityTrusted_ = valid && identity_.isTrusted(fingerprint, publicKey);
    if (valid && crypto_ && object.value("ratchetPrekeys").isObject()) {
        const QJsonObject prekeyBundle = object.value("ratchetPrekeys").toObject();
        const QByteArray prekeySignature = QByteArray::fromBase64(object.value("ratchetPrekeySignature").toString().toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        const QByteArray prekeyBinding = ratchetPrekeyBinding(fingerprint, prekeyBundle);
        QString prekeyError;
        if (prekeySignature.isEmpty() || !identity_.verify(publicKey, prekeyBinding, prekeySignature, &prekeyError) || !crypto_->setPeerPrekeyBundle(prekeyBundle, &prekeyError)) {
            invokeLog("The peer asynchronous-ratchet prekey bundle was rejected: " + prekeyError);
        } else {
            invokeLog("The peer supplied a signed short-lived ML-KEM prekey and bounded one-time prekeys");
        }
    }
    QString displayName = object.value("displayName").toString().trimmed().left(64);
    if (displayName.isEmpty()) {
        displayName = peerIdentityTrusted_ ? "Trusted peer" : "Peer";
    }
    peerDisplayName_ = displayName;
    emit peerIdentityReceived(displayName);
    emit peerDeviceIdentityChanged(fingerprint, valid, peerIdentityTrusted_, changed, algorithm);
    if (!valid) {
        invokeLog("The peer device identity proof was rejected: " + verifyError);
    } else if (changed) {
        invokeLog("Warning: the peer device identity changed during this session");
    } else {
        invokeLog(peerIdentityTrusted_ ? "The peer ML-DSA identity matches a trusted device" : "The peer presented a valid untrusted ML-DSA identity");
    }
}

bool PeerSession::trustCurrentPeer(const QString& localLabel, QString* error) {
    if (!peerIdentitySignatureValid_ || peerFingerprint_.isEmpty() || peerIdentityPublicKey_.isEmpty()) {
        if (error) {
            *error = "The current peer has not provided a valid ML-DSA device identity";
        }
        return false;
    }
    if (!identity_.trustPeer(peerFingerprint_, peerIdentityPublicKey_, localLabel, error)) {
        return false;
    }
    peerIdentityTrusted_ = true;
    emit peerDeviceIdentityChanged(peerFingerprint_, true, true, false, identity_.algorithm());
    return true;
}

bool PeerSession::removeTrustedPeer(const QString& fingerprint, QString* error) {
    const bool result = identity_.removeTrustedPeer(fingerprint, error);
    if (result && fingerprint.trimmed().toLower() == peerFingerprint_) {
        peerIdentityTrusted_ = false;
        emit peerDeviceIdentityChanged(peerFingerprint_, peerIdentitySignatureValid_, false, false, identity_.algorithm());
    }
    return result;
}

QJsonArray PeerSession::trustedPeers() const {
    return identity_.trustedPeers();
}

QJsonObject PeerSession::deviceIdentityInfo() const {
    return {
        {"available", identity_.isValid()},
        {"algorithm", identity_.algorithm()},
        {"fingerprint", identity_.fingerprint()},
        {"publicKey", QString::fromLatin1(identity_.publicKey().toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))},
        {"peerFingerprint", peerFingerprint_},
        {"peerSignatureValid", peerIdentitySignatureValid_},
        {"peerTrusted", peerIdentityTrusted_}
    };
}

QJsonObject PeerSession::signIdentityTransparency(const QByteArray& message, QString* error) const {
    if (!identity_.isValid() || message.isEmpty() || message.size() > 512 * 1024) {
        if (error) *error = "The identity-transparency signing request is invalid";
        return {};
    }
    const QByteArray signature = identity_.sign(message, error);
    if (signature.isEmpty()) return {};
    return {
        {"algorithm", identity_.algorithm()},
        {"fingerprint", identity_.fingerprint()},
        {"publicKey", QString::fromLatin1(identity_.publicKey().toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))},
        {"signature", QString::fromLatin1(signature.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))}
    };
}

bool PeerSession::verifyIdentityTransparency(const QByteArray& publicKey, const QByteArray& message, const QByteArray& signature, QString* error) const {
    if (message.isEmpty() || message.size() > 512 * 1024) {
        if (error) *error = "The identity-transparency verification request is invalid";
        return false;
    }
    return identity_.verify(publicKey, message, signature, error);
}

QJsonObject PeerSession::exportRecoveryIdentity() const {
    return identity_.exportRecoveryState();
}

QJsonObject PeerSession::validateRecoveryIdentity(const QJsonObject& state, QString* error) const {
    return identity_.validateRecoveryState(state, error);
}

bool PeerSession::restoreRecoveryIdentity(const QJsonObject& state, QString* error) {
    if (secure_) {
        if (error) {
            *error = "Disconnect before restoring a recovery identity";
        }
        return false;
    }
    peerFingerprint_.clear();
    peerIdentitySignatureValid_ = false;
    peerIdentityTrusted_ = false;
    return identity_.restoreRecoveryState(state, error);
}

bool PeerSession::regenerateDeviceIdentity(QString* error) {
    if (secure_) {
        if (error) {
            *error = "Disconnect before regenerating the device identity";
        }
        return false;
    }
    return identity_.regenerate(error);
}

bool PeerSession::sendSafetyConfirmation(bool verified, QString* error) {
    if (!secure_) {
        if (error) {
            *error = "The encrypted session is not established yet";
        }
        return false;
    }
    QJsonObject object;
    object.insert("action", "safety_confirmation");
    object.insert("verified", verified);
    return sendControl(object, error);
}

