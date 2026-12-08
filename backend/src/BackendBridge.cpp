#include "BackendBridge.hpp"
#include "generated/IpcContracts.hpp"
#include "NativeTorControl.hpp"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QTimer>
#include <algorithm>
#include <argon2.h>
#include <cstdint>
#include <iostream>
#include <openssl/crypto.h>
#include <oqs/oqs.h>

#ifndef OQS_KEM_alg_ml_kem_768
#define OQS_KEM_alg_ml_kem_768 OQS_KEM_alg_kyber_768
#endif

namespace {
QByteArray decodeBase64UrlExact(const QString& value, int expectedSize, bool* ok) {
    const QByteArray encoded = value.toLatin1();
    QByteArray decoded = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    const bool valid = decoded.size() == expectedSize && decoded.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == encoded;
    if (!valid && !decoded.isEmpty()) OPENSSL_cleanse(decoded.data(), static_cast<size_t>(decoded.size()));
    if (ok) *ok = valid;
    return valid ? decoded : QByteArray();
}

QString encodeBase64Url(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QByteArray decodeBase64UrlBounded(const QString& value, int maximumSize, bool* ok) {
    const QByteArray encoded = value.toLatin1();
    QByteArray decoded = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    const bool valid = !decoded.isNull() && decoded.size() <= maximumSize && decoded.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == encoded;
    if (!valid && !decoded.isEmpty()) OPENSSL_cleanse(decoded.data(), static_cast<size_t>(decoded.size()));
    if (ok) *ok = valid;
    return valid ? decoded : QByteArray();
}

QString vaultStoragePath() {
    const QDir root(QDir::currentPath());
    const QString directoryPath = root.filePath(QStringLiteral("vault"));
    QDir().mkpath(directoryPath);
    QFile::setPermissions(directoryPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    const QString destination = QDir(directoryPath).filePath(QStringLiteral("secure-key-vault.v1.json"));
    const QString source = root.filePath(QStringLiteral("secure-key-vault.v1.json"));
    if (!QFileInfo::exists(destination) && QFileInfo::exists(source)) QFile::rename(source, destination);
    const QString destinationMaster = destination + QStringLiteral(".master");
    const QString sourceMaster = source + QStringLiteral(".master");
    if (!QFileInfo::exists(destinationMaster) && QFileInfo::exists(sourceMaster)) QFile::rename(sourceMaster, destinationMaster);
    return QFileInfo(destination).absoluteFilePath();
}
}

BackendBridge::BackendBridge(QObject* parent)
    : QObject(parent), config_(AppConfig::load()), vault_(vaultStoragePath()), session_(&vault_, this) {
    vault_.initialize(&vaultInitializationError_);
    connect(&session_, &PeerSession::statusChanged, this, [this](const QString& status) {
        status_ = status;
        emitEvent("status", {{"status", status}});
    });
    connect(&session_, &PeerSession::logMessage, this, [this](const QString& message) {
        emitEvent("log", {{"message", message}});
    });
    connect(&session_, &PeerSession::localConnectionCodeReady, this, [this](const QString& code, bool answer) {
        emitEvent("connectionCode", {{"code", code}, {"kind", answer ? "answer" : "offer"}});
    });
    connect(&session_, &PeerSession::secureEstablished, this, [this](const QString& safetyCode, const QString& binding) {
        localSafetyVerified_ = false;
        peerSafetyVerified_ = false;
        safetyCode_ = safetyCode;
        sessionBinding_ = binding;
        emitEvent("secureEstablished", {{"safetyCode", safetyCode}, {"sessionBinding", binding}, {"localVerified", false}, {"peerVerified", false}});
    });
    connect(&session_, &PeerSession::peerIdentityReceived, this, [this](const QString& displayName) {
        peerName_ = displayName.trimmed();
        emitEvent("peerIdentity", {{"displayName", peerName_}});
    });
    connect(&session_, &PeerSession::peerDeviceIdentityChanged, this, [this](const QString& fingerprint, bool signatureValid, bool trusted, bool changed, const QString& algorithm) {
        emitEvent("peerDeviceIdentity", {{"fingerprint", fingerprint}, {"signatureValid", signatureValid}, {"trusted", trusted}, {"changed", changed}, {"algorithm", algorithm}});
    });
    connect(&session_, &PeerSession::peerSafetyVerificationChanged, this, [this](bool verified) {
        peerSafetyVerified_ = verified;
        emitEvent("peerSafetyVerification", verificationObject());
        if (localSafetyVerified_ && peerSafetyVerified_) {
            emitEvent("mediaKeyEpoch", {{"epoch", QString::number(session_.mediaEpoch())}, {"suite", "GPQ-Media/2"}});
        }
    });
    connect(&session_, &PeerSession::chatEventReceived, this, [this](const QJsonObject& event) {
        if (localSafetyVerified_ && peerSafetyVerified_) {
            QJsonObject protectedEvent;
            QString error;
            if (!protectIncomingCollaborationEvent(event, &protectedEvent, &error)) {
                reportProtocolError(error.isEmpty() ? "An incoming collaboration event could not be moved into the native vault" : error);
                return;
            }
            emitEvent("chatEvent", protectedEvent);
        }
    });
    connect(&session_, &PeerSession::mediaSignalReceived, this, [this](const QJsonObject& signal) {
        if (localSafetyVerified_ && peerSafetyVerified_) {
            emitEvent("mediaSignal", signal);
        }
    });
    connect(&session_, &PeerSession::onionMediaChunkReceived, this, [this](const QJsonObject& metadata, const QByteArray& data) {
        if (localSafetyVerified_ && peerSafetyVerified_) {
            QJsonObject payload = metadata;
            payload.insert("dataBase64", QString::fromLatin1(data.toBase64()));
            emitEvent("onionMediaChunk", payload);
        }
    });
    connect(&session_, &PeerSession::disconnected, this, [this] {
        resetVerification();
        status_ = "Not connected";
        emitEvent("disconnected");
    });
    connect(&session_, &PeerSession::incomingFileOffered, this, [this](const QJsonObject& offer) {
        const QString transferId = offer.value("transferId").toString();
        if (!localSafetyVerified_ || !peerSafetyVerified_) {
            session_.rejectIncoming(transferId);
            return;
        }
        emitEvent("incomingFile", offer);
    });
    connect(&session_, &PeerSession::transferProgress, this, [this](const QString& transferId, const QString& fileName, qint64 completed, qint64 total, bool sending, const QString& kind, qint64 wireBytes) {
        emitEvent("transferProgress", {{"transferId", transferId}, {"fileName", fileName}, {"completed", QString::number(completed)}, {"total", QString::number(total)}, {"sending", sending}, {"kind", kind}, {"wireBytes", QString::number(wireBytes)}});
    });
    connect(&session_, &PeerSession::transferStateChanged, this, [this](const QString& transferId, const QString& fileName, bool sending, bool paused, const QString& detail) {
        emitEvent("transferState", {{"transferId", transferId}, {"fileName", fileName}, {"sending", sending}, {"paused", paused}, {"detail", detail}});
    });
    connect(&session_, &PeerSession::transferFinished, this, [this](const QString& transferId, const QString& fileName, const QString& path, bool sending, bool verified, const QString& detail, const QString& kind, const QString& mime, int width, int height) {
        emitEvent("transferFinished", {{"transferId", transferId}, {"fileName", fileName}, {"path", path}, {"sending", sending}, {"verified", verified}, {"detail", detail}, {"kind", kind}, {"mime", mime}, {"width", width}, {"height", height}});
    });
    connect(&session_, &PeerSession::localLinkOffered, this, [this](const QJsonObject& offer) {
        if (!localSafetyVerified_ || !peerSafetyVerified_) {
            session_.rejectLocalLink(offer.value("shareId").toString());
            return;
        }
        emitEvent("localLinkOffered", offer);
    });
    connect(&session_, &PeerSession::localLinkStateChanged, this, [this](const QJsonObject& state) {
        emitEvent("localLinkState", state);
    });
    connect(&session_, &PeerSession::localLinkRemoved, this, [this](const QString& shareId, const QString& detail) {
        emitEvent("localLinkRemoved", {{"shareId", shareId}, {"detail", detail}});
    });
    connect(&session_, &PeerSession::localLinkAudit, this, [this](const QJsonObject& event) {
        emitEvent("localLinkAudit", event);
    });
    connect(&session_, &PeerSession::localLinkPresenceRequired, this, [this](const QJsonObject& request) {
        if (!localSafetyVerified_ || !peerSafetyVerified_) {
            session_.approveLocalLinkConnection(request.value("shareId").toString(), request.value("streamId").toString(), false);
            return;
        }
        emitEvent("localLinkPresenceRequired", request);
    });
    connect(&session_, &PeerSession::keyRotationProposalReceived, this, [this](const QString& proposalId, int hours) {
        emitEvent("keyRotationProposal", {{"proposalId", proposalId}, {"hours", hours}});
    });
    connect(&session_, &PeerSession::keyRotationStateChanged, this, [this](const QJsonObject& state) {
        emitEvent("keyRotationState", state);
        if (localSafetyVerified_ && peerSafetyVerified_) {
            emitEvent("mediaKeyEpoch", {{"epoch", QString::number(session_.mediaEpoch())}, {"suite", "GPQ-Media/2"}});
        }
    });
    connect(&session_, &PeerSession::diagnosticsUpdated, this, [this](const QJsonObject& diagnostics) {
        emitEvent("diagnostics", diagnostics);
    });
}

void BackendBridge::announceReady() {
    emitEvent("ready", stateObject());
    if (!vaultInitializationError_.isEmpty()) emitEvent("secureVaultUnavailable", {{"message", vaultInitializationError_.left(240)}});
}


void BackendBridge::reportProtocolError(const QString& message) {
    emitEvent("protocolError", {{"message", message.left(240)}});
}

void BackendBridge::processLine(const QByteArray& line) {
    if (line.size() > 4 * 1024 * 1024) {
        reportProtocolError("The desktop shell request exceeded the 4 MiB safety limit");
        return;
    }
    if (line.trimmed().isEmpty()) {
        return;
    }
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        emitEvent("protocolError", {{"message", "The desktop shell sent malformed JSON"}});
        return;
    }
    const QJsonObject object = document.object();
    const QString id = object.value("id").toString();
    const QString command = object.value("command").toString();
    if (id.isEmpty() || command.isEmpty()) {
        emitEvent("protocolError", {{"message", "A bridge request was missing its id or command"}});
        return;
    }
    processCommand(id, command, object.value("payload").toObject());
}

bool BackendBridge::requireVerified(const QString& id, const QString& action) {
    if (session_.isSecure() && localSafetyVerified_ && peerSafetyVerified_) {
        return true;
    }
    respond(id, false, {}, "Both people must confirm the safety code before " + action);
    return false;
}

bool BackendBridge::prepareCollaborationEventForWire(const QJsonObject& rendererEvent, QJsonObject* wireEvent, QString* error) {
    if (!wireEvent) {
        if (error) *error = "The collaboration event output is unavailable";
        return false;
    }
    *wireEvent = rendererEvent;
    if (rendererEvent.value("kind").toString() != "group_intro") return true;
    const QString contentHandle = rendererEvent.value("mailboxSecret").toString();
    const QString routingHandle = rendererEvent.value("mailboxRoutingSecret").toString();
    const QString bootstrapKemHandle = rendererEvent.value("bootstrapKemPrivateKey").toString();
    const QJsonObject secrets = vault_.exportGroupIntroduction(contentHandle, routingHandle, bootstrapKemHandle, error);
    if (secrets.isEmpty()) return false;
    wireEvent->insert("mailboxSecret", secrets.value("mailboxSecret"));
    wireEvent->insert("mailboxRoutingSecret", secrets.value("mailboxRoutingSecret"));
    wireEvent->insert("bootstrapKemPrivateKey", secrets.value("bootstrapKemPrivateKey"));
    return true;
}

bool BackendBridge::protectIncomingCollaborationEvent(const QJsonObject& wireEvent, QJsonObject* rendererEvent, QString* error) {
    if (!rendererEvent) {
        if (error) *error = "The collaboration event output is unavailable";
        return false;
    }
    *rendererEvent = wireEvent;
    rendererEvent->remove("receivedAt");
    const QString kind = wireEvent.value("kind").toString();
    if (kind == "contact_route_proposal") rendererEvent->remove("accepted");
    if (kind == "delete_message") rendererEvent->remove("transferId");
    if (kind == "history_snapshot") rendererEvent->insert("snapshotVersion", 2);
    if (kind != "group_intro") return true;
    bool contentValid = false;
    bool routingValid = false;
    QByteArray content = decodeBase64UrlExact(wireEvent.value("mailboxSecret").toString(), 32, &contentValid);
    QByteArray routing = decodeBase64UrlExact(wireEvent.value("mailboxRoutingSecret").toString(), 32, &routingValid);
    const QString encodedKem = wireEvent.value("bootstrapKemPrivateKey").toString();
    bool kemValid = encodedKem.isEmpty();
    QByteArray bootstrapKem;
    if (!encodedKem.isEmpty()) bootstrapKem = decodeBase64UrlExact(encodedKem, 2400, &kemValid);
    if (!contentValid || !routingValid || !kemValid) {
        for (QByteArray* value : {&content, &routing, &bootstrapKem}) if (!value->isEmpty()) OPENSSL_cleanse(value->data(), static_cast<size_t>(value->size()));
        if (error) *error = "The incoming group introduction contains malformed native secrets";
        return false;
    }
    const QString groupId = wireEvent.value("groupId").toString().toLower().left(36);
    const QString nonce = QString::number(QDateTime::currentMSecsSinceEpoch());
    const QString contentHandle = vault_.migrateLegacy("group-content", content, true, 0, 0, ("group-intro:" + groupId + ":content:" + nonce).left(96), error);
    if (!content.isEmpty()) OPENSSL_cleanse(content.data(), static_cast<size_t>(content.size()));
    if (contentHandle.isEmpty()) {
        if (!routing.isEmpty()) OPENSSL_cleanse(routing.data(), static_cast<size_t>(routing.size()));
        if (!bootstrapKem.isEmpty()) OPENSSL_cleanse(bootstrapKem.data(), static_cast<size_t>(bootstrapKem.size()));
        return false;
    }
    const QString routingHandle = vault_.migrateLegacy("group-routing", routing, true, 0, 0, ("group-intro:" + groupId + ":routing:" + nonce).left(96), error);
    if (!routing.isEmpty()) OPENSSL_cleanse(routing.data(), static_cast<size_t>(routing.size()));
    if (routingHandle.isEmpty()) {
        vault_.destroy(contentHandle, nullptr);
        if (!bootstrapKem.isEmpty()) OPENSSL_cleanse(bootstrapKem.data(), static_cast<size_t>(bootstrapKem.size()));
        return false;
    }
    QString bootstrapKemHandle;
    if (!encodedKem.isEmpty()) {
        bootstrapKemHandle = vault_.migrateLegacy("kem-private", bootstrapKem, true, 0, 0, ("group-intro:" + groupId + ":bootstrap:" + nonce).left(96), error);
        if (!bootstrapKem.isEmpty()) OPENSSL_cleanse(bootstrapKem.data(), static_cast<size_t>(bootstrapKem.size()));
        if (bootstrapKemHandle.isEmpty()) {
            vault_.destroy(contentHandle, nullptr);
            vault_.destroy(routingHandle, nullptr);
            return false;
        }
    }
    rendererEvent->insert("mailboxSecret", contentHandle);
    rendererEvent->insert("mailboxRoutingSecret", routingHandle);
    rendererEvent->insert("bootstrapKemPrivateKey", bootstrapKemHandle);
    return true;
}

void BackendBridge::processCommand(const QString& id, const QString& requestedCommand, const QJsonObject& payload) {
    const auto parsedCommand = gpq::ipc::parseNativeCommand(QStringView{requestedCommand});
    if (!parsedCommand.has_value()) {
        respond(id, false, {}, "Unknown backend command: " + requestedCommand);
        return;
    }
    const QString command = gpq::ipc::dispatchNativeCommand(*parsedCommand, [](auto tag) {
        return gpq::ipc::nativeCommandName(decltype(tag)::value);
    });
    if (command.startsWith("secureVault")) {
        if (command == "secureVaultDestroyAll") {
            const std::size_t destroyed = vault_.destroyAll();
            respond(id, true, {{"destroyed", static_cast<int>(destroyed)}});
            emitEvent("secureVaultDestroyed", {{"destroyed", static_cast<int>(destroyed)}});
            return;
        }
        if (command == "secureVaultLock") {
            const std::size_t destroyed = vault_.lock();
            respond(id, true, {{"destroyedHandles", static_cast<int>(destroyed)}, {"locked", true}});
            emitEvent("secureVaultLocked", {{"destroyedHandles", static_cast<int>(destroyed)}});
            return;
        }
        QString initializationError;
        if (!vault_.initialize(&initializationError)) {
            respond(id, false, {}, initializationError.isEmpty() ? "The native secure-key vault is unavailable" : initializationError);
            return;
        }
        const auto parseLifetime = [&payload](qint64* expiresAt, std::uint64_t* maxUses) {
            const qint64 now = QDateTime::currentMSecsSinceEpoch();
            const qint64 requestedExpiry = payload.value("expiresAt").toVariant().toLongLong();
            const qulonglong requestedUses = payload.value("maxUses").toVariant().toULongLong();
            *expiresAt = requestedExpiry <= 0 ? 0 : std::clamp<qint64>(requestedExpiry, now + 1000, now + 10LL * 365LL * 24LL * 60LL * 60LL * 1000LL);
            *maxUses = std::min<std::uint64_t>(requestedUses, 1000000000ULL);
        };
        if (command == "secureVaultStatus") {
            respond(id, true, { {"vault", vault_.status()} });
            return;
        }
        if (command == "secureVaultContains") {
            respond(id, true, {{"exists", vault_.contains(payload.value("handle").toString())}});
            return;
        }
        if (command == "secureVaultFind") {
            const QString handle = vault_.findHandle(payload.value("purpose").toString().trimmed().toLower(), payload.value("label").toString().left(128));
            respond(id, true, {{"handle", handle}, {"found", !handle.isEmpty()}});
            return;
        }
        if (command == "secureVaultGenerate") {
            qint64 expiresAt = 0;
            std::uint64_t maxUses = 0;
            parseLifetime(&expiresAt, &maxUses);
            QString error;
            const QString handle = vault_.generate(payload.value("purpose").toString().trimmed().toLower(), std::clamp(payload.value("bytes").toInt(32), 16, 65536), payload.value("persistent").toBool(true), expiresAt, maxUses, payload.value("label").toString().left(128), &error);
            if (handle.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"handle", handle}});
            return;
        }
        if (command == "secureVaultMigrateLegacy") {
            bool valid = false;
            QByteArray secret = decodeBase64UrlBounded(payload.value("secret").toString(), 65536, &valid);
            if (!valid || secret.size() < 16) {
                if (!secret.isEmpty()) OPENSSL_cleanse(secret.data(), static_cast<size_t>(secret.size()));
                respond(id, false, {}, "The legacy secret is invalid");
                return;
            }
            qint64 expiresAt = 0;
            std::uint64_t maxUses = 0;
            parseLifetime(&expiresAt, &maxUses);
            QString error;
            const QString handle = vault_.migrateLegacy(payload.value("purpose").toString().trimmed().toLower(), secret, payload.value("persistent").toBool(true), expiresAt, maxUses, payload.value("label").toString().left(128), &error);
            if (handle.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"handle", handle}, {"migrated", true}});
            return;
        }
        if (command == "secureVaultDerive") {
            bool contextValid = false;
            QByteArray context = decodeBase64UrlBounded(payload.value("context").toString(), 16384, &contextValid);
            if (!contextValid) {
                respond(id, false, {}, "The vault derivation context is invalid");
                return;
            }
            qint64 expiresAt = 0;
            std::uint64_t maxUses = 0;
            parseLifetime(&expiresAt, &maxUses);
            QString error;
            const QString handle = vault_.derive(payload.value("handle").toString(), payload.value("purpose").toString().trimmed().toLower(), context, std::clamp(payload.value("bytes").toInt(32), 16, 65536), payload.value("persistent").toBool(false), expiresAt, maxUses, payload.value("label").toString().left(128), &error);
            OPENSSL_cleanse(context.data(), static_cast<size_t>(context.size()));
            if (handle.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"handle", handle}});
            return;
        }
        if (command == "secureVaultSeal") {
            bool plaintextValid = false;
            bool aadValid = false;
            QByteArray plaintext = decodeBase64UrlBounded(payload.value("plaintext").toString(), 32 * 1024 * 1024, &plaintextValid);
            QByteArray aad = decodeBase64UrlBounded(payload.value("aad").toString(), 64 * 1024, &aadValid);
            if (!plaintextValid || !aadValid) {
                if (!plaintext.isEmpty()) OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
                if (!aad.isEmpty()) OPENSSL_cleanse(aad.data(), static_cast<size_t>(aad.size()));
                respond(id, false, {}, "The vault encryption input is invalid");
                return;
            }
            QString error;
            const QJsonObject result = vault_.seal(payload.value("handle").toString(), plaintext, aad, &error);
            OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
            OPENSSL_cleanse(aad.data(), static_cast<size_t>(aad.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultWrap") {
            bool wrappingKeyValid = false;
            bool aadValid = false;
            QByteArray wrappingKey = decodeBase64UrlExact(payload.value("wrappingKey").toString(), 32, &wrappingKeyValid);
            QByteArray aad = decodeBase64UrlBounded(payload.value("aad").toString(), 64 * 1024, &aadValid);
            if (!wrappingKeyValid || !aadValid) {
                if (!wrappingKey.isEmpty()) OPENSSL_cleanse(wrappingKey.data(), static_cast<size_t>(wrappingKey.size()));
                if (!aad.isEmpty()) OPENSSL_cleanse(aad.data(), static_cast<size_t>(aad.size()));
                respond(id, false, {}, "The secure wrapping input is invalid");
                return;
            }
            QString error;
            const QJsonObject result = vault_.wrap(payload.value("handle").toString(), wrappingKey, aad, &error);
            OPENSSL_cleanse(wrappingKey.data(), static_cast<size_t>(wrappingKey.size()));
            OPENSSL_cleanse(aad.data(), static_cast<size_t>(aad.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultImportWrapped") {
            bool wrappingKeyValid = false;
            bool nonceValid = false;
            bool ciphertextValid = false;
            bool tagValid = false;
            bool aadValid = false;
            QByteArray wrappingKey = decodeBase64UrlExact(payload.value("wrappingKey").toString(), 32, &wrappingKeyValid);
            QByteArray nonce = decodeBase64UrlExact(payload.value("nonce").toString(), 12, &nonceValid);
            QByteArray ciphertext = decodeBase64UrlBounded(payload.value("ciphertext").toString(), 65536, &ciphertextValid);
            QByteArray tag = decodeBase64UrlExact(payload.value("tag").toString(), 16, &tagValid);
            QByteArray aad = decodeBase64UrlBounded(payload.value("aad").toString(), 64 * 1024, &aadValid);
            if (!wrappingKeyValid || !nonceValid || !ciphertextValid || ciphertext.isEmpty() || !tagValid || !aadValid) {
                for (QByteArray* value : {&wrappingKey, &nonce, &ciphertext, &tag, &aad}) if (!value->isEmpty()) OPENSSL_cleanse(value->data(), static_cast<size_t>(value->size()));
                respond(id, false, {}, "The wrapped secure-key package is invalid");
                return;
            }
            qint64 expiresAt = 0;
            std::uint64_t maxUses = 0;
            parseLifetime(&expiresAt, &maxUses);
            QString error;
            const QString handle = vault_.importWrapped(payload.value("purpose").toString().trimmed().toLower(), wrappingKey, nonce, ciphertext, tag, aad, payload.value("persistent").toBool(true), expiresAt, maxUses, payload.value("label").toString().left(128), &error);
            for (QByteArray* value : {&wrappingKey, &nonce, &ciphertext, &tag, &aad}) if (!value->isEmpty()) OPENSSL_cleanse(value->data(), static_cast<size_t>(value->size()));
            if (handle.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"handle", handle}, {"imported", true}});
            return;
        }
        if (command == "secureVaultOpen") {
            bool nonceValid = false;
            bool ciphertextValid = false;
            bool tagValid = false;
            bool aadValid = false;
            QByteArray nonce = decodeBase64UrlBounded(payload.value("nonce").toString(), 12, &nonceValid);
            QByteArray ciphertext = decodeBase64UrlBounded(payload.value("ciphertext").toString(), 32 * 1024 * 1024, &ciphertextValid);
            QByteArray tag = decodeBase64UrlBounded(payload.value("tag").toString(), 16, &tagValid);
            QByteArray aad = decodeBase64UrlBounded(payload.value("aad").toString(), 64 * 1024, &aadValid);
            if (!nonceValid || nonce.size() != 12 || !ciphertextValid || !tagValid || tag.size() != 16 || !aadValid) {
                for (QByteArray* value : {&nonce, &ciphertext, &tag, &aad}) if (!value->isEmpty()) OPENSSL_cleanse(value->data(), static_cast<size_t>(value->size()));
                respond(id, false, {}, "The vault ciphertext is invalid");
                return;
            }
            QString error;
            QByteArray plaintext = vault_.open(payload.value("handle").toString(), nonce, ciphertext, tag, aad, &error);
            for (QByteArray* value : {&nonce, &ciphertext, &tag, &aad}) if (!value->isEmpty()) OPENSSL_cleanse(value->data(), static_cast<size_t>(value->size()));
            if (plaintext.isNull()) {
                respond(id, false, {}, error);
            } else {
                const QString encoded = encodeBase64Url(plaintext);
                OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
                respond(id, true, {{"plaintext", encoded}});
            }
            return;
        }
        if (command == "secureVaultHmac" || command == "secureVaultDigest") {
            bool messageValid = false;
            QByteArray message = decodeBase64UrlBounded(payload.value(command == "secureVaultHmac" ? "message" : "domain").toString(), command == "secureVaultHmac" ? 32 * 1024 * 1024 : 4096, &messageValid);
            if (!messageValid) {
                respond(id, false, {}, "The vault hashing input is invalid");
                return;
            }
            QString error;
            QByteArray digest = command == "secureVaultHmac" ? vault_.hmacSha256(payload.value("handle").toString(), message, &error) : vault_.publicDigest(payload.value("handle").toString(), message, &error);
            OPENSSL_cleanse(message.data(), static_cast<size_t>(message.size()));
            if (digest.isEmpty()) respond(id, false, {}, error); else {
                const QString encoded = encodeBase64Url(digest);
                OPENSSL_cleanse(digest.data(), static_cast<size_t>(digest.size()));
                respond(id, true, {{"digest", encoded}});
            }
            return;
        }
        if (command == "secureVaultNostrPublicKey") {
            QString error;
            const QJsonObject result = vault_.nostrPublicKey(payload.value("handle").toString(), &error);
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultNostrSign") {
            bool digestValid = false;
            QByteArray digest = decodeBase64UrlExact(payload.value("eventDigest").toString(), 32, &digestValid);
            if (!digestValid) { respond(id, false, {}, "The Nostr event digest is invalid"); return; }
            QString error;
            const QJsonObject result = vault_.nostrSign(payload.value("handle").toString(), digest, &error);
            OPENSSL_cleanse(digest.data(), static_cast<size_t>(digest.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultDeriveNostrSigner") {
            bool contextValid = false;
            QByteArray context = decodeBase64UrlBounded(payload.value("context").toString(), 4096, &contextValid);
            if (!contextValid || context.isEmpty()) { respond(id, false, {}, "The Nostr signer derivation context is invalid"); return; }
            qint64 expiresAt = 0;
            std::uint64_t ignoredUses = 0;
            parseLifetime(&expiresAt, &ignoredUses);
            QString error;
            const QJsonObject result = vault_.deriveNostrSigner(payload.value("parentHandle").toString(), context, payload.value("persistent").toBool(true), expiresAt, payload.value("label").toString().left(96), &error);
            OPENSSL_cleanse(context.data(), static_cast<size_t>(context.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultNip44Encrypt") {
            bool plaintextValid = false;
            QByteArray plaintext = decodeBase64UrlBounded(payload.value("plaintext").toString(), 4 * 1024 * 1024, &plaintextValid);
            if (!plaintextValid || plaintext.isEmpty()) { respond(id, false, {}, "The NIP-44 plaintext is invalid"); return; }
            QString error;
            const QJsonObject result = vault_.nip44Encrypt(payload.value("handle").toString(), payload.value("recipientPublicKey").toString(), plaintext, &error);
            OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultNip44Decrypt") {
            QByteArray encrypted = payload.value("payload").toString().toLatin1();
            QString error;
            QByteArray plaintext = vault_.nip44Decrypt(payload.value("handle").toString(), payload.value("senderPublicKey").toString(), encrypted, &error);
            OPENSSL_cleanse(encrypted.data(), static_cast<size_t>(encrypted.size()));
            if (plaintext.isNull() || !error.isEmpty()) respond(id, false, {}, error); else {
                const QString encoded = encodeBase64Url(plaintext);
                OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
                respond(id, true, {{"plaintext", encoded}});
            }
            return;
        }
        if (command == "secureVaultDhtPublicKey") {
            bool saltValid = false;
            QByteArray salt = decodeBase64UrlBounded(payload.value("salt").toString(), 64, &saltValid);
            if (!saltValid) { respond(id, false, {}, "The BEP44 salt is invalid"); return; }
            QString error;
            const QJsonObject result = vault_.dhtPublicKey(payload.value("handle").toString(), salt, &error);
            OPENSSL_cleanse(salt.data(), static_cast<size_t>(salt.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultDhtSign") {
            bool valueValid = false;
            bool saltValid = false;
            QByteArray value = decodeBase64UrlBounded(payload.value("mutableRecord").toString(), 1000, &valueValid);
            QByteArray salt = decodeBase64UrlBounded(payload.value("salt").toString(), 64, &saltValid);
            if (!valueValid || value.isEmpty() || !saltValid) {
                for (QByteArray* item : {&value, &salt}) if (!item->isEmpty()) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
                respond(id, false, {}, "The BEP44 mutable record is invalid");
                return;
            }
            QString error;
            const QJsonObject result = vault_.dhtSign(payload.value("handle").toString(), value, payload.value("sequence").toVariant().toULongLong(), salt, &error);
            for (QByteArray* item : {&value, &salt}) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultDeriveGroupTransport") {
            bool contextValid = false;
            QByteArray context = decodeBase64UrlBounded(payload.value("context").toString(), 4096, &contextValid);
            if (!contextValid || context.isEmpty()) { respond(id, false, {}, "The group transport context is invalid"); return; }
            qint64 expiresAt = 0;
            std::uint64_t ignoredUses = 0;
            parseLifetime(&expiresAt, &ignoredUses);
            QString error;
            const QJsonObject result = vault_.deriveGroupTransport(payload.value("contentParentHandle").toString(), payload.value("routingParentHandle").toString(), context, payload.value("persistent").toBool(true), expiresAt, payload.value("label").toString().left(96), &error);
            OPENSSL_cleanse(context.data(), static_cast<size_t>(context.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultSealGroupPayload") {
            bool plaintextValid = false;
            QByteArray plaintext = decodeBase64UrlBounded(payload.value("plaintext").toString(), 3 * 1024 * 1024, &plaintextValid);
            if (!plaintextValid) { respond(id, false, {}, "The group plaintext is invalid"); return; }
            QString error;
            const QJsonObject result = vault_.sealGroupPayload(payload.value("handle").toString(), plaintext, payload.value("metadata").toObject(), &error);
            OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultOpenGroupPayload") {
            bool nonceValid = false;
            bool ciphertextValid = false;
            bool tagValid = false;
            QByteArray nonce = decodeBase64UrlExact(payload.value("nonce").toString(), 12, &nonceValid);
            QByteArray ciphertext = decodeBase64UrlBounded(payload.value("ciphertext").toString(), 3 * 1024 * 1024, &ciphertextValid);
            QByteArray tag = decodeBase64UrlExact(payload.value("tag").toString(), 16, &tagValid);
            if (!nonceValid || !ciphertextValid || !tagValid) {
                for (QByteArray* item : {&nonce, &ciphertext, &tag}) if (!item->isEmpty()) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
                respond(id, false, {}, "The encrypted group payload is invalid");
                return;
            }
            QString error;
            QByteArray plaintext = vault_.openGroupPayload(payload.value("handle").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), &error);
            for (QByteArray* item : {&nonce, &ciphertext, &tag}) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
            if (plaintext.isNull()) respond(id, false, {}, error); else {
                const QString encoded = encodeBase64Url(plaintext);
                OPENSSL_cleanse(plaintext.data(), static_cast<size_t>(plaintext.size()));
                respond(id, true, {{"plaintext", encoded}});
            }
            return;
        }
        if (command == "secureVaultSealHandleForGroup") {
            QString error;
            const QJsonObject result = vault_.sealHandleForGroup(payload.value("groupHandle").toString(), payload.value("secretHandle").toString(), payload.value("metadata").toObject(), &error);
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultOpenHandleFromGroup") {
            bool nonceValid = false;
            bool ciphertextValid = false;
            bool tagValid = false;
            QByteArray nonce = decodeBase64UrlExact(payload.value("nonce").toString(), 12, &nonceValid);
            QByteArray ciphertext = decodeBase64UrlBounded(payload.value("ciphertext").toString(), 32768, &ciphertextValid);
            QByteArray tag = decodeBase64UrlExact(payload.value("tag").toString(), 16, &tagValid);
            if (!nonceValid || !ciphertextValid || ciphertext.isEmpty() || !tagValid) {
                for (QByteArray* item : {&nonce, &ciphertext, &tag}) if (!item->isEmpty()) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
                respond(id, false, {}, "The wrapped group handle is invalid");
                return;
            }
            qint64 expiresAt = 0;
            std::uint64_t ignoredUses = 0;
            parseLifetime(&expiresAt, &ignoredUses);
            QString error;
            const QString handle = vault_.openHandleFromGroup(payload.value("groupHandle").toString(), payload.value("purpose").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), payload.value("persistent").toBool(true), expiresAt, payload.value("label").toString().left(96), &error);
            for (QByteArray* item : {&nonce, &ciphertext, &tag}) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
            if (handle.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"handle", handle}});
            return;
        }
        if (command == "secureVaultWrapHandleForRecovery") {
            QString error;
            QJsonObject wrapped = vault_.wrapHandleForRecovery(payload.value("recoveryHandle").toString(), payload.value("secretHandle").toString(), payload.value("metadata").toObject(), &error);
            const QString purpose = wrapped.take("purpose").toString();
            if (wrapped.isEmpty() || purpose.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"purpose", purpose}, {"wrapped", wrapped}});
            return;
        }
        if (command == "secureVaultOpenHandleFromRecovery") {
            const QJsonObject wrapped = payload.value("wrapped").toObject();
            bool nonceValid = false;
            bool ciphertextValid = false;
            bool tagValid = false;
            QByteArray nonce = decodeBase64UrlExact(wrapped.value("nonce").toString(), 12, &nonceValid);
            QByteArray ciphertext = decodeBase64UrlBounded(wrapped.value("ciphertext").toString(), 65536, &ciphertextValid);
            QByteArray tag = decodeBase64UrlExact(wrapped.value("tag").toString(), 16, &tagValid);
            if (wrapped.value("version").toInt() != 1 || wrapped.value("suite").toString() != "AES-256-GCM" || !nonceValid || !ciphertextValid || ciphertext.isEmpty() || !tagValid) {
                for (QByteArray* item : {&nonce, &ciphertext, &tag}) if (!item->isEmpty()) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
                respond(id, false, {}, "The wrapped recovery handle is malformed");
                return;
            }
            qint64 expiresAt = 0;
            std::uint64_t ignoredUses = 0;
            parseLifetime(&expiresAt, &ignoredUses);
            QString error;
            const QString handle = vault_.openHandleFromRecovery(payload.value("recoveryHandle").toString(), payload.value("purpose").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), payload.value("persistent").toBool(true), expiresAt, payload.value("label").toString().left(96), &error);
            for (QByteArray* item : {&nonce, &ciphertext, &tag}) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
            if (handle.isEmpty()) respond(id, false, {}, error); else respond(id, true, {{"handle", handle}});
            return;
        }
        if (command == "secureVaultWrapRecoveryRecord") {
            bool recordValid = false;
            QByteArray record = decodeBase64UrlBounded(payload.value("record").toString(), 8 * 1024 * 1024, &recordValid);
            if (!recordValid || record.isEmpty()) { respond(id, false, {}, "The recovery record is invalid"); return; }
            QString error;
            const QJsonObject result = vault_.wrapRecoveryRecord(payload.value("handle").toString(), record, payload.value("metadata").toObject(), &error);
            OPENSSL_cleanse(record.data(), static_cast<size_t>(record.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultOpenRecoveryRecord") {
            bool nonceValid = false;
            bool ciphertextValid = false;
            bool tagValid = false;
            QByteArray nonce = decodeBase64UrlExact(payload.value("nonce").toString(), 12, &nonceValid);
            QByteArray ciphertext = decodeBase64UrlBounded(payload.value("ciphertext").toString(), 8 * 1024 * 1024, &ciphertextValid);
            QByteArray tag = decodeBase64UrlExact(payload.value("tag").toString(), 16, &tagValid);
            if (!nonceValid || !ciphertextValid || ciphertext.isEmpty() || !tagValid) {
                for (QByteArray* item : {&nonce, &ciphertext, &tag}) if (!item->isEmpty()) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
                respond(id, false, {}, "The wrapped recovery record is invalid");
                return;
            }
            QString error;
            QByteArray record = vault_.openRecoveryRecord(payload.value("handle").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), &error);
            for (QByteArray* item : {&nonce, &ciphertext, &tag}) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
            if (record.isNull()) respond(id, false, {}, error); else {
                const QString encoded = encodeBase64Url(record);
                OPENSSL_cleanse(record.data(), static_cast<size_t>(record.size()));
                respond(id, true, {{"record", encoded}});
            }
            return;
        }
        if (command == "secureVaultRotateGroupKey") {
            qint64 expiresAt = 0;
            std::uint64_t ignoredUses = 0;
            parseLifetime(&expiresAt, &ignoredUses);
            QString error;
            const QJsonObject result = vault_.rotateGroupKey(payload.value("oldHandle").toString(), payload.value("routingHandle").toString(), payload.value("memberSet").toArray(), payload.value("governanceEpoch").toVariant().toULongLong(), payload.value("persistent").toBool(true), expiresAt, payload.value("label").toString().left(96), &error);
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultOpenGroupKeyPackage") {
            qint64 expiresAt = 0;
            std::uint64_t ignoredUses = 0;
            parseLifetime(&expiresAt, &ignoredUses);
            bool aadValid = false;
            QByteArray aad = decodeBase64UrlBounded(payload.value("aad").toString(), 1024, &aadValid);
            if (!aadValid || aad.isEmpty()) {
                if (!aad.isEmpty()) OPENSSL_cleanse(aad.data(), static_cast<size_t>(aad.size()));
                respond(id, false, {}, "The group key-package AAD is invalid");
                return;
            }
            QString error;
            const QJsonObject result = vault_.openGroupKeyPackage(payload.value("recipientHandle").toString(), payload.value("package").toObject(), aad, payload.value("expectedKeyVersion").toVariant().toULongLong(), payload.value("persistent").toBool(true), expiresAt, payload.value("label").toString().left(96), &error);
            OPENSSL_cleanse(aad.data(), static_cast<size_t>(aad.size()));
            if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
            return;
        }
        if (command == "secureVaultCreateOnionService") {
            const QString host = payload.value("controlHost").toString();
            const quint16 controlPort = static_cast<quint16>(payload.value("controlPort").toInt());
            const QString cookiePath = payload.value("cookiePath").toString();
            const QString password = payload.value("password").toString();
            const quint16 virtualPort = static_cast<quint16>(payload.value("virtualPort").toInt());
            const quint16 localPort = static_cast<quint16>(payload.value("localPort").toInt());
            const QString localHost = payload.value("localHost").toString();
            const QString existingHandle = payload.value("handle").toString();
            QByteArray credential;
            QString error;
            QString keyArgument = "NEW:ED25519-V3";
            if (!existingHandle.isEmpty()) {
                credential = vault_.onionCredential(existingHandle, &error);
                if (credential.isEmpty()) { respond(id, false, {}, error); return; }
                keyArgument = QString::fromUtf8(credential);
            }
            QJsonObject result = NativeTorControl::createOnionService(host, controlPort, cookiePath, password, keyArgument, virtualPort, localHost, localPort, payload.value("timeoutMs").toInt(10000), &error);
            OPENSSL_cleanse(credential.data(), static_cast<size_t>(credential.size()));
            if (result.isEmpty()) { respond(id, false, {}, error); return; }
            QString handle = existingHandle;
            if (handle.isEmpty()) {
                QByteArray privateKey = result.take("privateKey").toString().toUtf8();
                handle = vault_.migrateLegacy("onion-credential", privateKey, true, 0, 0, QStringLiteral("managed-onion:%1").arg(result.value("serviceId").toString()).left(128), &error);
                OPENSSL_cleanse(privateKey.data(), static_cast<size_t>(privateKey.size()));
                if (handle.isEmpty()) { respond(id, false, {}, error); return; }
            } else {
                result.remove("privateKey");
            }
            result.insert("handle", handle);
            respond(id, true, result);
            return;
        }
        if (command == "secureVaultDestroy") {
            QString error;
            if (!vault_.destroy(payload.value("handle").toString(), &error)) respond(id, false, {}, error); else respond(id, true);
            return;
        }
        if (command == "secureVaultPurgeExpired") {
            respond(id, true, {{"purged", static_cast<int>(vault_.purgeExpired())}});
            return;
        }
        if (command == "secureVaultAntiRollbackGet") {
            QString error;
            const QJsonObject value = vault_.antiRollbackGet(payload.value("name").toString(), &error);
            if (value.isEmpty() && !error.isEmpty()) respond(id, false, {}, error); else respond(id, true, value);
            return;
        }
        if (command == "secureVaultAntiRollbackAdvance") {
            QString error;
            const bool advanced = vault_.antiRollbackAdvance(payload.value("name").toString(), payload.value("expectedSequence").toVariant().toULongLong(), payload.value("expectedCommitHash").toString(), payload.value("nextSequence").toVariant().toULongLong(), payload.value("nextCommitHash").toString(), &error);
            if (!advanced) respond(id, false, {}, error); else respond(id, true, {{"advanced", true}});
            return;
        }
        respond(id, false, {}, "Unknown secure vault command");
        return;
    }
    if (command == "deriveRecoveryKey") {
        QByteArray password = payload.value("password").toString().toUtf8();
        bool saltValid = false;
        QByteArray salt = decodeBase64UrlExact(payload.value("salt").toString(), 32, &saltValid);
        const int memoryKiB = payload.value("memoryKiB").toInt();
        const int iterations = payload.value("iterations").toInt();
        const int parallelism = payload.value("parallelism").toInt();
        if (password.size() < 12 || password.size() > 1024 || !saltValid || memoryKiB < 65536 || memoryKiB > 524288 || iterations < 2 || iterations > 10 || parallelism < 1 || parallelism > 8) {
            if (!password.isEmpty()) OPENSSL_cleanse(password.data(), static_cast<size_t>(password.size()));
            if (!salt.isEmpty()) OPENSSL_cleanse(salt.data(), static_cast<size_t>(salt.size()));
            respond(id, false, {}, "The Argon2id recovery parameters are invalid");
            return;
        }
        QByteArray output(32, '\0');
        const int result = argon2id_hash_raw(static_cast<uint32_t>(iterations), static_cast<uint32_t>(memoryKiB), static_cast<uint32_t>(parallelism), password.constData(), static_cast<size_t>(password.size()), salt.constData(), static_cast<size_t>(salt.size()), output.data(), static_cast<size_t>(output.size()));
        OPENSSL_cleanse(password.data(), static_cast<size_t>(password.size()));
        OPENSSL_cleanse(salt.data(), static_cast<size_t>(salt.size()));
        if (result != ARGON2_OK) {
            OPENSSL_cleanse(output.data(), static_cast<size_t>(output.size()));
            respond(id, false, {}, QString("Argon2id failed: %1").arg(QString::fromLatin1(argon2_error_message(result))));
            return;
        }
        QString vaultError;
        const qint64 expiresAt = QDateTime::currentMSecsSinceEpoch() + 10 * 60 * 1000;
        const QString handle = vault_.migrateLegacy("recovery-secret", output, false, expiresAt, 8, "argon2id-recovery-wrap", &vaultError);
        OPENSSL_cleanse(output.data(), static_cast<size_t>(output.size()));
        if (handle.isEmpty()) {
            respond(id, false, {}, vaultError.isEmpty() ? "The derived recovery key could not be moved into the native vault" : vaultError);
            return;
        }
        respond(id, true, {{"suite", "Argon2id-v19"}, {"handle", handle}, {"expiresAt", expiresAt}});
        return;
    }
    if (command == "exportRecoveryIdentityWrapped") {
        const QJsonObject state = session_.exportRecoveryIdentity();
        if (state.isEmpty()) {
            respond(id, false, {}, "The local ML-DSA identity is unavailable");
            return;
        }
        QByteArray clear = QJsonDocument(state).toJson(QJsonDocument::Compact);
        QString error;
        const QJsonObject wrapped = vault_.wrapRecoveryRecord(payload.value("recoveryHandle").toString(), clear, payload.value("metadata").toObject(), &error);
        OPENSSL_cleanse(clear.data(), static_cast<size_t>(clear.size()));
        if (wrapped.isEmpty()) {
            respond(id, false, {}, error.isEmpty() ? "The recovery identity could not be wrapped" : error);
            return;
        }
        respond(id, true, {{"identity", session_.deviceIdentityInfo()}, {"wrapped", wrapped}});
        return;
    }
    if (command == "validateRecoveryIdentityWrapped" || command == "restoreRecoveryIdentityWrapped") {
        const QJsonObject wrapped = payload.value("wrapped").toObject();
        bool nonceValid = false;
        bool ciphertextValid = false;
        bool tagValid = false;
        QByteArray nonce = decodeBase64UrlExact(wrapped.value("nonce").toString(), 12, &nonceValid);
        QByteArray ciphertext = decodeBase64UrlBounded(wrapped.value("ciphertext").toString(), 8 * 1024 * 1024, &ciphertextValid);
        QByteArray tag = decodeBase64UrlExact(wrapped.value("tag").toString(), 16, &tagValid);
        if (wrapped.value("version").toInt() != 1 || wrapped.value("suite").toString() != "AES-256-GCM" || !nonceValid || !ciphertextValid || ciphertext.isEmpty() || !tagValid) {
            for (QByteArray* item : {&nonce, &ciphertext, &tag}) if (!item->isEmpty()) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
            respond(id, false, {}, "The wrapped recovery identity is malformed");
            return;
        }
        QString error;
        QByteArray clear = vault_.openRecoveryRecord(payload.value("recoveryHandle").toString(), nonce, ciphertext, tag, payload.value("metadata").toObject(), &error);
        for (QByteArray* item : {&nonce, &ciphertext, &tag}) OPENSSL_cleanse(item->data(), static_cast<size_t>(item->size()));
        if (clear.isEmpty()) {
            respond(id, false, {}, error.isEmpty() ? "The recovery identity could not be opened" : error);
            return;
        }
        QJsonParseError parseError;
        const QJsonDocument document = QJsonDocument::fromJson(clear, &parseError);
        OPENSSL_cleanse(clear.data(), static_cast<size_t>(clear.size()));
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            respond(id, false, {}, "The decrypted recovery identity is not valid JSON");
            return;
        }
        const QJsonObject state = document.object();
        if (command == "validateRecoveryIdentityWrapped") {
            const QJsonObject identity = session_.validateRecoveryIdentity(state, &error);
            if (identity.isEmpty()) {
                respond(id, false, {}, error);
                return;
            }
            respond(id, true, {{"identity", identity}, {"valid", true}});
            return;
        }
        if (!session_.restoreRecoveryIdentity(state, &error)) {
            respond(id, false, {}, error);
            return;
        }
        resetVerification();
        respond(id, true, {{"identity", session_.deviceIdentityInfo()}, {"trustedPeers", session_.trustedPeers()}});
        emitEvent("identityRestored", {{"identity", session_.deviceIdentityInfo()}, {"trustedPeers", session_.trustedPeers()}});
        return;
    }
    if (command == "pqKemGenerateKeyPair") {
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (!kem) {
            respond(id, false, {}, "ML-KEM-768 is unavailable in this liboqs build");
            return;
        }
        QByteArray publicKey(static_cast<int>(kem->length_public_key), '\0');
        QByteArray privateKey(static_cast<int>(kem->length_secret_key), '\0');
        const bool generated = OQS_KEM_keypair(kem, reinterpret_cast<std::uint8_t*>(publicKey.data()), reinterpret_cast<std::uint8_t*>(privateKey.data())) == OQS_SUCCESS;
        if (!generated) {
            OPENSSL_cleanse(publicKey.data(), static_cast<size_t>(publicKey.size()));
            OPENSSL_cleanse(privateKey.data(), static_cast<size_t>(privateKey.size()));
            OQS_KEM_free(kem);
            respond(id, false, {}, "ML-KEM-768 key generation failed");
            return;
        }
        QString vaultError;
        const QString privateKeyHandle = vault_.migrateLegacy("kem-private", privateKey, true, 0, 0, "ML-KEM-768 bootstrap key", &vaultError);
        if (privateKeyHandle.isEmpty()) {
            OPENSSL_cleanse(publicKey.data(), static_cast<size_t>(publicKey.size()));
            OQS_KEM_free(kem);
            respond(id, false, {}, vaultError.isEmpty() ? "The ML-KEM-768 private key could not be placed in the secure vault" : vaultError);
            return;
        }
        const QJsonObject result{{"suite", "ML-KEM-768"}, {"publicKey", encodeBase64Url(publicKey)}, {"privateKey", privateKeyHandle}, {"privateKeyHandle", privateKeyHandle}};
        OPENSSL_cleanse(publicKey.data(), static_cast<size_t>(publicKey.size()));
        OQS_KEM_free(kem);
        respond(id, true, result);
        return;
    }
    if (command == "pqKemEncapsulate") {
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (!kem) {
            respond(id, false, {}, "ML-KEM-768 is unavailable in this liboqs build");
            return;
        }
        bool valid = false;
        QByteArray publicKey = decodeBase64UrlExact(payload.value("publicKey").toString(), static_cast<int>(kem->length_public_key), &valid);
        if (!valid) {
            OQS_KEM_free(kem);
            respond(id, false, {}, "The ML-KEM-768 public key is invalid");
            return;
        }
        QByteArray ciphertext(static_cast<int>(kem->length_ciphertext), '\0');
        QByteArray sharedSecret(static_cast<int>(kem->length_shared_secret), '\0');
        const bool encapsulated = OQS_KEM_encaps(kem, reinterpret_cast<std::uint8_t*>(ciphertext.data()), reinterpret_cast<std::uint8_t*>(sharedSecret.data()), reinterpret_cast<const std::uint8_t*>(publicKey.constData())) == OQS_SUCCESS;
        OPENSSL_cleanse(publicKey.data(), static_cast<size_t>(publicKey.size()));
        if (!encapsulated) {
            OPENSSL_cleanse(ciphertext.data(), static_cast<size_t>(ciphertext.size()));
            OPENSSL_cleanse(sharedSecret.data(), static_cast<size_t>(sharedSecret.size()));
            OQS_KEM_free(kem);
            respond(id, false, {}, "ML-KEM-768 encapsulation failed");
            return;
        }
        const QJsonObject result{{"suite", "ML-KEM-768"}, {"ciphertext", encodeBase64Url(ciphertext)}, {"sharedSecret", encodeBase64Url(sharedSecret)}};
        OPENSSL_cleanse(ciphertext.data(), static_cast<size_t>(ciphertext.size()));
        OPENSSL_cleanse(sharedSecret.data(), static_cast<size_t>(sharedSecret.size()));
        OQS_KEM_free(kem);
        respond(id, true, result);
        return;
    }
    if (command == "pqKemDecapsulate") {
        OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (!kem) {
            respond(id, false, {}, "ML-KEM-768 is unavailable in this liboqs build");
            return;
        }
        bool ciphertextValid = false;
        QByteArray ciphertext = decodeBase64UrlExact(payload.value("ciphertext").toString(), static_cast<int>(kem->length_ciphertext), &ciphertextValid);
        if (!ciphertextValid) {
            OQS_KEM_free(kem);
            respond(id, false, {}, "The ML-KEM-768 ciphertext is invalid");
            return;
        }
        QByteArray sharedSecret;
        const QString privateKeyValue = payload.value("privateKey").toString();
        if (!privateKeyValue.startsWith("gpqvault:v1:")) {
            OPENSSL_cleanse(ciphertext.data(), static_cast<size_t>(ciphertext.size()));
            OQS_KEM_free(kem);
            respond(id, false, {}, "ML-KEM-768 decapsulation requires an opaque native key handle");
            return;
        }
        QString vaultError;
        sharedSecret = vault_.kemDecapsulate(privateKeyValue, ciphertext, &vaultError);
        const bool decapsulated = sharedSecret.size() == static_cast<int>(kem->length_shared_secret);
        OPENSSL_cleanse(ciphertext.data(), static_cast<size_t>(ciphertext.size()));
        if (!decapsulated) {
            OPENSSL_cleanse(sharedSecret.data(), static_cast<size_t>(sharedSecret.size()));
            OQS_KEM_free(kem);
            respond(id, false, {}, vaultError.isEmpty() ? "ML-KEM-768 decapsulation failed" : vaultError);
            return;
        }
        const QJsonObject result{{"suite", "ML-KEM-768"}, {"sharedSecret", encodeBase64Url(sharedSecret)}};
        OPENSSL_cleanse(sharedSecret.data(), static_cast<size_t>(sharedSecret.size()));
        OQS_KEM_free(kem);
        respond(id, true, result);
        return;
    }
    if (command == "signIdentityTransparency") {
        const QByteArray encoded = payload.value("message").toString().toLatin1();
        QByteArray message = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        if (message.isEmpty() || message.size() > 512 * 1024 || message.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encoded) {
            if (!message.isEmpty()) OPENSSL_cleanse(message.data(), static_cast<size_t>(message.size()));
            respond(id, false, {}, "The identity-transparency message is invalid");
            return;
        }
        QString error;
        const QJsonObject result = session_.signIdentityTransparency(message, &error);
        OPENSSL_cleanse(message.data(), static_cast<size_t>(message.size()));
        if (result.isEmpty()) respond(id, false, {}, error); else respond(id, true, result);
        return;
    }
    if (command == "verifyIdentityTransparency") {
        const QByteArray messageEncoded = payload.value("message").toString().toLatin1();
        const QByteArray publicKeyEncoded = payload.value("publicKey").toString().toLatin1();
        const QByteArray signatureEncoded = payload.value("signature").toString().toLatin1();
        QByteArray message = QByteArray::fromBase64(messageEncoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        QByteArray publicKey = QByteArray::fromBase64(publicKeyEncoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        QByteArray signature = QByteArray::fromBase64(signatureEncoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        const bool canonical = !message.isEmpty() && message.size() <= 512 * 1024 && !publicKey.isEmpty() && !signature.isEmpty() && message.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == messageEncoded && publicKey.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == publicKeyEncoded && signature.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) == signatureEncoded;
        QString error;
        const bool valid = canonical && session_.verifyIdentityTransparency(publicKey, message, signature, &error);
        if (!message.isEmpty()) OPENSSL_cleanse(message.data(), static_cast<size_t>(message.size()));
        if (!publicKey.isEmpty()) OPENSSL_cleanse(publicKey.data(), static_cast<size_t>(publicKey.size()));
        if (!signature.isEmpty()) OPENSSL_cleanse(signature.data(), static_cast<size_t>(signature.size()));
        if (!valid) respond(id, false, {}, error.isEmpty() ? "The identity-transparency signature is invalid" : error); else respond(id, true, {{"valid", true}});
        return;
    }
    if (command == "getState") {
        respond(id, true, stateObject());
        return;
    }
    if (command == "saveSettings") {
        AppConfig next = config_;
        next.displayName = payload.value("displayName").toString().trimmed().left(64);
        if (payload.contains("receiveDirectory")) next.receiveDirectory = QDir::cleanPath(payload.value("receiveDirectory").toString().trimmed());
        next.shareDisplayName = payload.value("shareDisplayName").toBool(false);
        next.uploadLimitKbps = std::clamp<qint64>(payload.value("uploadLimitKbps").toVariant().toLongLong(), 0, 100000000);
        next.downloadLimitKbps = std::clamp<qint64>(payload.value("downloadLimitKbps").toVariant().toLongLong(), 0, 100000000);
        next.concurrentTransfers = std::clamp(payload.value("concurrentTransfers").toInt(2), 1, 8);
        next.keyRotationHours = payload.value("keyRotationHours").toInt(1);
        next.torOnly = payload.value("torOnly").toBool(false);
        const QString torHost = payload.value("torSocksHost").toString("127.0.0.1").trimmed();
        if (torHost != "127.0.0.1" && torHost != "127.1.0.1" && torHost != "::1" && torHost.compare("localhost", Qt::CaseInsensitive) != 0) {
            respond(id, false, {}, "The Tor SOCKS proxy must be loopback-only");
            return;
        }
        next.torSocksHost = torHost;
        next.torSocksPort = std::clamp(payload.value("torSocksPort").toInt(9050), 1, 65535);
        const QString camouflage = payload.value("trafficCamouflage").toString("maximum").trimmed().toLower();
        next.trafficCamouflage = (camouflage == "off" || camouflage == "balanced" || camouflage == "maximum" || camouflage == "constant" || camouflage == "high-privacy") ? camouflage : "maximum";
        const int requestedRecordBytes = payload.value("highPrivacyRecordBytes").toInt(262144);
        next.highPrivacyRecordBytes = requestedRecordBytes == 65536 || requestedRecordBytes == 262144 || requestedRecordBytes == 1048576 ? requestedRecordBytes : 262144;
        const int requestedInterval = payload.value("highPrivacyIntervalMs").toInt(100);
        next.highPrivacyIntervalMs = requestedInterval == 50 || requestedInterval == 100 || requestedInterval == 250 || requestedInterval == 500 ? requestedInterval : 100;
        next.highPrivacyMaxDeliveryDelayMs = std::clamp(payload.value("highPrivacyMaxDeliveryDelayMs").toInt(350), 0, 2000);
        next.highPrivacyFilePaddingRecords = std::clamp(payload.value("highPrivacyFilePaddingRecords").toInt(8), 2, 64);
        next.highPrivacyStartPaddingRecords = std::clamp(payload.value("highPrivacyStartPaddingRecords").toInt(12), 2, 32);
        next.highPrivacyStopPaddingRecords = std::clamp(payload.value("highPrivacyStopPaddingRecords").toInt(12), 2, 32);
        next.highPrivacyGroupCalls = payload.value("highPrivacyGroupCalls").toBool(false);
        const int requestedGroupEpoch = payload.value("highPrivacyGroupEpochMs").toInt(2000);
        next.highPrivacyGroupEpochMs = requestedGroupEpoch == 1000 || requestedGroupEpoch == 2000 || requestedGroupEpoch == 4000 ? requestedGroupEpoch : 2000;
        next.highPrivacyGroupStopPaddingEpochs = std::clamp(payload.value("highPrivacyGroupStopPaddingEpochs").toInt(2), 1, 4);
        next.serviceProfiles = payload.value("serviceProfiles").toArray();
        if (next.receiveDirectory.isEmpty() || !QDir().mkpath(next.receiveDirectory)) {
            respond(id, false, {}, "Choose a writable receive folder");
            return;
        }
        QString error;
        if (!next.save(&error)) {
            respond(id, false, {}, "The settings could not be saved: " + error);
            return;
        }
        config_ = next;
        respond(id, true, {{"settings", settingsObject()}});
        emitEvent("settingsChanged", settingsObject());
        return;
    }
    if (command == "createOffer") {
        resetVerification();
        QString error;
        if (!session_.createOffer(config_, &error)) {
            respond(id, false, {}, error);
            return;
        }
        respond(id, true);
        return;
    }
    if (command == "createOnionOffer") {
        resetVerification();
        QString inviteCode;
        QString error;
        if (!session_.createOnionOffer(config_,
                                       payload.value("onionAddress").toString(),
                                       payload.value("virtualPort").toInt(443),
                                       payload.value("localPort").toInt(17654),
                                       payload.value("multiplexGateway").toBool(false),
                                       &inviteCode,
                                       &error)) {
            respond(id, false, {}, error);
            return;
        }
        respond(id, true, {{"inviteCode", inviteCode}, {"transport", "tor-onion-tcp"}, {"multiplexGateway", session_.usesOnionMultiplex()}, {"localListenPort", session_.onionLocalListenPort()}});
        return;
    }
    if (command == "joinOnion") {
        resetVerification();
        QString error;
        if (!session_.joinOnion(config_, payload.value("inviteCode").toString(), &error)) {
            respond(id, false, {}, error);
            return;
        }
        respond(id, true, {{"transport", "tor-onion-tcp"}});
        return;
    }
    if (command == "createAnswer") {
        resetVerification();
        QString error;
        if (!session_.createAnswer(config_, payload.value("code").toString(), &error)) {
            respond(id, false, {}, error);
            return;
        }
        respond(id, true);
        return;
    }
    if (command == "applyAnswer") {
        QString error;
        if (!session_.applyAnswer(payload.value("code").toString(), &error)) {
            respond(id, false, {}, error);
            return;
        }
        respond(id, true);
        return;
    }
    if (command == "disconnect") {
        session_.stop();
        resetVerification();
        status_ = "Not connected";
        respond(id, true);
        emitEvent("disconnected");
        return;
    }
    if (command == "panicWipe") {
        const std::size_t destroyedHandles = vault_.lock();
        session_.panicWipe();
        resetVerification();
        status_ = "Not connected";
        respond(id, true, {{"destroyedVaultHandles", static_cast<int>(destroyedHandles)}});
        emitEvent("panicWiped", {{"destroyedVaultHandles", static_cast<int>(destroyedHandles)}});
        return;
    }
    if (command == "verifySafety") {
        const bool verified = payload.value("verified").toBool();
        QString error;
        if (!session_.sendSafetyConfirmation(verified, &error)) {
            respond(id, false, {}, error);
            return;
        }
        localSafetyVerified_ = verified;
        respond(id, true, verificationObject());
        emitEvent("safetyVerification", verificationObject());
        if (localSafetyVerified_ && peerSafetyVerified_) {
            emitEvent("mediaKeyEpoch", {{"epoch", QString::number(session_.mediaEpoch())}, {"suite", "GPQ-Media/2"}});
        }
        return;
    }
    if (command == "getMediaKeys") {
        if (!requireVerified(id, "starting encrypted media")) return;
        QString error;
        const QJsonObject keys = session_.mediaKeyMaterial(payload.value("callId").toString(), &error);
        if (keys.isEmpty()) {
            respond(id, false, {}, error.isEmpty() ? "Media key derivation failed" : error);
            return;
        }
        respond(id, true, keys);
        return;
    }
    if (command == "sendChat") {
        if (!requireVerified(id, "chatting")) return;
        QString messageId;
        QString sentAt;
        QString error;
        const QString text = payload.value("text").toString();
        const int expiresSeconds = payload.value("expiresSeconds").toInt(0);
        const QString replyTo = payload.value("replyTo").toString();
        if (!session_.sendChatMessage(text, expiresSeconds, replyTo, &messageId, &sentAt, &error)) {
            respond(id, false, {}, error);
            return;
        }
        const qint64 expiresAt = expiresSeconds > 0 ? QDateTime::currentDateTimeUtc().addSecs(std::clamp(expiresSeconds, 0, 604800)).toMSecsSinceEpoch() : 0;
        QJsonObject event{{"kind", "message"}, {"id", messageId}, {"text", text.trimmed()}, {"sentAt", sentAt}, {"direction", "outgoing"}};
        if (expiresAt > 0) event.insert("expiresAt", QString::number(expiresAt));
        if (!replyTo.isEmpty()) event.insert("replyTo", replyTo);
        respond(id, true, event);
        emitEvent("chatEvent", event);
        return;
    }
    if (command == "editMessage") {
        if (!requireVerified(id, "editing messages")) return;
        QString editedAt;
        QString error;
        if (!session_.editChatMessage(payload.value("messageId").toString(), payload.value("text").toString(), &editedAt, &error)) {
            respond(id, false, {}, error);
            return;
        }
        QJsonObject event{{"kind", "edit"}, {"targetId", payload.value("messageId").toString()}, {"text", payload.value("text").toString().trimmed()}, {"editedAt", editedAt}, {"direction", "outgoing"}};
        respond(id, true, event);
        emitEvent("chatEvent", event);
        return;
    }
    if (command == "reactMessage") {
        if (!requireVerified(id, "reacting to messages")) return;
        QString error;
        if (!session_.reactToMessage(payload.value("messageId").toString(), payload.value("emoji").toString(), payload.value("add").toBool(true), &error)) {
            respond(id, false, {}, error);
            return;
        }
        QJsonObject event{{"kind", "reaction"}, {"targetId", payload.value("messageId").toString()}, {"emoji", payload.value("emoji").toString()}, {"add", payload.value("add").toBool(true)}, {"direction", "outgoing"}};
        respond(id, true, event);
        emitEvent("chatEvent", event);
        return;
    }
    if (command == "typing") {
        if (!requireVerified(id, "sending typing indicators")) return;
        QString error;
        if (!session_.sendTypingIndicator(payload.value("typing").toBool(false), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "markRead") {
        if (!requireVerified(id, "sending read receipts")) return;
        QString error;
        if (!session_.sendReadReceipt(payload.value("messageId").toString(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }

    if (command == "sendCollaborationEvent") {
        if (!requireVerified(id, "sending encrypted collaboration events")) return;
        QJsonObject rendererEvent = payload.value("event").toObject();
        QJsonObject wireEvent;
        QString error;
        if (!prepareCollaborationEventForWire(rendererEvent, &wireEvent, &error) || !session_.sendCollaborationEvent(wireEvent, &error)) {
            respond(id, false, {}, error);
            return;
        }
        rendererEvent.insert("direction", "outgoing");
        respond(id, true, rendererEvent);
        emitEvent("chatEvent", rendererEvent);
        return;
    }
    if (command == "sendFile") {
        if (!requireVerified(id, "sending files")) return;
        const QString path = QDir::cleanPath(payload.value("path").toString());
        const QFileInfo info(path);
        if (!info.exists() || !info.isFile() || !info.isReadable()) {
            respond(id, false, {}, "The selected file is not readable");
            return;
        }
        QString error;
        QString transferId;
        const QString requestedKind = payload.value("kind").toString().trimmed().toLower();
        const QString kind = requestedKind == "image" ? "image" : requestedKind == "voice" ? "voice" : "file";
        if (!session_.offerFile(path, kind, payload.value("mime").toString(), payload.value("width").toInt(), payload.value("height").toInt(), payload.value("transferId").toString(), payload.value("sha256").toString(), payload.value("detectedType").toString(), payload.value("extension").toString(), payload.value("extensionMismatch").toBool(false), payload.value("risk").toString(), &transferId, &error)) {
            respond(id, false, {}, error.isEmpty() ? "The encrypted file offer failed before the peer could receive it" : error);
            return;
        }
        respond(id, true, {{"transferId", transferId}, {"fileName", info.fileName()}, {"size", QString::number(info.size())}, {"kind", kind}, {"transferFormat", "GPQSeed/2"}, {"compression", "zstd-adaptive"}});
        return;
    }
    if (command == "acceptIncoming") {
        if (!requireVerified(id, "receiving files")) return;
        QString error;
        if (!session_.acceptIncoming(payload.value("transferId").toString(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "rejectIncoming") {
        session_.rejectIncoming(payload.value("transferId").toString());
        respond(id, true);
        return;
    }
    if (command == "setTransferPaused") {
        if (!requireVerified(id, "controlling a transfer")) return;
        QString error;
        if (!session_.setTransferPaused(payload.value("transferId").toString(), payload.value("paused").toBool(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "sendMediaSignal") {
        if (!requireVerified(id, "using calls")) return;
        QString error;
        if (!session_.sendMediaSignal(payload.value("signal").toObject(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "sendOnionMediaChunk") {
        if (!requireVerified(id, "streaming media through the onion channel")) return;
        const QByteArray encoded = payload.value("dataBase64").toString().toLatin1();
        if (encoded.size() > 300 * 1024) {
            respond(id, false, {}, "The onion media fragment exceeded the desktop bridge limit");
            return;
        }
        const QByteArray data = QByteArray::fromBase64(encoded, QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors);
        if (!encoded.isEmpty() && data.isNull()) {
            respond(id, false, {}, "The onion media fragment was not valid Base64");
            return;
        }
        QJsonObject metadata = payload;
        metadata.remove("dataBase64");
        QString error;
        if (!session_.sendOnionMediaChunk(metadata, data, &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "setCallActive") {
        QString error;
        if (!session_.setCallActive(payload.value("active").toBool(false), payload.value("callId").toString(), &error)) {
            respond(id, false, {}, error);
            return;
        }
        respond(id, true);
        return;
    }
    if (command == "shareLocalPort") {
        if (!requireVerified(id, "sharing a local service")) return;
        QString shareId;
        QString error;
        if (!session_.offerLocalLink(payload.value("profile").toObject(), &shareId, &error)) respond(id, false, {}, error); else respond(id, true, {{"shareId", shareId}});
        return;
    }
    if (command == "acceptLocalLink") {
        if (!requireVerified(id, "mounting a local service")) return;
        QString error;
        if (!session_.acceptLocalLink(payload.value("shareId").toString(), payload.value("mountOptions").toObject(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "rejectLocalLink") {
        QString error;
        if (!session_.rejectLocalLink(payload.value("shareId").toString(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "revokeLocalLink") {
        QString error;
        if (!session_.revokeLocalLink(payload.value("shareId").toString(), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "approveLocalLinkConnection" || command == "denyLocalLinkConnection") {
        if (!requireVerified(id, "approving a permission-scoped local connection")) return;
        QString error;
        const bool approve = command == "approveLocalLinkConnection";
        if (!session_.approveLocalLinkConnection(payload.value("shareId").toString(), payload.value("streamId").toString(), approve, &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "trustCurrentPeer") {
        QString error;
        if (!session_.trustCurrentPeer(payload.value("label").toString(), &error)) respond(id, false, {}, error); else respond(id, true, {{"trustedPeers", session_.trustedPeers()}});
        return;
    }
    if (command == "removeTrustedPeer") {
        QString error;
        if (!session_.removeTrustedPeer(payload.value("fingerprint").toString(), &error)) respond(id, false, {}, error); else respond(id, true, {{"trustedPeers", session_.trustedPeers()}});
        return;
    }
    if (command == "regenerateDeviceIdentity") {
        QString error;
        if (!session_.regenerateDeviceIdentity(&error)) respond(id, false, {}, error); else respond(id, true, {{"identity", session_.deviceIdentityInfo()}});
        return;
    }
    if (command == "proposeKeyRotation") {
        QString proposalId;
        QString error;
        if (!session_.proposeKeyRotation(payload.value("hours").toInt(), &proposalId, &error)) respond(id, false, {}, error); else respond(id, true, {{"proposalId", proposalId}});
        return;
    }
    if (command == "voteKeyRotation") {
        QString error;
        if (!session_.voteKeyRotation(payload.value("proposalId").toString(), payload.value("accept").toBool(false), &error)) respond(id, false, {}, error); else respond(id, true);
        return;
    }
    if (command == "connectionTest") {
        QString testId;
        QString error;
        if (!session_.requestConnectionTest(&testId, &error)) respond(id, false, {}, error); else respond(id, true, {{"testId", testId}, {"diagnostics", session_.diagnostics()}});
        return;
    }
    if (command == "getDiagnostics") {
        respond(id, true, {{"diagnostics", session_.diagnostics()}});
        return;
    }
    if (command == "shutdown") {
        vault_.lock();
        session_.stop();
        respond(id, true);
        QTimer::singleShot(25, QCoreApplication::instance(), &QCoreApplication::quit);
        return;
    }
    respond(id, false, {}, "Unknown backend command: " + command);
}

void BackendBridge::respond(const QString& id, bool ok, const QJsonObject& data, const QString& error) {
    QJsonObject object{{"type", "response"}, {"id", id}, {"ok", ok}, {"data", data}};
    QString detail = error.trimmed();
    if (!ok && detail.isEmpty()) detail = "The native backend rejected the request without an error detail";
    if (!detail.isEmpty()) object.insert("error", detail.left(512));
    writeMessage(object);
}

void BackendBridge::emitEvent(const QString& name, const QJsonObject& payload) {
    writeMessage({{"type", "event"}, {"event", name}, {"payload", payload}});
}

void BackendBridge::writeMessage(const QJsonObject& object) {
    const QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
    std::lock_guard lock(outputMutex_);
    std::cout.write(bytes.constData(), bytes.size());
    std::cout.put('\n');
    std::cout.flush();
}

QJsonObject BackendBridge::settingsObject() const {
    return {{"displayName", config_.displayName}, {"receiveDirectory", config_.receiveDirectory}, {"shareDisplayName", config_.shareDisplayName}, {"uploadLimitKbps", QString::number(config_.uploadLimitKbps)}, {"downloadLimitKbps", QString::number(config_.downloadLimitKbps)}, {"concurrentTransfers", config_.concurrentTransfers}, {"keyRotationHours", config_.keyRotationHours}, {"torOnly", config_.torOnly}, {"torSocksHost", config_.torSocksHost}, {"torSocksPort", config_.torSocksPort}, {"trafficCamouflage", config_.trafficCamouflage}, {"highPrivacyRecordBytes", config_.highPrivacyRecordBytes}, {"highPrivacyIntervalMs", config_.highPrivacyIntervalMs}, {"highPrivacyMaxDeliveryDelayMs", config_.highPrivacyMaxDeliveryDelayMs}, {"highPrivacyFilePaddingRecords", config_.highPrivacyFilePaddingRecords}, {"highPrivacyStartPaddingRecords", config_.highPrivacyStartPaddingRecords}, {"highPrivacyStopPaddingRecords", config_.highPrivacyStopPaddingRecords}, {"highPrivacyGroupCalls", config_.highPrivacyGroupCalls}, {"highPrivacyGroupEpochMs", config_.highPrivacyGroupEpochMs}, {"highPrivacyGroupStopPaddingEpochs", config_.highPrivacyGroupStopPaddingEpochs}, {"serviceProfiles", config_.serviceProfiles}};
}

QJsonObject BackendBridge::verificationObject() const {
    return {{"localVerified", localSafetyVerified_}, {"peerVerified", peerSafetyVerified_}, {"readyToContinue", localSafetyVerified_ && peerSafetyVerified_}};
}

QJsonObject BackendBridge::stateObject() const {
    QJsonObject state{{"settings", settingsObject()}, {"secureVault", vault_.status()}, {"status", status_}, {"secure", session_.isSecure()}, {"safetyCode", safetyCode_}, {"sessionBinding", sessionBinding_}, {"peerName", peerName_}, {"identity", session_.deviceIdentityInfo()}, {"trustedPeers", session_.trustedPeers()}, {"keyRotation", session_.keyRotationInfo()}, {"diagnostics", session_.diagnostics()}};
    const QJsonObject verification = verificationObject();
    state.insert("localVerified", verification.value("localVerified"));
    state.insert("peerVerified", verification.value("peerVerified"));
    state.insert("readyToContinue", verification.value("readyToContinue"));
    return state;
}

void BackendBridge::resetVerification() {
    localSafetyVerified_ = false;
    peerSafetyVerified_ = false;
    safetyCode_.clear();
    sessionBinding_.clear();
    peerName_.clear();
}
