#include "SecureKeyVault.hpp"

#include <QByteArray>
#include <QCoreApplication>
#include <QDateTime>
#include <QFileInfo>
#include <QJsonObject>
#include <QString>
#include <QTemporaryDir>
#include <cstdlib>

#define REQUIRE(condition, message) do { if (!(condition)) { qCritical("%s", message); std::exit(1); } } while (false)

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    SecureKeyVault vault(":memory:");
    QString error;
    REQUIRE(vault.initialize(&error), qPrintable(error));

    const QString handle = vault.generate("group-content", 32, false, 0, 0, "group", &error);
    REQUIRE(handle.startsWith("gpqvault:v1:"), qPrintable(error));
    REQUIRE(vault.contains(handle), "Generated handle was not present");

    QByteArray plaintext("vault-test-payload");
    QByteArray aad("vault-test-aad");
    const QJsonObject sealed = vault.seal(handle, plaintext, aad, &error);
    REQUIRE(!sealed.isEmpty(), qPrintable(error));
    const QByteArray nonce = QByteArray::fromBase64(sealed.value("nonce").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QByteArray ciphertext = QByteArray::fromBase64(sealed.value("ciphertext").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QByteArray tag = QByteArray::fromBase64(sealed.value("tag").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    QByteArray opened = vault.open(handle, nonce, ciphertext, tag, aad, &error);
    REQUIRE(opened == plaintext, qPrintable(error));
    SecureMemory::cleanse(opened.data(), static_cast<std::size_t>(opened.size()));

    const QByteArray firstMac = vault.hmacSha256(handle, QByteArray("message"), &error);
    const QByteArray secondMac = vault.hmacSha256(handle, QByteArray("message"), &error);
    REQUIRE(firstMac.size() == 32 && firstMac == secondMac, qPrintable(error));

    const QByteArray wrappingKey(32, '\x5a');
    const QByteArray wrappingAad("group-bootstrap-wrap-aad");
    const QJsonObject wrapped = vault.wrap(handle, wrappingKey, wrappingAad, &error);
    REQUIRE(wrapped.value("version").toInt() == 1, qPrintable(error));
    REQUIRE(wrapped.value("suite").toString() == "AES-256-GCM-HKDF-SHA256", qPrintable(error));
    const QByteArray wrappedNonce = QByteArray::fromBase64(wrapped.value("nonce").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QByteArray wrappedCiphertext = QByteArray::fromBase64(wrapped.value("ciphertext").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QByteArray wrappedTag = QByteArray::fromBase64(wrapped.value("tag").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QString imported = vault.importWrapped("kem-private", wrappingKey, wrappedNonce, wrappedCiphertext, wrappedTag, wrappingAad, false, 0, 0, "wrapped-import", &error);
    REQUIRE(imported.startsWith("gpqvault:v1:"), qPrintable(error));
    const QByteArray originalDigest = vault.publicDigest(handle, QByteArray("wrapped-equality"), &error);
    const QByteArray importedDigest = vault.publicDigest(imported, QByteArray("wrapped-equality"), &error);
    REQUIRE(originalDigest.size() == 32 && originalDigest == importedDigest, qPrintable(error));

    const QString derived = vault.derive(handle, "derived", QByteArray("context"), 32, false, 0, 1, "one-use", &error);
    REQUIRE(vault.contains(derived), qPrintable(error));
    REQUIRE(vault.hmacSha256(derived, QByteArray("one"), &error).size() == 32, qPrintable(error));
    REQUIRE(!vault.contains(derived), "Exhausted handle remained usable");

    const QByteArray routeContext("test-group-routing-context");
    const QString routeLabel("group-shared:test-group:nostr");
    const QString route = vault.derive(handle, "nostr-private", routeContext, 32, true, 0, 0, routeLabel, &error);
    REQUIRE(vault.contains(route), qPrintable(error));
    for (int attempt = 0; attempt < 16; ++attempt) {
        REQUIRE(vault.derive(handle, "nostr-private", routeContext, 32, true, 0, 0, routeLabel, &error) == route,
            "Reopening the same mailbox route allocated another vault slot");
    }
    const QString differentRoute = vault.derive(handle, "nostr-private", routeContext + "-rotated", 32, true, 0, 0, routeLabel, &error);
    REQUIRE(vault.contains(differentRoute) && differentRoute != route, "A vault route was reused with different key material");

    const QString inspectedHandle = vault.generate("derived", 32, false, 0, 1, "inspect-without-use", &error);
    int inspections = 0;
    REQUIRE(vault.inspectSecret(inspectedHandle, [&](const std::uint8_t* data, std::size_t size) { ++inspections; return data && size == 32; }, &error), qPrintable(error));
    REQUIRE(vault.inspectSecret(inspectedHandle, [&](const std::uint8_t* data, std::size_t size) { ++inspections; return data && size == 32; }, &error), qPrintable(error));
    REQUIRE(inspections == 2 && vault.contains(inspectedHandle), "Inspecting a secret consumed its use allowance");
    REQUIRE(vault.useSecret(inspectedHandle, [](const std::uint8_t* data, std::size_t size) { return data && size == 32; }, &error), qPrintable(error));
    REQUIRE(!vault.contains(inspectedHandle), "The inspected handle did not expire after its actual use");

    QByteArray firstState("ratchet-checkpoint-one");
    const QString firstCommit(64, '1');
    const QString stateHandle = vault.commitPersistentState("ratchet-state", "ratchet-test", firstState, "ratchet-test", 0, QString(), 1, firstCommit, &error);
    REQUIRE(stateHandle.startsWith("gpqvault:v1:") && firstState.isEmpty(), qPrintable(error));
    const QJsonObject protectedState = vault.antiRollbackGet("ratchet-test", &error);
    REQUIRE(protectedState.value("sequence").toString() == "1" && protectedState.value("commitHash").toString() == firstCommit, "The atomic ratchet state commit did not advance anti-rollback metadata");
    QByteArray secondState("ratchet-checkpoint-two");
    const QString secondCommit(64, '2');
    const QString replacedHandle = vault.commitPersistentState("ratchet-state", "ratchet-test", secondState, "ratchet-test", 1, firstCommit, 2, secondCommit, &error);
    REQUIRE(replacedHandle == stateHandle && secondState.isEmpty(), qPrintable(error));
    QByteArray observedState;
    REQUIRE(vault.inspectSecret(stateHandle, [&](const std::uint8_t* data, std::size_t size) { observedState = QByteArray(reinterpret_cast<const char*>(data), static_cast<int>(size)); return true; }, &error), qPrintable(error));
    REQUIRE(observedState == QByteArray("ratchet-checkpoint-two"), "The atomic ratchet state replacement stored the wrong checkpoint");
    SecureMemory::cleanse(observedState.data(), static_cast<std::size_t>(observedState.size()));

    QByteArray oneTimeMaterial("one-time-prekey-material");
    const QString oneTimeHandle = vault.migrateLegacy("ratchet-one-time-prekey", oneTimeMaterial, false, 0, 0, "ratchet-consume-test", &error);
    REQUIRE(oneTimeHandle.startsWith("gpqvault:v1:") && vault.contains(oneTimeHandle), qPrintable(error));
    QByteArray thirdState("ratchet-checkpoint-three");
    const QString thirdCommit(64, '3');
    const QString atomicConsumeHandle = vault.commitPersistentStateAndDestroy("ratchet-state", "ratchet-test", thirdState, "ratchet-test", 2, secondCommit, 3, thirdCommit, oneTimeHandle, "ratchet-one-time-prekey", &error);
    REQUIRE(atomicConsumeHandle == stateHandle && thirdState.isEmpty(), qPrintable(error));
    REQUIRE(!vault.contains(oneTimeHandle), "The one-time prekey survived the atomic receive-ratchet commit");
    const QJsonObject protectedStateAfterConsume = vault.antiRollbackGet("ratchet-test", &error);
    REQUIRE(protectedStateAfterConsume.value("sequence").toString() == "3" && protectedStateAfterConsume.value("commitHash").toString() == thirdCommit, "The atomic receive-ratchet commit did not advance anti-rollback metadata");

#ifdef _WIN32
    QTemporaryDir persistentDirectory;
    REQUIRE(persistentDirectory.isValid(), "Persistent vault test directory could not be created");
    const QString persistentPath = persistentDirectory.filePath("vault/secure-key-vault.v1.json");
    const QString persistentMasterPath = persistentPath + ".master";
    const QString applicationCommitOne(64, 'a');
    const QString applicationCommitTwo(64, 'c');
    const QString persistentRatchetCommitOne(64, 'b');
    const QString persistentRatchetCommitTwo(64, 'd');
    const QString persistentRatchetCommitThree(64, 'e');
    QString persistentRatchetHandle;
    QString persistentOneTimeHandle;
    {
        SecureKeyVault persistentVault(persistentPath);
        error.clear();
        if (!persistentVault.initialize(&error)) REQUIRE(false, qPrintable(QStringLiteral("Persistent vault initial initialize failed: %1").arg(error)));
        error.clear();
        if (!persistentVault.antiRollbackAdvance("application-state", 0, QString(), 1, applicationCommitOne, &error)) REQUIRE(false, qPrintable(QStringLiteral("Persistent application-state first commit failed: %1").arg(error)));
        QByteArray persistentState("persistent-ratchet-checkpoint-one");
        error.clear();
        persistentRatchetHandle = persistentVault.commitPersistentState("ratchet-state", "persistent-ratchet", persistentState, "persistent-ratchet", 0, QString(), 1, persistentRatchetCommitOne, &error);
        if (!persistentRatchetHandle.startsWith("gpqvault:v1:") || !persistentState.isEmpty()) REQUIRE(false, qPrintable(QStringLiteral("Persistent ratchet first commit failed: %1").arg(error)));
        REQUIRE(QFileInfo::exists(persistentPath), "Persistent vault file was not created");
        REQUIRE(QFileInfo::exists(persistentMasterPath), "Persistent vault master file was not created");
    }
    {
        SecureKeyVault reopenedVault(persistentPath);
        error.clear();
        if (!reopenedVault.initialize(&error)) REQUIRE(false, qPrintable(QStringLiteral("Persistent vault first reopen failed: %1").arg(error)));
        error.clear();
        const QJsonObject applicationState = reopenedVault.antiRollbackGet("application-state", &error);
        REQUIRE(applicationState.value("sequence").toString() == "1" && applicationState.value("commitHash").toString() == applicationCommitOne, "Persistent application-state anti-rollback metadata did not survive first reload");
        error.clear();
        const QJsonObject ratchetState = reopenedVault.antiRollbackGet("persistent-ratchet", &error);
        REQUIRE(ratchetState.value("sequence").toString() == "1" && ratchetState.value("commitHash").toString() == persistentRatchetCommitOne, "Persistent ratchet anti-rollback metadata did not survive first reload");
        REQUIRE(reopenedVault.findHandle("ratchet-state", "persistent-ratchet") == persistentRatchetHandle, "Persistent ratchet handle did not survive first vault reload");
        error.clear();
        if (!reopenedVault.antiRollbackAdvance("application-state", 1, applicationCommitOne, 2, applicationCommitTwo, &error)) REQUIRE(false, qPrintable(QStringLiteral("Persistent application-state second commit failed after reopen: %1").arg(error)));
        QByteArray persistentState("persistent-ratchet-checkpoint-two");
        error.clear();
        const QString replacedHandleAfterReopen = reopenedVault.commitPersistentState("ratchet-state", "persistent-ratchet", persistentState, "persistent-ratchet", 1, persistentRatchetCommitOne, 2, persistentRatchetCommitTwo, &error);
        if (replacedHandleAfterReopen != persistentRatchetHandle || !persistentState.isEmpty()) REQUIRE(false, qPrintable(QStringLiteral("Persistent ratchet second commit failed after reopen: %1").arg(error)));
        QByteArray persistentOneTimeMaterial("persistent-one-time-prekey-material");
        error.clear();
        persistentOneTimeHandle = reopenedVault.migrateLegacy("ratchet-one-time-prekey", persistentOneTimeMaterial, true, QDateTime::currentMSecsSinceEpoch() + 3600000, 0, "persistent-consume-test", &error);
        if (!persistentOneTimeHandle.startsWith("gpqvault:v1:") || !persistentOneTimeMaterial.isEmpty()) REQUIRE(false, qPrintable(QStringLiteral("Persistent one-time prekey creation failed: %1").arg(error)));
        QByteArray persistentStateThree("persistent-ratchet-checkpoint-three");
        error.clear();
        const QString atomicHandleAfterReopen = reopenedVault.commitPersistentStateAndDestroy("ratchet-state", "persistent-ratchet", persistentStateThree, "persistent-ratchet", 2, persistentRatchetCommitTwo, 3, persistentRatchetCommitThree, persistentOneTimeHandle, "ratchet-one-time-prekey", &error);
        if (atomicHandleAfterReopen != persistentRatchetHandle || !persistentStateThree.isEmpty() || reopenedVault.contains(persistentOneTimeHandle)) REQUIRE(false, qPrintable(QStringLiteral("Persistent atomic ratchet/prekey commit failed: %1").arg(error)));
    }
    {
        SecureKeyVault reopenedAgainVault(persistentPath);
        error.clear();
        if (!reopenedAgainVault.initialize(&error)) REQUIRE(false, qPrintable(QStringLiteral("Persistent vault second reopen failed: %1").arg(error)));
        const QJsonObject applicationState = reopenedAgainVault.antiRollbackGet("application-state", &error);
        REQUIRE(applicationState.value("sequence").toString() == "2" && applicationState.value("commitHash").toString() == applicationCommitTwo, "Persistent application-state anti-rollback metadata did not survive second reload");
        const QJsonObject ratchetState = reopenedAgainVault.antiRollbackGet("persistent-ratchet", &error);
        REQUIRE(ratchetState.value("sequence").toString() == "3" && ratchetState.value("commitHash").toString() == persistentRatchetCommitThree, "Persistent atomic ratchet anti-rollback metadata did not survive second reload");
        REQUIRE(reopenedAgainVault.findHandle("ratchet-state", "persistent-ratchet") == persistentRatchetHandle, "Persistent ratchet handle did not survive second vault reload");
        REQUIRE(!reopenedAgainVault.contains(persistentOneTimeHandle), "Consumed persistent one-time prekey returned after vault reload");
        QByteArray reloadedState;
        error.clear();
        if (!reopenedAgainVault.inspectSecret(persistentRatchetHandle, [&](const std::uint8_t* data, std::size_t size) { reloadedState = QByteArray(reinterpret_cast<const char*>(data), static_cast<int>(size)); return true; }, &error)) REQUIRE(false, qPrintable(QStringLiteral("Persistent ratchet state inspection after second reload failed: %1").arg(error)));
        REQUIRE(reloadedState == QByteArray("persistent-ratchet-checkpoint-three"), "Persistent atomic ratchet checkpoint bytes did not survive the second vault reload");
        SecureMemory::cleanse(reloadedState.data(), static_cast<std::size_t>(reloadedState.size()));
    }
#endif

    const QJsonObject status = vault.status();
    REQUIRE(status.value("entries").toInt() >= 1, "Vault status did not report entries");
    REQUIRE(vault.lock() >= 1, "Vault lock did not destroy handles");
    REQUIRE(!vault.contains(handle), "Locked vault retained an old handle");
    REQUIRE(vault.initialize(&error), qPrintable(error));
    REQUIRE(!vault.contains(handle), "Ephemeral handle returned after reinitialization");
    return 0;
}
