#include "PostCompromiseRatchet.hpp"

#include <QByteArray>
#include <QCoreApplication>
#include <iostream>
#include <stdexcept>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    try {
        const QByteArray master(32, static_cast<char>(0x31));
        const QByteArray tag(32, static_cast<char>(0x52));
        QString error;

        PostCompromiseRatchet host;
        PostCompromiseRatchet joiner;
        require(host.initialize(master, tag, PostCompromiseRatchet::Role::Host, &error), "Host ratchet initialization failed");
        require(joiner.initialize(master, tag, PostCompromiseRatchet::Role::Joiner, &error), "Joiner ratchet initialization failed");

        const auto firstSend = host.nextSendKey();
        const auto firstReceive = joiner.receiveKey(firstSend.epoch, firstSend.counter);
        require(firstSend.ok && firstReceive.ok && firstSend.key == firstReceive.key, "Initial message keys disagree");

        const auto secondSend = host.nextSendKey();
        const auto thirdSend = host.nextSendKey();
        const auto thirdReceive = joiner.receiveKey(thirdSend.epoch, thirdSend.counter);
        require(thirdReceive.ok && thirdReceive.key == thirdSend.key && joiner.status().value("skippedKeys").toInt() == 1, "Out-of-order key storage failed");
        const auto secondReceive = joiner.receiveKey(secondSend.epoch, secondSend.counter);
        require(secondReceive.ok && secondReceive.skipped && secondReceive.key == secondSend.key, "Skipped message key recovery failed");
        require(!joiner.receiveKey(secondSend.epoch, secondSend.counter).ok, "Consumed message-key replay was accepted");

        PostCompromiseRatchet kemHost;
        PostCompromiseRatchet kemJoiner;
        require(kemHost.initialize(master, tag, PostCompromiseRatchet::Role::Host, &error), "KEM host initialization failed");
        require(kemJoiner.initialize(master, tag, PostCompromiseRatchet::Role::Joiner, &error), "KEM joiner initialization failed");
        const QByteArray kemSecret(32, static_cast<char>(0x73));
        require(kemHost.applySendKem(kemSecret, &error), "Sending KEM transition failed");
        const auto kemSend = kemHost.nextSendKey();
        const auto kemReceive = kemJoiner.receiveKeyAfterKem(kemSend.epoch, kemSend.counter, kemSecret);
        require(kemSend.ok && kemReceive.ok && kemSend.key == kemReceive.key && kemSend.epoch == 1, "Post-KEM message keys disagree");

        QString commitHash;
        const QByteArray checkpoint = kemHost.checkpoint(1, QString(), &commitHash, &error);
        require(!checkpoint.isEmpty() && commitHash.size() == 64, "Ratchet checkpoint creation failed");
        PostCompromiseRatchet restored;
        require(restored.initialize(master, tag, PostCompromiseRatchet::Role::Host, &error), "Restored ratchet initialization failed");
        QString warning;
        require(restored.restore(checkpoint, 1, commitHash, &warning, &error), "Ratchet checkpoint restore failed");
        const auto expectedNext = kemHost.nextSendKey();
        const auto restoredNext = restored.nextSendKey();
        require(expectedNext.ok && restoredNext.ok && expectedNext.counter == restoredNext.counter && expectedNext.epoch == restoredNext.epoch && expectedNext.key == restoredNext.key, "Restored sending chain diverged");

        const QByteArray transient = restored.transientSnapshot(&error);
        const auto transientKey = restored.nextSendKey();
        require(!transient.isEmpty() && transientKey.ok, "Transient snapshot setup failed");
        require(restored.restoreTransient(transient, &error), "Transient snapshot restore failed");
        const auto repeatedTransientKey = restored.nextSendKey();
        require(repeatedTransientKey.ok && repeatedTransientKey.counter == transientKey.counter && repeatedTransientKey.key == transientKey.key, "Transient rollback did not restore the message key");

        PostCompromiseRatchet rollback;
        require(rollback.initialize(master, tag, PostCompromiseRatchet::Role::Host, &error), "Rollback ratchet initialization failed");
        require(!rollback.restore(checkpoint, 2, QString(64, 'a'), &warning, &error) && rollback.resetRequired(), "Checkpoint rollback divergence was not detected");

        PostCompromiseRatchet excessiveGap;
        require(excessiveGap.initialize(master, tag, PostCompromiseRatchet::Role::Joiner, &error), "Gap ratchet initialization failed");
        require(!excessiveGap.receiveKey(0, PostCompromiseRatchet::MaximumSkippedKeys + 2).ok && excessiveGap.resetRequired(), "Excessive message gap did not require a reset");

        std::cout << "Ocra post-compromise ratchet self-test passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Ocra post-compromise ratchet self-test failed: " << ex.what() << '\n';
        return 1;
    }
}
