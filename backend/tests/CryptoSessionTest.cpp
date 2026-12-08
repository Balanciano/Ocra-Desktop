#include "CryptoSession.hpp"

#include <QCoreApplication>
#include <iostream>
#include <stdexcept>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    try {
        CryptoSession host(CryptoSession::Role::Host, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
        CryptoSession joiner(CryptoSession::Role::Joiner, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");

        const QByteArray hello = host.beginHandshake();
        require(!hello.isEmpty(), "Host hello generation failed");

        const auto joinResponse = joiner.handleHandshakeMessage(hello);
        require(joinResponse.ok && joinResponse.reply.has_value() && !joinResponse.established, "Joiner response failed");

        const auto hostFinal = host.handleHandshakeMessage(*joinResponse.reply);
        require(hostFinal.ok && hostFinal.reply.has_value() && hostFinal.established, "Host finalization failed");

        const auto joinFinal = joiner.handleHandshakeMessage(*hostFinal.reply);
        require(joinFinal.ok && joinFinal.established, "Joiner finalization failed");
        require(host.isEstablished() && joiner.isEstablished(), "Session establishment state failed");
        require(host.safetyCode() == joiner.safetyCode() && host.safetyCode().size() == 6, "Safety-code agreement failed");

        QString error;
        const QByteArray mediaContext("11111111-2222-4333-8444-555555555555");
        const auto hostMediaKeys = host.mediaKeyMaterial(mediaContext, &error);
        const auto joinMediaKeys = joiner.mediaKeyMaterial(mediaContext, &error);
        require(hostMediaKeys.has_value() && joinMediaKeys.has_value(), "PQ media key derivation failed");
        require(hostMediaKeys->epoch == 0 && joinMediaKeys->epoch == 0, "Initial PQ media epoch is invalid");
        require(hostMediaKeys->sendAudioKey == joinMediaKeys->receiveAudioKey, "Host audio-send key does not match joiner audio-receive key");
        require(hostMediaKeys->receiveAudioKey == joinMediaKeys->sendAudioKey, "Host audio-receive key does not match joiner audio-send key");
        require(hostMediaKeys->sendVideoKey == joinMediaKeys->receiveVideoKey, "Host video-send key does not match joiner video-receive key");
        require(hostMediaKeys->receiveVideoKey == joinMediaKeys->sendVideoKey, "Host video-receive key does not match joiner video-send key");
        require(hostMediaKeys->sendAudioKey != hostMediaKeys->sendVideoKey, "Audio and video media keys were not domain-separated");
        require(hostMediaKeys->sendAudioNoncePrefix == joinMediaKeys->receiveAudioNoncePrefix, "Audio nonce prefixes disagree");
        require(hostMediaKeys->sendVideoNoncePrefix == joinMediaKeys->receiveVideoNoncePrefix, "Video nonce prefixes disagree");
        require(host.applicationCipherSuite() == QString("GPQ-AEAD/3 AES-256-GCM + GPQ-AsyncRatchet/1 + GPQ-Cell/1"), "The mandatory application cipher suite is wrong");
        require(host.performanceInfo().value("contextReuse").toBool(), "Reusable AES-GCM contexts are not reported");
        require(host.ratchetInfo().value("maximumSkippedKeys").toInt() == 128, "The bounded skipped-key window is not reported");
        require(host.ratchetInfo().value("kemIntervalMessages").toInt() == 64, "The periodic ML-KEM interval is not reported");
        const QString firstRatchetSessionTag = host.ratchetInfo().value("sessionTagDigest").toString();
        require(firstRatchetSessionTag.size() == 64 && firstRatchetSessionTag == joiner.ratchetInfo().value("sessionTagDigest").toString(), "Ratchet session binding does not agree across peers");
        {
            CryptoSession repeatedHost(CryptoSession::Role::Host, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            CryptoSession repeatedJoiner(CryptoSession::Role::Joiner, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            const QByteArray repeatedHello = repeatedHost.beginHandshake();
            require(!repeatedHello.isEmpty(), "Repeated-room host hello generation failed");
            const auto repeatedResponse = repeatedJoiner.handleHandshakeMessage(repeatedHello);
            require(repeatedResponse.ok && repeatedResponse.reply.has_value(), "Repeated-room joiner response failed");
            const auto repeatedHostFinal = repeatedHost.handleHandshakeMessage(*repeatedResponse.reply);
            require(repeatedHostFinal.ok && repeatedHostFinal.reply.has_value() && repeatedHostFinal.established, "Repeated-room host finalization failed");
            const auto repeatedJoinerFinal = repeatedJoiner.handleHandshakeMessage(*repeatedHostFinal.reply);
            require(repeatedJoinerFinal.ok && repeatedJoinerFinal.established, "Repeated-room joiner finalization failed");
            const QString repeatedRatchetSessionTag = repeatedHost.ratchetInfo().value("sessionTagDigest").toString();
            require(repeatedRatchetSessionTag.size() == 64 && repeatedRatchetSessionTag == repeatedJoiner.ratchetInfo().value("sessionTagDigest").toString(), "Repeated-room ratchet session binding does not agree across peers");
            require(repeatedRatchetSessionTag != firstRatchetSessionTag, "A new handshake in the same room reused the previous ratchet session binding");
        }

        const QByteArray hostFrame = host.encrypt(1, QByteArray("host-to-joiner"), &error);
        require(!hostFrame.isEmpty(), "Host encryption failed");
        require(hostFrame.size() == 16384, "Small GPQ-Cell/1 frame did not use the 16 KiB bucket");
        const auto joinPlaintext = joiner.decrypt(hostFrame);
        require(joinPlaintext.ok && joinPlaintext.type == 1 && joinPlaintext.payload == QByteArray("host-to-joiner"), "Joiner decryption failed");

        const auto replay = joiner.decrypt(hostFrame);
        require(!replay.ok, "Replay rejection failed");

        const QByteArray joinFrame = joiner.encrypt(2, QByteArray("joiner-to-host"), &error);
        require(!joinFrame.isEmpty(), "Joiner encryption failed");
        const auto hostPlaintext = host.decrypt(joinFrame);
        require(hostPlaintext.ok && hostPlaintext.type == 2 && hostPlaintext.payload == QByteArray("joiner-to-host"), "Host decryption failed");

        const QByteArray chatFrame = host.encrypt(3, QByteArray("post-quantum chat message"), &error);
        require(!chatFrame.isEmpty(), "Chat encryption failed");
        const auto chatPlaintext = joiner.decrypt(chatFrame);
        require(chatPlaintext.ok && chatPlaintext.type == 3 && chatPlaintext.payload == QByteArray("post-quantum chat message"), "Chat decryption failed");

        const QByteArray mediaFrame = joiner.encrypt(4, QByteArray("encrypted call signaling"), &error);
        require(!mediaFrame.isEmpty(), "Media-signaling encryption failed");
        const auto mediaPlaintext = host.decrypt(mediaFrame);
        require(mediaPlaintext.ok && mediaPlaintext.type == 4 && mediaPlaintext.payload == QByteArray("encrypted call signaling"), "Media-signaling decryption failed");

        const QByteArray tunnelFrame = host.encrypt(5, QByteArray("local-link-tcp-bytes"), &error);
        require(!tunnelFrame.isEmpty(), "Local Link encryption failed");
        const auto tunnelPlaintext = joiner.decrypt(tunnelFrame);
        require(tunnelPlaintext.ok && tunnelPlaintext.type == 5 && tunnelPlaintext.payload == QByteArray("local-link-tcp-bytes"), "Local Link decryption failed");

        const QByteArray fileBlock(256 * 1024 - 8192 - 128 + 70, '\x95');
        const QByteArray fileCell = host.encrypt(2, fileBlock, &error);
        require(fileCell.size() == 256 * 1024, "A bounded incompressible file block expanded beyond the 256 KiB cell");
        const auto filePlaintext = joiner.decrypt(fileCell);
        require(filePlaintext.ok && filePlaintext.payload == fileBlock, "The bounded file cell failed authenticated decryption");

        for (int index = 0; index < 128; ++index) {
            const QByteArray payload = QByteArray("ratchet-") + QByteArray::number(index);
            const QByteArray frame = host.encrypt(static_cast<std::uint8_t>((index % 5) + 1), payload, &error);
            require(!frame.isEmpty(), "Ratchet stress encryption failed");
            const auto plaintext = joiner.decrypt(frame);
            require(plaintext.ok && plaintext.payload == payload, "Ratchet stress decryption failed");
        }

        const QByteArray untampered = host.encrypt(1, QByteArray("tamper-check"), &error);
        require(untampered.size() > 0, "Tamper-test encryption failed");
        QByteArray tampered = untampered;
        tampered[tampered.size() - 1] = static_cast<char>(tampered[tampered.size() - 1] ^ 0x01);
        const auto tamperResult = joiner.decrypt(tampered);
        require(!tamperResult.ok, "Tamper rejection failed");
        const auto recoveredAfterTamper = joiner.decrypt(untampered);
        require(recoveredAfterTamper.ok && recoveredAfterTamper.payload == QByteArray("tamper-check"), "Counter recovery after tamper rejection failed");

        const QByteArray orderedFirst = host.encrypt(1, QByteArray("ordered-first"), &error);
        const QByteArray orderedSecond = host.encrypt(1, QByteArray("ordered-second"), &error);
        const auto secondOutOfOrder = joiner.decrypt(orderedSecond);
        require(secondOutOfOrder.ok && secondOutOfOrder.payload == QByteArray("ordered-second"), "Out-of-order delivery failed");
        const auto firstOutOfOrder = joiner.decrypt(orderedFirst);
        require(firstOutOfOrder.ok && firstOutOfOrder.payload == QByteArray("ordered-first"), "Skipped message-key recovery failed");
        require(!joiner.decrypt(orderedSecond).ok, "Out-of-order replay rejection failed");

        const QByteArray epochSecret(32, static_cast<char>(0x5a));
        require(host.rekey(epochSecret, &error), "Host key rotation failed");
        require(joiner.rekey(epochSecret, &error), "Joiner key rotation failed");
        const auto rotatedHostMediaKeys = host.mediaKeyMaterial(mediaContext, &error);
        const auto rotatedJoinMediaKeys = joiner.mediaKeyMaterial(mediaContext, &error);
        require(rotatedHostMediaKeys.has_value() && rotatedJoinMediaKeys.has_value(), "Rotated PQ media key derivation failed");
        require(rotatedHostMediaKeys->epoch == 1 && rotatedJoinMediaKeys->epoch == 1, "PQ media epoch did not rotate");
        require(rotatedHostMediaKeys->sendAudioKey == rotatedJoinMediaKeys->receiveAudioKey, "Rotated audio media keys disagree");
        require(rotatedHostMediaKeys->sendVideoKey == rotatedJoinMediaKeys->receiveVideoKey, "Rotated video media keys disagree");
        require(rotatedHostMediaKeys->sendAudioKey != hostMediaKeys->sendAudioKey, "PQ media key did not change after session rekey");
        require(rotatedHostMediaKeys->sendAudioNoncePrefix != hostMediaKeys->sendAudioNoncePrefix, "PQ media nonce prefix did not change after session rekey");
        const QByteArray rotatedHostFrame = host.encrypt(3, QByteArray("rotated-host-message"), &error);
        require(!rotatedHostFrame.isEmpty(), "Post-rotation host encryption failed");
        const auto rotatedJoinPlaintext = joiner.decrypt(rotatedHostFrame);
        require(rotatedJoinPlaintext.ok && rotatedJoinPlaintext.payload == QByteArray("rotated-host-message"), "Post-rotation joiner decryption failed");
        const QByteArray rotatedJoinFrame = joiner.encrypt(4, QByteArray("rotated-joiner-signal"), &error);
        require(!rotatedJoinFrame.isEmpty(), "Post-rotation joiner encryption failed");
        const auto rotatedHostPlaintext = host.decrypt(rotatedJoinFrame);
        require(rotatedHostPlaintext.ok && rotatedHostPlaintext.payload == QByteArray("rotated-joiner-signal"), "Post-rotation host decryption failed");

        {
            CryptoSession privacyHost(CryptoSession::Role::Host, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            CryptoSession privacyJoiner(CryptoSession::Role::Joiner, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            privacyHost.setHighPrivacyProfile(65536, 100);
            privacyJoiner.setHighPrivacyProfile(65536, 100);
            const QByteArray privacyHello = privacyHost.beginHandshake();
            require(privacyHello.contains("high-privacy-v1") && privacyHello.contains("trafficRecordBytes") && privacyHello.contains("trafficIntervalMs"), "High-privacy profile was not advertised");
            const auto privacyResponse = privacyJoiner.handleHandshakeMessage(privacyHello);
            require(privacyResponse.ok && privacyResponse.reply.has_value(), "Matching high-privacy profile was rejected by the joiner");
            const auto privacyFinal = privacyHost.handleHandshakeMessage(*privacyResponse.reply);
            require(privacyFinal.ok && privacyFinal.reply.has_value() && privacyFinal.established, "Matching high-privacy profile was rejected by the host");
            require(privacyJoiner.handleHandshakeMessage(*privacyFinal.reply).established, "High-privacy joiner finalization failed");
            const QByteArray privacyFrame = privacyHost.encrypt(126, QByteArray("HPV1-profile-test"), &error);
            require(privacyFrame.size() == 65536, "High-privacy frame did not use the authenticated exact size");
            const auto privacyPlaintext = privacyJoiner.decrypt(privacyFrame);
            require(privacyPlaintext.ok && privacyPlaintext.type == 126 && privacyPlaintext.payload == QByteArray("HPV1-profile-test"), "High-privacy exact-size frame failed decryption");
            const QByteArray bulkEnvelope(65536 - 8192 - 16 - 4, '\x95');
            const QByteArray bulkPrivacyFrame = privacyHost.encrypt(126, bulkEnvelope, &error);
            require(bulkPrivacyFrame.size() == 65536, "A bulk fragment exceeded its high-privacy record after ratchet overhead");
            const auto bulkPrivacyPlaintext = privacyJoiner.decrypt(bulkPrivacyFrame);
            require(bulkPrivacyPlaintext.ok && bulkPrivacyPlaintext.payload == bulkEnvelope, "High-privacy bulk fragment failed authenticated decryption");
        }

        {
            CryptoSession privacyHost(CryptoSession::Role::Host, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            CryptoSession standardJoiner(CryptoSession::Role::Joiner, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            privacyHost.setHighPrivacyProfile(65536, 100);
            require(!standardJoiner.handleHandshakeMessage(privacyHost.beginHandshake()).ok, "A missing high-privacy peer profile was not rejected");
        }

        {
            CryptoSession privacyHost(CryptoSession::Role::Host, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            CryptoSession privacyJoiner(CryptoSession::Role::Joiner, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
            privacyHost.setHighPrivacyProfile(65536, 100);
            privacyJoiner.setHighPrivacyProfile(262144, 100);
            require(!privacyJoiner.handleHandshakeMessage(privacyHost.beginHandshake()).ok, "A mismatched high-privacy record size was not rejected");
        }

        CryptoSession mismatchedHost(CryptoSession::Role::Host, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHJKLMNPQRSTUV");
        CryptoSession mismatchedJoiner(CryptoSession::Role::Joiner, "23456789ABCDEFGHJKLMNPQRSTUVWXYZ23456789ABCDEFGHIJKL");
        const QByteArray mismatchedHello = mismatchedHost.beginHandshake();
        const auto mismatchedResponse = mismatchedJoiner.handleHandshakeMessage(mismatchedHello);
        require(mismatchedResponse.ok && mismatchedResponse.reply.has_value(), "Mismatched-secret setup failed");
        require(!mismatchedHost.handleHandshakeMessage(*mismatchedResponse.reply).ok, "Mismatched invite secret was not rejected");

        std::cout << "Ocra cryptographic self-test passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Ocra cryptographic self-test failed: " << ex.what() << '\n';
        return 1;
    }
}
