#include "NativeFrameParser.hpp"
#include "VaultBrokerFrameCodec.hpp"

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QtEndian>
#include <openssl/hmac.h>
#include <cstdint>

namespace {
QByteArray hmacSha256(const QByteArray& key, const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int size = 0;
    HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(value.constData()), static_cast<std::size_t>(value.size()), reinterpret_cast<unsigned char*>(output.data()), &size);
    output.resize(static_cast<int>(size));
    return output;
}

QString base64Url(const QByteArray& value) {
    return QString::fromLatin1(value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}
}

int main() {
    QByteArray frame("PQS2", 4);
    frame.append(static_cast<char>(7));
    QByteArray counter(8, '\0');
    qToBigEndian<quint64>(9, reinterpret_cast<uchar*>(counter.data()));
    frame.append(counter);
    frame.append(QByteArray(16, static_cast<char>(0x5a)));
    ParsedEncryptedFrameEnvelope parsed;
    QString error;
    if (!parseEncryptedFrameEnvelope(frame, 29, &parsed, &error) || parsed.type != 7 || parsed.counter != 9 || parsed.ciphertext.size() != 16) return 1;
    if (parseEncryptedFrameEnvelope(frame.left(20), 0, &parsed, &error)) return 2;
    if (parseEncryptedFrameEnvelope(frame, 30, &parsed, &error)) return 3;

    QByteArray ratchetFrame("PQS3", 4);
    ratchetFrame.append(static_cast<char>(8));
    ratchetFrame.append(static_cast<char>(0));
    QByteArray ratchetCounter(8, '\0');
    QByteArray ratchetEpoch(8, '\0');
    qToBigEndian<quint64>(10, reinterpret_cast<uchar*>(ratchetCounter.data()));
    qToBigEndian<quint64>(2, reinterpret_cast<uchar*>(ratchetEpoch.data()));
    ratchetFrame.append(ratchetCounter);
    ratchetFrame.append(ratchetEpoch);
    ratchetFrame.append(static_cast<char>(0));
    ratchetFrame.append(QByteArray(2, '\0'));
    ratchetFrame.append(QByteArray(16, static_cast<char>(0x4a)));
    if (!parseEncryptedFrameEnvelope(ratchetFrame, 41, &parsed, &error) || parsed.version != 3 || parsed.type != 8 || parsed.counter != 10 || parsed.ratchetEpoch != 2 || parsed.flags != 0 || parsed.header.size() != 25 || parsed.ciphertext.size() != 16) return 8;

    QByteArray kemFrame("PQS3", 4);
    kemFrame.append(static_cast<char>(9));
    kemFrame.append(static_cast<char>(1));
    kemFrame.append(ratchetCounter);
    kemFrame.append(ratchetEpoch);
    kemFrame.append(static_cast<char>(64));
    QByteArray kemLength(2, '\0');
    qToBigEndian<quint16>(32, reinterpret_cast<uchar*>(kemLength.data()));
    kemFrame.append(kemLength);
    kemFrame.append(QByteArray(64, 'a'));
    kemFrame.append(QByteArray(32, static_cast<char>(0x39)));
    kemFrame.append(QByteArray(16, static_cast<char>(0x2b)));
    if (!parseEncryptedFrameEnvelope(kemFrame, kemFrame.size(), &parsed, &error) || parsed.flags != 1 || parsed.prekeyId != QString(64, 'a') || parsed.kemCiphertext.size() != 32 || parsed.ciphertext.size() != 16) return 9;
    QByteArray invalidRatchet = kemFrame;
    invalidRatchet[5] = static_cast<char>(3);
    if (parseEncryptedFrameEnvelope(invalidRatchet, invalidRatchet.size(), &parsed, &error)) return 10;

    QByteArray input;
    QByteArray prefix(4, '\0');
    qToBigEndian<quint32>(static_cast<quint32>(frame.size()), reinterpret_cast<uchar*>(prefix.data()));
    input.append(prefix);
    input.append(frame);
    QList<QByteArray> frames;
    if (!extractVaultLengthPrefixedFrames(&input, 1024, &frames, &error) || frames.size() != 1 || !input.isEmpty() || frames.first() != frame) return 4;

    const QByteArray key(32, static_cast<char>(0x42));
    const QJsonObject bodyObject{{"sequence", "1"}, {"command", "status"}, {"payload", QJsonObject{}}};
    const QByteArray body = QJsonDocument(bodyObject).toJson(QJsonDocument::Compact);
    const QByteArray mac = hmacSha256(key, QByteArray("request\0", 8) + body);
    const QByteArray envelope = QJsonDocument(QJsonObject{{"body", base64Url(body)}, {"mac", base64Url(mac)}}).toJson(QJsonDocument::Compact);
    VaultAuthenticatedRequest request;
    if (!parseVaultAuthenticatedRequest(envelope, key, 1, &request, &error) || request.sequence != 1 || request.command != "status" || request.authenticatedBytes != body.size()) return 5;
    QByteArray tampered = envelope;
    tampered[tampered.size() / 2] = tampered[tampered.size() / 2] == 'a' ? 'b' : 'a';
    if (parseVaultAuthenticatedRequest(tampered, key, 1, &request, &error)) return 6;
    if (parseVaultAuthenticatedRequest(envelope, key, 2, &request, &error)) return 7;
    return 0;
}
