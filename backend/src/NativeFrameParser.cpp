#include "NativeFrameParser.hpp"

#include <QtEndian>

bool parseEncryptedFrameEnvelope(const QByteArray& frame, int requiredFrameBytes, ParsedEncryptedFrameEnvelope* output, QString* error) {
    if (!output) {
        if (error) *error = "The encrypted frame output is unavailable";
        return false;
    }
    *output = {};
    if (requiredFrameBytes > 0 && frame.size() != requiredFrameBytes) {
        if (error) *error = "The peer violated the authenticated high-privacy record-size profile";
        return false;
    }
    if (frame.size() >= 29 && frame.left(4) == QByteArray("PQS2", 4)) {
        output->version = 2;
        output->type = static_cast<std::uint8_t>(static_cast<unsigned char>(frame[4]));
        output->counter = qFromBigEndian<quint64>(reinterpret_cast<const uchar*>(frame.constData() + 5));
        output->header = frame.left(13);
        output->ciphertext = frame.mid(13);
        return true;
    }
    if (frame.size() < 41 || frame.left(4) != QByteArray("PQS3", 4)) {
        if (error) *error = "Invalid encrypted frame";
        return false;
    }
    output->version = 3;
    output->type = static_cast<std::uint8_t>(static_cast<unsigned char>(frame[4]));
    output->flags = static_cast<std::uint8_t>(static_cast<unsigned char>(frame[5]));
    output->counter = qFromBigEndian<quint64>(reinterpret_cast<const uchar*>(frame.constData() + 6));
    output->ratchetEpoch = qFromBigEndian<quint64>(reinterpret_cast<const uchar*>(frame.constData() + 14));
    const int prekeyIdBytes = static_cast<unsigned char>(frame[22]);
    const int kemCiphertextBytes = qFromBigEndian<quint16>(reinterpret_cast<const uchar*>(frame.constData() + 23));
    const bool hasKem = (output->flags & 0x01U) != 0U;
    if ((output->flags & 0xfeU) != 0U || prekeyIdBytes > 64 || kemCiphertextBytes > 4096 || hasKem != (prekeyIdBytes == 64 && kemCiphertextBytes > 0) || (!hasKem && (prekeyIdBytes != 0 || kemCiphertextBytes != 0))) {
        if (error) *error = "The asynchronous ratchet frame header is invalid";
        return false;
    }
    const int headerBytes = 25 + prekeyIdBytes + kemCiphertextBytes;
    if (headerBytes > frame.size() - 16) {
        if (error) *error = "The asynchronous ratchet frame is truncated";
        return false;
    }
    if (hasKem) {
        const QByteArray prekeyId = frame.mid(25, prekeyIdBytes);
        if (prekeyId.size() != 64) {
            if (error) *error = "The asynchronous ratchet prekey identifier is invalid";
            return false;
        }
        for (char value : prekeyId) {
            if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f'))) {
                if (error) *error = "The asynchronous ratchet prekey identifier is invalid";
                return false;
            }
        }
        output->prekeyId = QString::fromLatin1(prekeyId);
        output->kemCiphertext = frame.mid(25 + prekeyIdBytes, kemCiphertextBytes);
    }
    output->header = frame.left(headerBytes);
    output->ciphertext = frame.mid(headerBytes);
    return true;
}
