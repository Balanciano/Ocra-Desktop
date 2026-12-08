#include "VaultBrokerFrameCodec.hpp"

#include <QJsonDocument>
#include <QJsonParseError>
#include <QtEndian>
#include <openssl/crypto.h>
#include <openssl/hmac.h>

namespace {
QByteArray decodeBase64UrlCanonical(const QString& value, int maximum) {
    const QByteArray encoded = value.toLatin1();
    QByteArray result = QByteArray::fromBase64(encoded, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    if (result.size() > maximum || result.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != encoded) return {};
    return result;
}

QByteArray hmacSha256(const QByteArray& key, const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(value.constData()), static_cast<std::size_t>(value.size()), reinterpret_cast<unsigned char*>(output.data()), &size)) return {};
    output.resize(static_cast<int>(size));
    return output;
}

bool fixedEqual(const QByteArray& left, const QByteArray& right) {
    return left.size() == right.size() && !left.isEmpty() && CRYPTO_memcmp(left.constData(), right.constData(), static_cast<std::size_t>(left.size())) == 0;
}
}

bool extractVaultLengthPrefixedFrames(QByteArray* input, quint32 maximumFrameBytes, QList<QByteArray>* frames, QString* error) {
    if (!input || !frames || maximumFrameBytes == 0) {
        if (error) *error = "The vault frame parser arguments are invalid";
        return false;
    }
    if (input->size() > static_cast<qsizetype>(maximumFrameBytes) + 4) {
        if (error) *error = "The vault frame buffer exceeded its byte limit";
        return false;
    }
    while (input->size() >= 4) {
        const quint32 size = qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(input->constData()));
        if (size == 0 || size > maximumFrameBytes) {
            if (error) *error = "The vault frame length is invalid";
            return false;
        }
        if (input->size() < static_cast<qsizetype>(size) + 4) return true;
        frames->append(input->mid(4, static_cast<qsizetype>(size)));
        input->remove(0, static_cast<qsizetype>(size) + 4);
    }
    return true;
}

bool parseVaultAuthenticatedRequest(const QByteArray& frame, const QByteArray& sessionKey, std::uint64_t expectedSequence, VaultAuthenticatedRequest* output, QString* error) {
    if (!output || sessionKey.size() != 32 || frame.isEmpty()) {
        if (error) *error = "The authenticated vault request arguments are invalid";
        return false;
    }
    *output = {};
    QJsonParseError parseError;
    const QJsonDocument envelopeDocument = QJsonDocument::fromJson(frame, &parseError);
    if (parseError.error != QJsonParseError::NoError || !envelopeDocument.isObject()) {
        if (error) *error = "The authenticated vault request envelope is malformed";
        return false;
    }
    const QJsonObject envelope = envelopeDocument.object();
    if (envelope.size() != 2 || !envelope.contains("body") || !envelope.contains("mac") || !envelope.value("body").isString() || !envelope.value("mac").isString()) {
        if (error) *error = "The authenticated vault request envelope fields are invalid";
        return false;
    }
    const QByteArray body = decodeBase64UrlCanonical(envelope.value("body").toString(), 4 * 1024 * 1024);
    const QByteArray mac = decodeBase64UrlCanonical(envelope.value("mac").toString(), 32);
    const QByteArray expectedMac = hmacSha256(sessionKey, QByteArray("request\0", 8) + body);
    if (body.isEmpty() || mac.size() != 32 || expectedMac.size() != 32 || !fixedEqual(mac, expectedMac)) {
        if (error) *error = "The authenticated vault request MAC is invalid";
        return false;
    }
    const QJsonDocument requestDocument = QJsonDocument::fromJson(body, &parseError);
    if (parseError.error != QJsonParseError::NoError || !requestDocument.isObject()) {
        if (error) *error = "The authenticated vault request body is malformed";
        return false;
    }
    const QJsonObject request = requestDocument.object();
    if (request.size() != 3 || !request.contains("sequence") || !request.contains("command") || !request.contains("payload") || !request.value("command").isString() || !request.value("payload").isObject()) {
        if (error) *error = "The authenticated vault request body fields are invalid";
        return false;
    }
    bool sequenceOk = false;
    const std::uint64_t sequence = request.value("sequence").toString().toULongLong(&sequenceOk);
    const QString command = request.value("command").toString();
    if (!sequenceOk || sequence != expectedSequence || command.isEmpty() || command.size() > 128) {
        if (error) *error = "The authenticated vault request sequence or command is invalid";
        return false;
    }
    output->sequence = sequence;
    output->command = command;
    output->payload = request.value("payload").toObject();
    output->authenticatedBytes = body.size();
    return true;
}
