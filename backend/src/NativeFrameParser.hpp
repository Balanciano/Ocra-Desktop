#pragma once

#include <QByteArray>
#include <QString>
#include <cstdint>

struct ParsedEncryptedFrameEnvelope {
    int version = 0;
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
    std::uint64_t counter = 0;
    std::uint64_t ratchetEpoch = 0;
    QString prekeyId;
    QByteArray kemCiphertext;
    QByteArray header;
    QByteArray ciphertext;
};

bool parseEncryptedFrameEnvelope(const QByteArray& frame, int requiredFrameBytes, ParsedEncryptedFrameEnvelope* output, QString* error);
