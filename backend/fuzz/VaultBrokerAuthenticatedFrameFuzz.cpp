#include "VaultBrokerFrameCodec.hpp"

#include <QByteArray>
#include <QList>
#include <QString>
#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const QByteArray inputBytes(reinterpret_cast<const char*>(data), static_cast<qsizetype>(size));
    QByteArray input = inputBytes.left(4 * 1024 * 1024 + 8);
    QList<QByteArray> frames;
    QString error;
    extractVaultLengthPrefixedFrames(&input, 4U * 1024U * 1024U, &frames, &error);
    QByteArray key(32, static_cast<char>(0x42));
    VaultAuthenticatedRequest request;
    parseVaultAuthenticatedRequest(inputBytes.left(4 * 1024 * 1024), key, 1, &request, &error);
    for (const QByteArray& frame : frames) parseVaultAuthenticatedRequest(frame, key, 1, &request, &error);
    return 0;
}
