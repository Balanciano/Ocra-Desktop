#include "NativeFrameParser.hpp"

#include <QByteArray>
#include <QString>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const QByteArray frame(reinterpret_cast<const char*>(data), static_cast<qsizetype>(size));
    for (const int required : {0, 29, 256, 1024, static_cast<int>(size)}) {
        ParsedEncryptedFrameEnvelope parsed;
        QString error;
        const bool ok = parseEncryptedFrameEnvelope(frame, required, &parsed, &error);
        if (ok) {
            if (parsed.header.size() != 13 || parsed.ciphertext.size() != frame.size() - 13) std::abort();
        }
    }
    return 0;
}
