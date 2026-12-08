#include <QByteArray>
#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QtGlobal>
#include <zstd.h>
#include <algorithm>
#include <cstdint>
#include <iostream>

namespace {
constexpr qint64 PieceBytes = 1024LL * 1024LL;
constexpr qint64 BlockBytes = 12LL * 1024LL;
}

int main() {
    QByteArray source;
    source.append(QByteArray(950000, 'A'));
    QByteArray random(700000, Qt::Uninitialized);
    QRandomGenerator::global()->fillRange(reinterpret_cast<quint32*>(random.data()), static_cast<qsizetype>(random.size() / sizeof(quint32)));
    source.append(random);
    source.append(QByteArray("GooglePQShare GPQSeed/2\n").repeated(42000));

    QByteArray rebuilt;
    int compressedBlocks = 0;
    int rawBlocks = 0;
    for (qint64 pieceStart = 0; pieceStart < source.size(); pieceStart += PieceBytes) {
        const QByteArray piece = source.mid(pieceStart, std::min(PieceBytes, static_cast<qint64>(source.size()) - pieceStart));
        const QByteArray expectedPieceHash = QCryptographicHash::hash(piece, QCryptographicHash::Sha256);
        QByteArray decodedPiece;
        for (qint64 offset = 0; offset < piece.size(); offset += BlockBytes) {
            const QByteArray raw = piece.mid(offset, std::min(BlockBytes, static_cast<qint64>(piece.size()) - offset));
            const size_t bound = ZSTD_compressBound(static_cast<size_t>(raw.size()));
            QByteArray compressed(static_cast<qsizetype>(bound), Qt::Uninitialized);
            const size_t compressedSize = ZSTD_compress(compressed.data(), bound, raw.constData(), static_cast<size_t>(raw.size()), 3);
            if (ZSTD_isError(compressedSize)) {
                std::cerr << ZSTD_getErrorName(compressedSize) << '\n';
                return 1;
            }
            compressed.resize(static_cast<qsizetype>(compressedSize));
            const bool useCompressed = compressed.size() + 8 < raw.size();
            const QByteArray stored = useCompressed ? compressed : raw;
            QByteArray decoded;
            if (useCompressed) {
                decoded.resize(raw.size());
                const size_t decodedSize = ZSTD_decompress(decoded.data(), static_cast<size_t>(decoded.size()), stored.constData(), static_cast<size_t>(stored.size()));
                if (ZSTD_isError(decodedSize) || decodedSize != static_cast<size_t>(raw.size())) {
                    return 2;
                }
                ++compressedBlocks;
            } else {
                decoded = stored;
                ++rawBlocks;
            }
            decodedPiece.append(decoded);
        }
        if (QCryptographicHash::hash(decodedPiece, QCryptographicHash::Sha256) != expectedPieceHash) {
            return 3;
        }
        rebuilt.append(decodedPiece);
    }

    if (rebuilt != source || QCryptographicHash::hash(rebuilt, QCryptographicHash::Sha256) != QCryptographicHash::hash(source, QCryptographicHash::Sha256)) {
        return 4;
    }
    if (compressedBlocks == 0 || rawBlocks == 0) {
        return 5;
    }
    constexpr qint64 sampleLargeFile = 5LL * 1024LL * 1024LL * 1024LL * 1024LL;
    if (sampleLargeFile <= 2LL * 1024LL * 1024LL * 1024LL) {
        return 6;
    }
    std::cout << "GPQSeed/2 adaptive Zstandard codec test passed\n";
    return 0;
}
