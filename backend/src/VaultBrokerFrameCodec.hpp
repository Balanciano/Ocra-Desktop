#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QtGlobal>
#include <cstdint>

struct VaultAuthenticatedRequest {
    std::uint64_t sequence = 0;
    QString command;
    QJsonObject payload;
    qsizetype authenticatedBytes = 0;
};

bool extractVaultLengthPrefixedFrames(QByteArray* input, quint32 maximumFrameBytes, QList<QByteArray>* frames, QString* error);
bool parseVaultAuthenticatedRequest(const QByteArray& frame, const QByteArray& sessionKey, std::uint64_t expectedSequence, VaultAuthenticatedRequest* output, QString* error);
