#pragma once

#include <QJsonObject>
#include <QString>

namespace NativeTorControl {
QJsonObject createOnionService(const QString& host, quint16 controlPort, const QString& cookiePath, const QString& password, const QString& keyArgument, quint16 virtualPort, const QString& localHost, quint16 localPort, int timeoutMs, QString* error);
}
