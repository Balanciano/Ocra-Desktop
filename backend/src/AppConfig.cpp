#include "AppConfig.hpp"
#include "SandboxPaths.hpp"

#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>
#include <algorithm>

namespace {
QString configPath() {
    return QDir(SandboxPaths::configDirectory()).filePath("config.json");
}

int normalizedRotation(int hours) {
    static const int allowed[] = {1, 3, 6, 9, 12, 15, 18, 21, 24};
    for (const int value : allowed) {
        if (hours == value) {
            return value;
        }
    }
    return 1;
}

int normalizedHighPrivacyRecordBytes(int bytes) {
    static const int allowed[] = {65536, 262144, 1048576};
    for (const int value : allowed) {
        if (bytes == value) return value;
    }
    return 262144;
}

int normalizedHighPrivacyIntervalMs(int milliseconds) {
    static const int allowed[] = {50, 100, 250, 500};
    for (const int value : allowed) {
        if (milliseconds == value) return value;
    }
    return 100;
}
}

AppConfig AppConfig::load() {
    AppConfig cfg;
    cfg.receiveDirectory = QDir(SandboxPaths::downloadsDirectory()).filePath("Ocra");
    QDir().mkpath(cfg.receiveDirectory);
    QFile file(configPath());
    if (!file.open(QIODevice::ReadOnly)) {
        return cfg;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject()) {
        return cfg;
    }
    const QJsonObject obj = doc.object();
    cfg.displayName = obj.value("displayName").toString().left(64);
    cfg.receiveDirectory = obj.value("receiveDirectory").toString(cfg.receiveDirectory);
    if (cfg.receiveDirectory.trimmed().isEmpty() || !QDir().mkpath(cfg.receiveDirectory)) {
        cfg.receiveDirectory = QDir(SandboxPaths::downloadsDirectory()).filePath("Ocra");
        QDir().mkpath(cfg.receiveDirectory);
    }
    cfg.shareDisplayName = obj.value("shareDisplayName").toBool(false);
    cfg.uploadLimitKbps = std::clamp<qint64>(obj.value("uploadLimitKbps").toVariant().toLongLong(), 0, 100000000);
    cfg.downloadLimitKbps = std::clamp<qint64>(obj.value("downloadLimitKbps").toVariant().toLongLong(), 0, 100000000);
    cfg.concurrentTransfers = std::clamp(obj.value("concurrentTransfers").toInt(2), 1, 8);
    cfg.keyRotationHours = normalizedRotation(obj.value("keyRotationHours").toInt(1));
    cfg.torOnly = obj.value("torOnly").toBool(false);
    const QString socksHost = obj.value("torSocksHost").toString("127.0.0.1").trimmed();
    cfg.torSocksHost = (socksHost == "127.0.0.1" || socksHost == "::1" || socksHost.compare("localhost", Qt::CaseInsensitive) == 0) ? socksHost : "127.0.0.1";
    cfg.torSocksPort = std::clamp(obj.value("torSocksPort").toInt(9050), 1, 65535);
    const QString camouflage = obj.value("trafficCamouflage").toString("maximum").trimmed().toLower();
    cfg.trafficCamouflage = (camouflage == "off" || camouflage == "balanced" || camouflage == "maximum" || camouflage == "constant" || camouflage == "high-privacy") ? camouflage : "maximum";
    cfg.highPrivacyRecordBytes = normalizedHighPrivacyRecordBytes(obj.value("highPrivacyRecordBytes").toInt(262144));
    cfg.highPrivacyIntervalMs = normalizedHighPrivacyIntervalMs(obj.value("highPrivacyIntervalMs").toInt(100));
    cfg.highPrivacyMaxDeliveryDelayMs = std::clamp(obj.value("highPrivacyMaxDeliveryDelayMs").toInt(350), 0, 2000);
    cfg.highPrivacyFilePaddingRecords = std::clamp(obj.value("highPrivacyFilePaddingRecords").toInt(8), 2, 64);
    cfg.highPrivacyStartPaddingRecords = std::clamp(obj.value("highPrivacyStartPaddingRecords").toInt(12), 2, 32);
    cfg.highPrivacyStopPaddingRecords = std::clamp(obj.value("highPrivacyStopPaddingRecords").toInt(12), 2, 32);
    cfg.highPrivacyGroupCalls = obj.value("highPrivacyGroupCalls").toBool(false);
    const int groupEpochMs = obj.value("highPrivacyGroupEpochMs").toInt(2000);
    cfg.highPrivacyGroupEpochMs = groupEpochMs == 1000 || groupEpochMs == 2000 || groupEpochMs == 4000 ? groupEpochMs : 2000;
    cfg.highPrivacyGroupStopPaddingEpochs = std::clamp(obj.value("highPrivacyGroupStopPaddingEpochs").toInt(2), 1, 4);
    cfg.serviceProfiles = obj.value("serviceProfiles").toArray();
    return cfg;
}

bool AppConfig::save(QString* error) const {
    QJsonObject obj;
    obj.insert("displayName", displayName.trimmed().left(64));
    obj.insert("receiveDirectory", receiveDirectory.trimmed());
    obj.insert("shareDisplayName", shareDisplayName);
    obj.insert("uploadLimitKbps", QString::number(std::clamp<qint64>(uploadLimitKbps, 0, 100000000)));
    obj.insert("downloadLimitKbps", QString::number(std::clamp<qint64>(downloadLimitKbps, 0, 100000000)));
    obj.insert("concurrentTransfers", std::clamp(concurrentTransfers, 1, 8));
    obj.insert("keyRotationHours", normalizedRotation(keyRotationHours));
    obj.insert("torOnly", torOnly);
    obj.insert("torSocksHost", torSocksHost.trimmed());
    obj.insert("torSocksPort", std::clamp(torSocksPort, 1, 65535));
    obj.insert("trafficCamouflage", trafficCamouflage == "off" || trafficCamouflage == "balanced" || trafficCamouflage == "maximum" || trafficCamouflage == "constant" || trafficCamouflage == "high-privacy" ? trafficCamouflage : "maximum");
    obj.insert("highPrivacyRecordBytes", normalizedHighPrivacyRecordBytes(highPrivacyRecordBytes));
    obj.insert("highPrivacyIntervalMs", normalizedHighPrivacyIntervalMs(highPrivacyIntervalMs));
    obj.insert("highPrivacyMaxDeliveryDelayMs", std::clamp(highPrivacyMaxDeliveryDelayMs, 0, 2000));
    obj.insert("highPrivacyFilePaddingRecords", std::clamp(highPrivacyFilePaddingRecords, 2, 64));
    obj.insert("highPrivacyStartPaddingRecords", std::clamp(highPrivacyStartPaddingRecords, 2, 32));
    obj.insert("highPrivacyStopPaddingRecords", std::clamp(highPrivacyStopPaddingRecords, 2, 32));
    obj.insert("highPrivacyGroupCalls", highPrivacyGroupCalls);
    obj.insert("highPrivacyGroupEpochMs", highPrivacyGroupEpochMs == 1000 || highPrivacyGroupEpochMs == 2000 || highPrivacyGroupEpochMs == 4000 ? highPrivacyGroupEpochMs : 2000);
    obj.insert("highPrivacyGroupStopPaddingEpochs", std::clamp(highPrivacyGroupStopPaddingEpochs, 1, 4));
    obj.insert("serviceProfiles", serviceProfiles);
    QSaveFile file(configPath());
    if (!file.open(QIODevice::WriteOnly)) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
    const QByteArray bytes = QJsonDocument(obj).toJson(QJsonDocument::Indented);
    if (file.write(bytes) != bytes.size() || !file.commit()) {
        if (error) {
            *error = file.errorString();
        }
        return false;
    }
    return true;
}

bool AppConfig::isValid() const {
    return !receiveDirectory.trimmed().isEmpty();
}
