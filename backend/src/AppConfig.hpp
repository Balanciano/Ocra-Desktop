#pragma once

#include <QJsonArray>
#include <QString>

struct AppConfig {
    QString displayName;
    QString receiveDirectory;
    bool shareDisplayName = false;
    qint64 uploadLimitKbps = 0;
    qint64 downloadLimitKbps = 0;
    int concurrentTransfers = 2;
    int keyRotationHours = 1;
    bool torOnly = false;
    QString torSocksHost = "127.0.0.1";
    int torSocksPort = 9050;
    QString trafficCamouflage = "maximum";
    int highPrivacyRecordBytes = 262144;
    int highPrivacyIntervalMs = 100;
    int highPrivacyMaxDeliveryDelayMs = 350;
    int highPrivacyFilePaddingRecords = 8;
    int highPrivacyStartPaddingRecords = 12;
    int highPrivacyStopPaddingRecords = 12;
    bool highPrivacyGroupCalls = false;
    int highPrivacyGroupEpochMs = 2000;
    int highPrivacyGroupStopPaddingEpochs = 2;
    QJsonArray serviceProfiles;

    static AppConfig load();
    bool save(QString* error = nullptr) const;
    bool isValid() const;
};
