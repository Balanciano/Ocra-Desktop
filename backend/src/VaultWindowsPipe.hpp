#pragma once
#ifdef _WIN32
#include <QLocalSocket>
#include <QString>
#include <windows.h>

QString vaultWindowsProfileName(const QString& vaultPath);
HANDLE openVaultWindowsPipeHandle(const QString& socketName, DWORD timeoutMs, bool inheritable, QString* error);
bool attachVaultWindowsPipeHandle(QLocalSocket& socket, HANDLE pipe, QString* error);
bool connectVaultWindowsPipe(QLocalSocket& socket, const QString& socketName, DWORD timeoutMs, QString* error);
bool writeVaultWindowsFrame(HANDLE pipe, const QByteArray& payload, int timeoutMs, QString* error);
QByteArray readVaultWindowsFrame(HANDLE pipe, int timeoutMs, QString* error, bool waitForFirstByte = false);

class VaultWindowsPipe final {
public:
    VaultWindowsPipe() = default;
    ~VaultWindowsPipe();
    VaultWindowsPipe(const VaultWindowsPipe&) = delete;
    VaultWindowsPipe& operator=(const VaultWindowsPipe&) = delete;
    bool listen(const QString& socketName, const QString& vaultPath, QString* error);
    bool accept(QLocalSocket& socket, DWORD timeoutMs, QString* error);
    HANDLE acceptHandle(DWORD timeoutMs, QString* error);
private:
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    OVERLAPPED connection_{};
    bool pending_ = false;
    bool connected_ = false;
};
#endif
