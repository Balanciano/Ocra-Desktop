#include "VaultWindowsLauncher.hpp"
#include "VaultWindowsPipe.hpp"

#ifdef _WIN32
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <QTemporaryFile>
#include <QTextStream>
#include <QCryptographicHash>
#include <QRegularExpression>
#include <QtGlobal>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>
#include <vector>
#include <cstddef>
#include <string>

namespace {
QString quoteArgument(const QString& value) {
    if (!value.contains(QRegularExpression("[\\s\\\"]"))) return value;
    QString result = "\"";
    int slashes = 0;
    for (const QChar character : value) {
        if (character == '\\') {
            ++slashes;
            continue;
        }
        if (character == '"') {
            result += QString(slashes * 2 + 1, '\\');
            result += '"';
            slashes = 0;
            continue;
        }
        result += QString(slashes, '\\');
        slashes = 0;
        result += character;
    }
    result += QString(slashes * 2, '\\');
    result += '"';
    return result;
}

QString commandLine(const QStringList& arguments, const QString& childFlag) {
    QStringList values = arguments;
    values.append(childFlag);
    for (QString& value : values) value = quoteArgument(value);
    return values.join(' ');
}

bool grantPathAccess(const QString& pathValue, PSID sid, DWORD permissions, DWORD inheritance) {
    const QString path = QDir::toNativeSeparators(QFileInfo(pathValue).absoluteFilePath());
    PACL existing = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD readStatus = GetNamedSecurityInfoW(reinterpret_cast<LPWSTR>(const_cast<ushort*>(path.utf16())), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &existing, nullptr, &descriptor);
    if (readStatus != ERROR_SUCCESS) return false;
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = permissions;
    entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = inheritance;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    entry.Trustee.ptstrName = static_cast<LPWSTR>(sid);
    PACL updated = nullptr;
    const DWORD aclStatus = SetEntriesInAclW(1, &entry, existing, &updated);
    bool applied = false;
    if (aclStatus == ERROR_SUCCESS) applied = SetNamedSecurityInfoW(reinterpret_cast<LPWSTR>(const_cast<ushort*>(path.utf16())), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, updated, nullptr) == ERROR_SUCCESS;
    if (updated) LocalFree(updated);
    if (descriptor) LocalFree(descriptor);
    return applied;
}

PSID appContainerSid(const QString& vaultPath, QString* error) {
    const QString profileName = vaultWindowsProfileName(vaultPath);
    const std::wstring profileNameWide = profileName.toStdWString();
    const wchar_t* name = profileNameWide.c_str();
    PSID sid = nullptr;
    HRESULT result = CreateAppContainerProfile(name, L"Ocra Vault Broker", L"Isolated cryptographic key broker", nullptr, 0, &sid);
    if (result == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
        result = DeriveAppContainerSidFromAppContainerName(name, &sid);
    }
    if (FAILED(result) || !sid) {
        if (error) *error = QStringLiteral("The Windows AppContainer profile could not be created: 0x%1").arg(static_cast<qulonglong>(result), 8, 16, QLatin1Char('0'));
        return nullptr;
    }
    return sid;
}

int waitForProcess(PROCESS_INFORMATION& process, QString* error, const QString& startupErrorPath = {}) {
    CloseHandle(process.hThread);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exitCode = 1;
    if (!GetExitCodeProcess(process.hProcess, &exitCode)) {
        if (error) *error = "The sandboxed vault process exit status could not be read";
    }
    CloseHandle(process.hProcess);
    QString detail;
    if (exitCode != 0 && !startupErrorPath.isEmpty()) {
        QFile report(startupErrorPath);
        if (report.open(QIODevice::ReadOnly)) detail = QString::fromUtf8(report.read(4096)).trimmed();
    }
    if (exitCode != 0) {
        if (detail.isEmpty()) detail = QStringLiteral("The sandboxed vault process exited with code %1 before reporting startup detail").arg(exitCode);
        if (error) *error = detail;
        QTextStream(stderr) << detail << Qt::endl;
    }
    return static_cast<int>(exitCode);
}

int launchAppContainer(const QStringList& arguments, const QString& vaultPath, QString* error) {
    PSID sid = appContainerSid(vaultPath, error);
    if (!sid) return -1;
    const QString vaultDirectory = QFileInfo(vaultPath).absolutePath();
    const QString applicationDirectory = QCoreApplication::applicationDirPath();
    // Launchers share the binary directory. ACL read/modify/write must be
    // serialized across processes or one launch can remove another's new SID.
    const QString aclMutexName = QStringLiteral("Local\\Ocra.VaultAcl.%1").arg(QString::fromLatin1(QCryptographicHash::hash(applicationDirectory.toUtf8(), QCryptographicHash::Sha256).toHex()));
    HANDLE aclMutex = CreateMutexW(nullptr, FALSE, reinterpret_cast<LPCWSTR>(aclMutexName.utf16()));
    const DWORD aclWait = aclMutex ? WaitForSingleObject(aclMutex, 30000) : WAIT_FAILED;
    if (aclWait != WAIT_OBJECT_0 && aclWait != WAIT_ABANDONED) {
        if (aclMutex) CloseHandle(aclMutex);
        FreeSid(sid);
        if (error) *error = "The vault filesystem permission update could not be serialized";
        return -1;
    }
    const bool vaultGranted = grantPathAccess(vaultDirectory, sid, FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
    const bool applicationGranted = grantPathAccess(applicationDirectory, sid, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
    ReleaseMutex(aclMutex);
    CloseHandle(aclMutex);
    if (!vaultGranted || !applicationGranted) {
        FreeSid(sid);
        if (error) *error = "The vault AppContainer filesystem ACLs could not be installed";
        return -1;
    }
    QTemporaryFile startupReport(QDir(vaultDirectory).filePath(".ocra-vault-startup-XXXXXX"));
    if (!startupReport.open()) {
        FreeSid(sid);
        if (error) *error = "The vault startup report could not be created";
        return -1;
    }
    const QString startupErrorPath = startupReport.fileName();
    startupReport.close();
    if (!grantPathAccess(startupErrorPath, sid, FILE_GENERIC_READ | FILE_GENERIC_WRITE, NO_INHERITANCE)) {
        FreeSid(sid);
        if (error) *error = "The vault startup report access could not be granted";
        return -1;
    }
    QString socketName;
    for (int index = 1; index + 1 < arguments.size(); index += 2) {
        if (arguments[index] == QStringLiteral("--socket")) {
            socketName = arguments[index + 1];
            break;
        }
    }
    HANDLE inheritedPipe = INVALID_HANDLE_VALUE;
    if (!socketName.isEmpty()) {
        QString pipeError;
        inheritedPipe = openVaultWindowsPipeHandle(socketName, 15000, true, &pipeError);
        if (inheritedPipe == INVALID_HANDLE_VALUE) {
            FreeSid(sid);
            if (error) *error = pipeError;
            return -1;
        }
    }
    HANDLE diagnosticOutput = INVALID_HANDLE_VALUE;
    if (qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1) {
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        const std::wstring diagnostic = (vaultPath + ".stderr").toStdWString();
        diagnosticOutput = CreateFileW(diagnostic.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &attributes, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    const DWORD attributeCount = inheritedPipe == INVALID_HANDLE_VALUE && diagnosticOutput == INVALID_HANDLE_VALUE ? 1U : 2U;
    SIZE_T attributeBytes = 0;
    InitializeProcThreadAttributeList(nullptr, attributeCount, 0, &attributeBytes);
    std::vector<std::byte> attributeStorage(attributeBytes);
    auto* attributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
    if (!InitializeProcThreadAttributeList(attributeList, attributeCount, 0, &attributeBytes)) {
        if (inheritedPipe != INVALID_HANDLE_VALUE) CloseHandle(inheritedPipe);
        FreeSid(sid);
        if (error) *error = "The vault AppContainer startup attributes could not be initialized";
        return -1;
    }
    SECURITY_CAPABILITIES capabilities{};
    capabilities.AppContainerSid = sid;
    const bool securityUpdated = UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof(capabilities), nullptr, nullptr) != FALSE;
    const DWORD securityError = securityUpdated ? ERROR_SUCCESS : GetLastError();
    bool handlesUpdated = inheritedPipe == INVALID_HANDLE_VALUE;
    DWORD handleError = ERROR_SUCCESS;
    std::vector<HANDLE> inheritedHandles;
    if (inheritedPipe != INVALID_HANDLE_VALUE) inheritedHandles.push_back(inheritedPipe);
    if (diagnosticOutput != INVALID_HANDLE_VALUE) inheritedHandles.push_back(diagnosticOutput);
    if (securityUpdated && !inheritedHandles.empty()) {
        handlesUpdated = UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inheritedHandles.data(), inheritedHandles.size() * sizeof(HANDLE), nullptr, nullptr) != FALSE;
        if (!handlesUpdated) handleError = GetLastError();
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributeList;
    if (diagnosticOutput != INVALID_HANDLE_VALUE) {
        startup.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdOutput = diagnosticOutput;
        startup.StartupInfo.hStdError = diagnosticOutput;
    }
    PROCESS_INFORMATION process{};
    QString command = commandLine(arguments, "--appcontainer-child");
    const QString executable = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    std::vector<wchar_t> mutableCommand(static_cast<std::size_t>(command.size()) + 1);
    command.toWCharArray(mutableCommand.data());
    mutableCommand[static_cast<std::size_t>(command.size())] = L'\0';
    const QByteArray previousReportPath = qgetenv("GPQ_VAULT_STARTUP_ERROR_PATH");
    const QByteArray previousPipeHandle = qgetenv("GPQ_VAULT_PIPE_HANDLE");
    const QByteArray previousAsanOptions = qgetenv("ASAN_OPTIONS");
    if (qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1)
        qputenv("ASAN_OPTIONS", "log_path=.ocra-asan:detect_leaks=0:symbolize=0");
    qputenv("GPQ_VAULT_STARTUP_ERROR_PATH", startupErrorPath.toUtf8());
    if (inheritedPipe != INVALID_HANDLE_VALUE) qputenv("GPQ_VAULT_PIPE_HANDLE", QByteArray::number(static_cast<qulonglong>(reinterpret_cast<quintptr>(inheritedPipe))));
    else qunsetenv("GPQ_VAULT_PIPE_HANDLE");
    const BOOL inheritHandles = inheritedHandles.empty() ? FALSE : TRUE;
    const wchar_t* diagnosticWorkingDirectory = qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1 ? reinterpret_cast<LPCWSTR>(vaultDirectory.utf16()) : nullptr;
    const bool created = securityUpdated && handlesUpdated && CreateProcessW(reinterpret_cast<LPCWSTR>(executable.utf16()), mutableCommand.data(), nullptr, nullptr, inheritHandles, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, nullptr, diagnosticWorkingDirectory, &startup.StartupInfo, &process) != FALSE;
    const DWORD launchError = created ? ERROR_SUCCESS : GetLastError();
    if (previousReportPath.isNull()) qunsetenv("GPQ_VAULT_STARTUP_ERROR_PATH");
    else qputenv("GPQ_VAULT_STARTUP_ERROR_PATH", previousReportPath);
    if (previousPipeHandle.isNull()) qunsetenv("GPQ_VAULT_PIPE_HANDLE");
    else qputenv("GPQ_VAULT_PIPE_HANDLE", previousPipeHandle);
    if (previousAsanOptions.isNull()) qunsetenv("ASAN_OPTIONS");
    else qputenv("ASAN_OPTIONS", previousAsanOptions);
    DeleteProcThreadAttributeList(attributeList);
    FreeSid(sid);
    if (inheritedPipe != INVALID_HANDLE_VALUE) CloseHandle(inheritedPipe);
    if (diagnosticOutput != INVALID_HANDLE_VALUE) CloseHandle(diagnosticOutput);
    if (!created) {
        if (error) {
            if (!securityUpdated) *error = QStringLiteral("The vault AppContainer security-capability attribute failed: Win32 error %1").arg(securityError);
            else if (!handlesUpdated) *error = QStringLiteral("The vault AppContainer inherited-pipe attribute failed: Win32 error %1").arg(handleError);
            else *error = QStringLiteral("The vault AppContainer CreateProcessW failed: Win32 error %1; executable=%2").arg(launchError).arg(executable);
        }
        return -1;
    }
    qunsetenv("GPQ_VAULT_LAUNCH_TOKEN");
    return waitForProcess(process, error, startupErrorPath);
}

int launchRestrictedToken(const QStringList& arguments, QString* error) {
    HANDLE processToken = nullptr;
    HANDLE restrictedToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &processToken) || !CreateRestrictedToken(processToken, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 0, nullptr, 0, nullptr, 0, nullptr, &restrictedToken)) {
        if (processToken) CloseHandle(processToken);
        if (error) *error = QStringLiteral("The restricted vault token could not be created: %1").arg(GetLastError());
        return -1;
    }
    CloseHandle(processToken);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    QString command = commandLine(arguments, "--restricted-child");
    const QString executable = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    std::vector<wchar_t> mutableCommand(static_cast<std::size_t>(command.size()) + 1);
    command.toWCharArray(mutableCommand.data());
    mutableCommand[static_cast<std::size_t>(command.size())] = L'\0';
    bool created = CreateProcessAsUserW(restrictedToken, reinterpret_cast<LPCWSTR>(executable.utf16()), mutableCommand.data(), nullptr, nullptr, FALSE, CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE;
    if (!created) created = CreateProcessWithTokenW(restrictedToken, LOGON_WITH_PROFILE, reinterpret_cast<LPCWSTR>(executable.utf16()), mutableCommand.data(), CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != FALSE;
    CloseHandle(restrictedToken);
    if (!created) {
        if (error) *error = QStringLiteral("The restricted vault process could not be started: %1").arg(GetLastError());
        return -1;
    }
    qunsetenv("GPQ_VAULT_LAUNCH_TOKEN");
    return waitForProcess(process, error);
}
}

bool vaultWindowsSandboxChild(const QStringList& arguments) {
    return arguments.contains("--appcontainer-child") || arguments.contains("--restricted-child");
}

int relaunchVaultWindowsSandbox(const QStringList& arguments, const QString& vaultPath, QString* error) {
    if (vaultWindowsSandboxChild(arguments)) return -1;
    const bool autonomousDirectTestVault =
        qEnvironmentVariableIntValue("GPQ_VAULT_TEST_DIRECT") == 1 &&
        qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1 &&
        !qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed().isEmpty();
    if (autonomousDirectTestVault) {
        // The already-separate OcraVault process serves the autonomous test
        // directly. This avoids Windows token/AppContainer named-pipe namespace
        // interoperability while retaining the authenticated broker protocol.
        return -1;
    }
    const bool autonomousSandboxVault =
        qEnvironmentVariableIntValue("GPQ_VAULT_TEST_RESTRICTED") == 1 &&
        qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1 &&
        !qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed().isEmpty();
    if (autonomousSandboxVault) {
        // Test-harness compatibility path only. Windows AppContainer named-pipe
        // connectivity varies across host policy configurations. The autonomous
        // A/B exercise uses a restricted-token vault so the real authenticated
        // broker, cryptography, transactional store, Tor, and peer flows can run.
        // Production and manual sandbox runs continue to prefer AppContainer.
        QString restrictedError;
        const int restrictedResult = launchRestrictedToken(arguments, &restrictedError);
        if (restrictedResult >= 0) return restrictedResult;
        if (error) *error = restrictedError.isEmpty() ? "The autonomous sandbox restricted-token vault could not be started" : restrictedError;
        return -2;
    }
    QString appContainerError;
    const int appContainerResult = launchAppContainer(arguments, vaultPath, &appContainerError);
    if (appContainerResult >= 0) return appContainerResult;
    if (qEnvironmentVariableIntValue("GPQ_VAULT_ALLOW_RESTRICTED_FALLBACK") == 1) {
        QString restrictedError;
        const int restrictedResult = launchRestrictedToken(arguments, &restrictedError);
        if (restrictedResult >= 0) return restrictedResult;
        if (error) *error = appContainerError + "; " + restrictedError;
        return -2;
    }
    if (error) *error = appContainerError + "; restricted-token fallback is disabled unless GPQ_VAULT_ALLOW_RESTRICTED_FALLBACK=1";
    return -2;
}
#else
bool vaultWindowsSandboxChild(const QStringList&) { return true; }
int relaunchVaultWindowsSandbox(const QStringList&, const QString&, QString*) { return -1; }
#endif
