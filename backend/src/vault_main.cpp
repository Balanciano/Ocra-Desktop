#include "VaultBrokerServer.hpp"
#include "VaultWindowsLauncher.hpp"

#include <QCoreApplication>
#include <QTextStream>
#include <QFile>
#ifdef _WIN32
#include <windows.h>
namespace {
wchar_t diagnosticPath[32768]{};
LONG CALLBACK recordVaultException(EXCEPTION_POINTERS* exception) {
    if (exception->ExceptionRecord->ExceptionCode != 0xc0000374 && exception->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    HANDLE file = CreateFileW(diagnosticPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return EXCEPTION_CONTINUE_SEARCH;
    void* frames[48];
    const USHORT count = CaptureStackBackTrace(0, 48, frames, nullptr);
    for (USHORT i = 0; i < count; ++i) {
        HMODULE module = nullptr;
        char name[MAX_PATH]{};
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, static_cast<LPCSTR>(frames[i]), &module);
        GetModuleFileNameA(module, name, MAX_PATH);
        char line[512];
        const int size = _snprintf_s(line, sizeof(line), _TRUNCATE, "%s + 0x%llx\r\n", name, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(frames[i]) - reinterpret_cast<uintptr_t>(module)));
        DWORD written;
        if (size > 0) WriteFile(file, line, size, &written, nullptr);
    }
    CloseHandle(file);
    return EXCEPTION_CONTINUE_SEARCH;
}
}
#endif

namespace {
void reportStartupError(const QString& error) {
    const QString detail = error.left(2048);
    QTextStream(stderr) << detail << Qt::endl;
    const QString path = QString::fromUtf8(qgetenv("GPQ_VAULT_STARTUP_ERROR_PATH"));
    if (!path.isEmpty()) {
        QFile report(path);
        if (report.open(QIODevice::WriteOnly | QIODevice::Truncate)) report.write(detail.toUtf8());
    }
}
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName("Ocra");
    QCoreApplication::setApplicationName("OcraVault");
    QCoreApplication::setApplicationVersion("1.0.43");
    QString socketName;
    QString vaultPath;
    qint64 parentPid = 0;
    bool connectBack = false;
    const QStringList arguments = app.arguments();
    const bool autonomousDirectTest = qEnvironmentVariableIntValue("GPQ_VAULT_TEST_DIRECT") == 1 &&
                                      qEnvironmentVariableIntValue("GPQ_TEST_EXERCISE") == 1 &&
                                      !qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed().isEmpty();
    if (autonomousDirectTest) QTextStream(stderr) << "gpq-vault-stage=process-entry" << Qt::endl;
    for (int index = 1; index + 1 < arguments.size(); index += 2) {
        if (arguments[index] == "--socket") socketName = arguments[index + 1];
        else if (arguments[index] == "--vault") vaultPath = arguments[index + 1];
        else if (arguments[index] == "--parent-pid") parentPid = arguments[index + 1].toLongLong();
        else if (arguments[index] == "--connect-back") connectBack = arguments[index + 1] == "1";
        else { reportStartupError("The vault received an unknown launch argument"); return 2; }
    }
#ifdef _WIN32
    if (arguments.contains("--appcontainer-child") && qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1) {
        const QString path = vaultPath + ".exception-stack";
        path.toWCharArray(diagnosticPath);
        diagnosticPath[path.size()] = 0;
        AddVectoredExceptionHandler(1, recordVaultException);
    }
#endif
#ifdef _WIN32
    QString sandboxError;
    const int sandboxResult = relaunchVaultWindowsSandbox(arguments, vaultPath, &sandboxError);
    if (sandboxResult >= 0) {
        if (sandboxResult != 0 && !sandboxError.isEmpty()) reportStartupError(sandboxError);
        return sandboxResult;
    }
    if (sandboxResult == -2) {
        reportStartupError(sandboxError);
        return 3;
    }
#endif
    if (autonomousDirectTest) QTextStream(stderr) << "gpq-vault-stage=launch-policy-ready connectBack=" << (connectBack ? 1 : 0) << Qt::endl;
    QByteArray token = QByteArray::fromBase64(qgetenv("GPQ_VAULT_LAUNCH_TOKEN"), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    qunsetenv("GPQ_VAULT_LAUNCH_TOKEN");
    VaultBrokerServer server(socketName, vaultPath, parentPid, token, connectBack);
    QString error;
    if (autonomousDirectTest) QTextStream(stderr) << "gpq-vault-stage=server-start" << Qt::endl;
    if (!server.start(&error)) {
        reportStartupError(error);
        return 1;
    }
    if (autonomousDirectTest) QTextStream(stderr) << "gpq-vault-stage=transport-connected" << Qt::endl;
    qunsetenv("GPQ_VAULT_STARTUP_ERROR_PATH");
    return server.serve();
}
