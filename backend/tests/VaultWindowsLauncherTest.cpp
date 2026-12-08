#include "VaultWindowsLauncher.hpp"
#include "SecureMemory.hpp"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QTextStream>
#include <windows.h>
#include <userenv.h>
#include <string>
#include <vector>
#include <utility>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    const QStringList arguments = app.arguments();
    if (arguments.contains("--appcontainer-child")) {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 10;
        DWORD isolated = 0;
        DWORD size = 0;
        const BOOL queried = GetTokenInformation(token, TokenIsAppContainer, &isolated, sizeof(isolated), &size);
        CloseHandle(token);
        if (!queried || isolated != 1) return 11;
        const int pathIndex = arguments.indexOf("--probe-path");
        if (pathIndex < 0 || pathIndex + 1 >= arguments.size()) return 12;
        // Exercise the secure-memory primitive inside the same AppContainer
        // token used by the real vault.  This bypasses the broker command quota
        // so the regression measures VirtualLock/working-set capacity itself.
        std::vector<SecureMemory> lockedSecrets;
        lockedSecrets.reserve(192);
        for (int index = 0; index < 192; ++index) {
            SecureMemory secret(4096);
            if (secret.empty() || !secret.locked()) return 15;
            secret.data()[0] = static_cast<std::uint8_t>(index);
            secret.data()[secret.size() - 1] = static_cast<std::uint8_t>(index ^ 0x5a);
            lockedSecrets.push_back(std::move(secret));
        }
        QFile probe(arguments.at(pathIndex + 1));
        if (!probe.open(QIODevice::WriteOnly)) return 13;
        return probe.write("isolated") == 8 ? 0 : 14;
    }
    qunsetenv("GPQ_VAULT_ALLOW_RESTRICTED_FALLBACK");
    qunsetenv("GPQ_VAULT_TEST_DIRECT");
    qunsetenv("GPQ_VAULT_TEST_RESTRICTED");
    QTemporaryDir directory;
    if (!directory.isValid()) return 20;
    const QString vaultPath = directory.filePath("probe.dat");
    const QByteArray scope = QCryptographicHash::hash(QDir::cleanPath(directory.path()).toUtf8(), QCryptographicHash::Sha256).toHex().left(16);
    const std::wstring name = QStringLiteral("Ocra.VaultBroker.%1").arg(QString::fromLatin1(scope)).toStdWString();
    int outcome = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        QString error;
        const int result = relaunchVaultWindowsSandbox({app.applicationFilePath(), "--probe-path", vaultPath}, vaultPath, &error);
        QFile probe(vaultPath);
        if (result != 0 || !probe.open(QIODevice::ReadOnly) || probe.readAll() != "isolated") {
            QTextStream(stderr) << "AppContainer attempt " << attempt + 1 << " failed: " << result << " " << error << Qt::endl;
            outcome = 21;
            break;
        }
        probe.close();
        probe.remove();
    }
    const HRESULT removed = DeleteAppContainerProfile(name.c_str());
    if (FAILED(removed) && outcome == 0) outcome = 22;
    return outcome;
}
