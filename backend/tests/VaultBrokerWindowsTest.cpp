#include "VaultBrokerClient.hpp"
#include "VaultWindowsPipe.hpp"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QStringList>
#include <QTextStream>
#include <QThread>
#include <userenv.h>
#include <string>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    qunsetenv("GPQ_VAULT_ALLOW_RESTRICTED_FALLBACK");
    qunsetenv("GPQ_VAULT_TEST_DIRECT");
    qunsetenv("GPQ_VAULT_TEST_RESTRICTED");
    QTemporaryDir directory;
    if (!directory.isValid()) return 1;
    const QString path = directory.filePath("vault.json");
    const QByteArray plaintext("Ocra isolated vault round trip");
    const QByteArray aad("Ocra native regression");
    QString error;
    QString handle;
    QJsonObject sealed;
    int result = 0;
    {
        VaultBrokerClient client(path);
        if (!client.initialize(&error)) result = 2;
        if (!result) {
            handle = client.generate("generic", 32, true, 0, 0, "startup-test", &error);
            if (handle.isEmpty()) result = 3;
        }
        if (!result) {
            sealed = client.seal(handle, plaintext, aad, &error);
            if (sealed.isEmpty()) result = 4;
        }
        if (!result) {
            QThread::msleep(750);
            if (!client.contains(handle)) { error = "The vault disconnected after startup"; result = 5; }
        }
        if (!result) {
            for (int index = 0; index < 160; ++index) {
                if (!client.contains(handle, &error)) {
                    error = QStringLiteral("The vault broker lost an authenticated response during sustained traffic at iteration %1: %2").arg(index).arg(error);
                    result = 6;
                    break;
                }
            }
        }
    }
    if (!result) {
        VaultBrokerClient reopened(path);
        if (!reopened.initialize(&error)) result = 7;
        if (!result) {
            const auto decode = [&sealed](const char* key) {
                return QByteArray::fromBase64(sealed.value(QLatin1String(key)).toString().toLatin1(), QByteArray::Base64UrlEncoding);
            };
            const QByteArray opened = reopened.open(handle, decode("nonce"), decode("ciphertext"), decode("tag"), aad, &error);
            if (opened != plaintext) result = 8;
        }
    }
    if (result) {
        QTextStream(stderr) << "Vault integration step " << result << " failed: " << error << Qt::endl;
        if (qEnvironmentVariableIntValue("GPQ_VAULT_DIAGNOSTICS") == 1) {
            directory.setAutoRemove(false);
            QTextStream(stderr) << "Diagnostic directory: " << directory.path() << Qt::endl;
        }
    }
    const std::wstring profile = vaultWindowsProfileName(path).toStdWString();
    HRESULT cleanup = DeleteAppContainerProfile(profile.c_str());
    for (int attempt = 0; FAILED(cleanup) && attempt < 10; ++attempt) {
        QThread::msleep(50);
        cleanup = DeleteAppContainerProfile(profile.c_str());
    }
    if (FAILED(cleanup) && !result) {
        QTextStream(stderr) << "Vault test profile cleanup failed: HRESULT " << static_cast<qulonglong>(cleanup) << Qt::endl;
        result = 9;
    }
    return result;
}
