#include "SandboxPaths.hpp"

#include <QDir>
#include <QStandardPaths>

namespace {
QString sandboxRoot() {
    const QString value = qEnvironmentVariable("GPQ_TEST_SANDBOX_ROOT").trimmed();
    if (value.isEmpty()) return {};
    return QDir::cleanPath(QDir(value).absolutePath());
}

QString ensureDirectory(const QString& value) {
    if (!value.isEmpty()) QDir().mkpath(value);
    return value;
}
}

namespace SandboxPaths {
bool enabled() {
    return !sandboxRoot().isEmpty();
}

QString root() {
    return ensureDirectory(sandboxRoot());
}

QString configDirectory() {
    const QString sandbox = sandboxRoot();
    return ensureDirectory(sandbox.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation) : QDir(sandbox).filePath("native-config"));
}

QString appDataDirectory() {
    const QString sandbox = sandboxRoot();
    return ensureDirectory(sandbox.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) : QDir(sandbox).filePath("native-data"));
}

QString tempDirectory() {
    const QString sandbox = sandboxRoot();
    return ensureDirectory(sandbox.isEmpty() ? QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation)).filePath("Ocra") : QDir(sandbox).filePath("native-temp"));
}

QString downloadsDirectory() {
    const QString sandbox = sandboxRoot();
    if (!sandbox.isEmpty()) return ensureDirectory(QDir(sandbox).filePath("downloads"));
    QString value = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    if (value.isEmpty()) value = QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
    return ensureDirectory(value);
}
}
