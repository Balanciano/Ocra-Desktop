#pragma once

#include <QString>
#include <QStringList>

int relaunchVaultWindowsSandbox(const QStringList& arguments, const QString& vaultPath, QString* error);
bool vaultWindowsSandboxChild(const QStringList& arguments);
