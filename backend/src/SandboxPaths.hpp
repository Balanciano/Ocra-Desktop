#pragma once

#include <QString>

namespace SandboxPaths {
bool enabled();
QString root();
QString configDirectory();
QString appDataDirectory();
QString tempDirectory();
QString downloadsDirectory();
}
