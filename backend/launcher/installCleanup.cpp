#include <windows.h>
#include <filesystem>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace fs = std::filesystem;

class FileHandle {
public:
    explicit FileHandle(HANDLE value) : value_(value) {}
    ~FileHandle() { if (valid()) CloseHandle(value_); }
    FileHandle(const FileHandle&) = delete;
    FileHandle& operator=(const FileHandle&) = delete;
    bool valid() const { return value_ != nullptr && value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return value_; }

private:
    HANDLE value_;
};

bool plainPath(const fs::path& path, bool directory) {
    const auto attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
}

// Holding the directory without FILE_SHARE_DELETE prevents renaming or
// replacing this component while its children are being visited.
FileHandle pinDirectory(const fs::path& path) {
    return FileHandle(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
}

bool isPlainDirectory(const FileHandle& handle) {
    BY_HANDLE_FILE_INFORMATION info{};
    return handle.valid() && GetFileInformationByHandle(handle.get(), &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY;
}

DWORD64 ocraVersion(const fs::path& path, std::wstring_view description) {
    if (!plainPath(path, false)) return 0;
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &ignored);
    if (!size || size > 1024 * 1024) return 0;
    std::vector<unsigned char> resource(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, resource.data())) return 0;
    LPVOID value = nullptr;
    UINT length = 0;
    if (!VerQueryValueW(resource.data(), L"\\StringFileInfo\\040904b0\\FileDescription", &value, &length) ||
        !length || std::wstring_view(static_cast<const wchar_t*>(value), length - 1) != description) return 0;
    if (!VerQueryValueW(resource.data(), L"\\", &value, &length) || length < sizeof(VS_FIXEDFILEINFO)) return 0;
    const auto* version = static_cast<const VS_FIXEDFILEINFO*>(value);
    return (static_cast<DWORD64>(version->dwProductVersionMS) << 32) | version->dwProductVersionLS;
}

bool downloadedSetup(const fs::path& name) {
    static const std::wregex pattern(
        LR"(Ocra-Setup-Windows-x64-[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.exe)",
        std::regex_constants::icase);
    return std::regex_match(name.native(), pattern);
}

constexpr auto setupDescription = L"Ocra Windows setup";
constexpr auto launcherDescription = L"Ocra secure desktop launcher";

bool bundledEntry(const fs::directory_entry& entry, DWORD64 currentVersion) {
    const auto name = entry.path().filename().native();
    if (name == L"locales" || name == L"resources" || name == L"sdk") return plainPath(entry.path(), true);
    if (!plainPath(entry.path(), false)) return false;
    if (downloadedSetup(name)) {
        const auto version = ocraVersion(entry.path(), setupDescription);
        return version && version <= currentVersion;
    }
    constexpr std::wstring_view files[] = {
        L"accessibility-results.json", L"ACCESSIBILITY.md", L"chrome_100_percent.pak", L"chrome_200_percent.pak",
        L"d3dcompiler_47.dll", L"dxcompiler.dll", L"dxil.dll", L"ffmpeg.dll", L"icudtl.dat", L"libEGL.dll",
        L"libGLESv2.dll", L"LICENSE", L"LICENSE-Ocra.txt", L"LICENSES.chromium.html", L"LOCAL_API.md",
        L"Ocra-version.txt", L"Ocra.exe", L"OcraRuntime.exe", L"release-readiness.json", L"resources.pak",
        L"snapshot_blob.bin", L"THIRD_PARTY_NOTICES.md", L"v8_context_snapshot.bin", L"version",
        L"vk_swiftshader_icd.json", L"vk_swiftshader.dll", L"vulkan-1.dll"
    };
    for (auto file : files) if (name == file) return true;
    return false;
}

bool visitBundle(const fs::path& directory, bool remove, unsigned depth = 0) {
    if (depth >= 32) return false;
    auto pin = pinDirectory(directory);
    if (!isPlainDirectory(pin)) return false;
    for (const auto& entry : fs::directory_iterator(directory)) {
        const auto& child = entry.path();
        if (plainPath(child, true)) {
            if (!visitBundle(child, remove, depth + 1) || (remove && !RemoveDirectoryW(child.c_str()))) return false;
        } else if (!plainPath(child, false) || (remove && !DeleteFileW(child.c_str()))) {
            return false;
        }
    }
    return true;
}

void removeLegacyBundle(const fs::path& candidate, DWORD64 currentVersion) {
    {
        auto pin = pinDirectory(candidate);
        if (!isPlainDirectory(pin)) return;
        const auto version = ocraVersion(candidate / L"Ocra.exe", launcherDescription);
        if (!version || version >= currentVersion || !plainPath(candidate / L"Ocra-version.txt", false) ||
            !plainPath(candidate / L"resources" / L"app" / L"package.json", false)) return;
        for (const auto& entry : fs::directory_iterator(candidate)) {
            if (!bundledEntry(entry, currentVersion)) return;
        }
        const auto runtime = candidate / L"OcraRuntime.exe";
        {
            FileHandle exclusive(CreateFileW(runtime.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (!exclusive.valid()) return;
        }
        if (!visitBundle(candidate, false) || !visitBundle(candidate, true)) return;
    }
    RemoveDirectoryW(candidate.c_str());
}
}

void cleanOcraInstallation(const std::wstring& directory, DWORD installerPid) {
    FileHandle installer(OpenProcess(SYNCHRONIZE, FALSE, installerPid));
    if (installer.valid() ? WaitForSingleObject(installer.get(), 300000) != WAIT_OBJECT_0 :
        GetLastError() != ERROR_INVALID_PARAMETER) return;

    try {
        const fs::path installed(directory);
        const auto parent = installed.parent_path();
        const fs::path root = _wcsicmp(installed.filename().c_str(), L"Ocra") == 0 &&
            _wcsicmp(parent.filename().c_str(), L"Ocra") == 0 ? parent : installed;
        const auto pin = pinDirectory(root);
        if (!isPlainDirectory(pin) || !plainPath(installed, true)) return;
        const auto version = ocraVersion(installed / L"Ocra.exe", launcherDescription);
        if (!version) return;

        static const std::wregex legacy(L"app-[0-9a-f]{8}", std::regex_constants::icase);
        for (const auto& entry : fs::directory_iterator(root)) {
            if (std::regex_match(entry.path().filename().native(), legacy)) {
                try { removeLegacyBundle(entry.path(), version); } catch (const fs::filesystem_error&) {}
            }
        }
        const auto installedPin = pinDirectory(installed);
        if (!isPlainDirectory(installedPin)) return;
        for (const auto& entry : fs::directory_iterator(installed)) {
            if (!downloadedSetup(entry.path().filename())) continue;
            const auto setupVersion = ocraVersion(entry.path(), setupDescription);
            if (setupVersion && setupVersion <= version) DeleteFileW(entry.path().c_str());
        }
    } catch (const fs::filesystem_error&) {
        // An inaccessible or concurrently changed directory can be retried by a later update.
    }
}
