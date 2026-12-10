#define UNICODE
#define _UNICODE
#include <windows.h>
#include <shellapi.h>
#include <string>
#include <string_view>
#include <vector>

void cleanOcraInstallation(const std::wstring& directory, DWORD installerPid);

namespace {
std::wstring quoteArgument(const std::wstring& value) {
    if (value.empty()) {
        return L"\"\"";
    }
    if (value.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return value;
    }
    std::wstring output = L"\"";
    std::size_t backslashes = 0;
    for (wchar_t character : value) {
        if (character == L'\\') {
            ++backslashes;
            continue;
        }
        if (character == L'\"') {
            output.append(backslashes * 2 + 1, L'\\');
            output.push_back(L'\"');
            backslashes = 0;
            continue;
        }
        output.append(backslashes, L'\\');
        backslashes = 0;
        output.push_back(character);
    }
    output.append(backslashes * 2, L'\\');
    output.push_back(L'\"');
    return output;
}

std::wstring executableDirectory() {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        return {};
    }
    std::wstring path(buffer.data(), length);
    const std::size_t separator = path.find_last_of(L"\\/");
    return separator == std::wstring::npos ? std::wstring() : path.substr(0, separator);
}

std::wstring buildCommandLine(const std::wstring& runtimePath) {
    int argumentCount = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argumentCount);
    std::wstring commandLine = quoteArgument(runtimePath);
    if (arguments) {
        for (int index = 1; index < argumentCount; ++index) {
            commandLine.push_back(L' ');
            commandLine += quoteArgument(arguments[index]);
        }
        LocalFree(arguments);
    }
    return commandLine;
}
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    SetEnvironmentVariableW(L"ELECTRON_RUN_AS_NODE", nullptr);
    SetEnvironmentVariableW(L"OCRA_DEV_URL", nullptr);
    SetEnvironmentVariableW(L"GPQ_DEV_URL", nullptr);
    const std::wstring directory = executableDirectory();
    if (directory.empty()) {
        MessageBoxW(nullptr, L"Ocra could not locate its application directory.", L"Ocra", MB_OK | MB_ICONERROR);
        return 1;
    }
    int count = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &count);
    if (arguments && count == 3 && std::wstring_view(arguments[1]) == L"--ocra-install-cleanup") {
        wchar_t* end = nullptr;
        const auto pid = wcstoul(arguments[2], &end, 10);
        const bool valid = pid && *end == L'\0';
        LocalFree(arguments);
        if (valid) cleanOcraInstallation(directory, pid);
        return valid ? 0 : 1;
    }
    if (arguments) LocalFree(arguments);
    const std::wstring runtimePath = directory + L"\\OcraRuntime.exe";
    const DWORD attributes = GetFileAttributesW(runtimePath.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        MessageBoxW(nullptr, L"OcraRuntime.exe is missing. Extract the complete application ZIP before launching it.", L"Ocra", MB_OK | MB_ICONERROR);
        return 1;
    }
    std::wstring commandLine = buildCommandLine(runtimePath);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const BOOL started = CreateProcessW(runtimePath.c_str(), commandLine.data(), nullptr, nullptr, FALSE, CREATE_UNICODE_ENVIRONMENT, nullptr, directory.c_str(), &startup, &process);
    if (!started) {
        const DWORD error = GetLastError();
        std::wstring message = L"Ocra could not start its desktop runtime. Windows error: " + std::to_wstring(error);
        MessageBoxW(nullptr, message.c_str(), L"Ocra", MB_OK | MB_ICONERROR);
        return static_cast<int>(error == 0 ? 1 : error);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
