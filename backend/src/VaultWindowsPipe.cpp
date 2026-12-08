#include "VaultWindowsPipe.hpp"
#ifdef _WIN32
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QElapsedTimer>
#include <QtEndian>
#include <sddl.h>
#include <userenv.h>
#include <vector>
#include <string>

QString vaultWindowsProfileName(const QString& vaultPath) {
    const QByteArray scope = QCryptographicHash::hash(QDir::cleanPath(QFileInfo(vaultPath).absolutePath()).toUtf8(), QCryptographicHash::Sha256).toHex().left(16);
    return QStringLiteral("Ocra.VaultBroker.%1").arg(QString::fromLatin1(scope));
}

HANDLE openVaultWindowsPipeHandle(const QString& socketName, DWORD timeoutMs, bool inheritable, QString* error) {
    const std::wstring name = (QStringLiteral("\\\\.\\pipe\\") + socketName).toStdWString();
    const ULONGLONG startedAt = GetTickCount64();
    DWORD lastError = ERROR_SUCCESS;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, inheritable ? TRUE : FALSE};
    while (GetTickCount64() - startedAt < timeoutMs) {
        HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, inheritable ? &attributes : nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
                lastError = GetLastError();
                CloseHandle(pipe);
                if (error) *error = QStringLiteral("The vault pipe mode could not be configured: Win32 error %1").arg(lastError);
                return INVALID_HANDLE_VALUE;
            }
            if (inheritable && !SetHandleInformation(pipe, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
                lastError = GetLastError();
                CloseHandle(pipe);
                if (error) *error = QStringLiteral("The vault pipe handle could not be made inheritable: Win32 error %1").arg(lastError);
                return INVALID_HANDLE_VALUE;
            }
            return pipe;
        }
        lastError = GetLastError();
        if (lastError != ERROR_PIPE_BUSY && lastError != ERROR_FILE_NOT_FOUND && lastError != ERROR_SEM_TIMEOUT) {
            if (error) *error = QStringLiteral("The vault could not open its desktop pipe: Win32 error %1").arg(lastError);
            return INVALID_HANDLE_VALUE;
        }
        const ULONGLONG elapsed = GetTickCount64() - startedAt;
        if (elapsed >= timeoutMs) break;
        const DWORD remaining = static_cast<DWORD>(timeoutMs - elapsed);
        const DWORD waitSlice = remaining < 250 ? remaining : 250;
        if (!WaitNamedPipeW(name.c_str(), waitSlice)) {
            const DWORD waitError = GetLastError();
            if (waitError != ERROR_SEM_TIMEOUT && waitError != ERROR_FILE_NOT_FOUND && waitError != ERROR_PIPE_BUSY) {
                if (error) *error = QStringLiteral("The vault desktop pipe wait failed: Win32 error %1").arg(waitError);
                return INVALID_HANDLE_VALUE;
            }
            if (waitError == ERROR_FILE_NOT_FOUND) Sleep(10);
        }
    }
    if (error) *error = QStringLiteral("The vault could not connect to its desktop pipe within %1 ms; last Win32 error %2").arg(timeoutMs).arg(lastError);
    return INVALID_HANDLE_VALUE;
}

bool attachVaultWindowsPipeHandle(QLocalSocket& socket, HANDLE pipe, QString* error) {
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE) {
        if (error) *error = "The inherited vault pipe handle is invalid";
        return false;
    }
    if (!socket.setSocketDescriptor(reinterpret_cast<qintptr>(pipe), QLocalSocket::ConnectedState, QIODevice::ReadWrite)) {
        const QString detail = socket.errorString();
        CloseHandle(pipe);
        if (error) *error = QStringLiteral("The vault pipe could not be attached to Qt: %1").arg(detail);
        return false;
    }
    return true;
}

bool connectVaultWindowsPipe(QLocalSocket& socket, const QString& socketName, DWORD timeoutMs, QString* error) {
    HANDLE pipe = openVaultWindowsPipeHandle(socketName, timeoutMs, false, error);
    if (pipe == INVALID_HANDLE_VALUE) return false;
    return attachVaultWindowsPipeHandle(socket, pipe, error);
}

VaultWindowsPipe::~VaultWindowsPipe() {
    if (pipe_ != INVALID_HANDLE_VALUE) {
        if (pending_) {
            CancelIoEx(pipe_, &connection_);
            DWORD transferred = 0;
            GetOverlappedResult(pipe_, &connection_, &transferred, TRUE);
        }
        CloseHandle(pipe_);
    }
    if (connection_.hEvent) CloseHandle(connection_.hEvent);
}

bool VaultWindowsPipe::listen(const QString& socketName, const QString& vaultPath, QString* error) {
    if (pipe_ != INVALID_HANDLE_VALUE || connection_.hEvent) {
        if (error) *error = "The vault pipe is already initialized";
        return false;
    }
    PSID appSid = nullptr;
    const std::wstring profile = vaultWindowsProfileName(vaultPath).toStdWString();
    const HRESULT derived = DeriveAppContainerSidFromAppContainerName(profile.c_str(), &appSid);
    if (FAILED(derived)) {
        if (error) *error = QStringLiteral("The vault pipe identity could not be derived: %1").arg(static_cast<qulonglong>(derived));
        return false;
    }
    LPWSTR appSidText = nullptr;
    const BOOL converted = ConvertSidToStringSidW(appSid, &appSidText);
    FreeSid(appSid);
    if (!converted) {
        if (error) *error = "The vault pipe identity could not be encoded";
        return false;
    }
    const QString appIdentity = QString::fromWCharArray(appSidText);
    LocalFree(appSidText);
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        if (error) *error = "The vault pipe owner token could not be opened";
        return false;
    }
    DWORD bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    std::vector<unsigned char> storage(bytes);
    const BOOL queried = bytes && GetTokenInformation(token, TokenUser, storage.data(), bytes, &bytes);
    CloseHandle(token);
    LPWSTR userSidText = nullptr;
    if (!queried || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &userSidText)) {
        if (error) *error = "The vault pipe owner could not be identified";
        return false;
    }
    const QString owner = QString::fromWCharArray(userSidText);
    LocalFree(userSidText);
    const std::wstring policy = QStringLiteral("D:P(A;;GA;;;SY)(A;;GA;;;%1)(A;;GRGW;;;%2)S:(ML;;NW;;;LW)").arg(owner, appIdentity).toStdWString();
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(policy.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        if (error) *error = QStringLiteral("The vault pipe access policy is invalid: %1").arg(GetLastError());
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const std::wstring name = (QStringLiteral("\\\\.\\pipe\\") + socketName).toStdWString();
    pipe_ = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, &attributes);
    const DWORD createError = pipe_ == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    LocalFree(descriptor);
    if (pipe_ == INVALID_HANDLE_VALUE) {
        if (error) *error = QStringLiteral("The vault pipe could not be created: Win32 error %1").arg(createError);
        return false;
    }
    connection_.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!connection_.hEvent) {
        if (error) *error = QStringLiteral("The vault pipe event could not be created: %1").arg(GetLastError());
        return false;
    }
    connected_ = ConnectNamedPipe(pipe_, &connection_) != FALSE;
    if (!connected_) {
        const DWORD connectError = GetLastError();
        connected_ = connectError == ERROR_PIPE_CONNECTED;
        pending_ = connectError == ERROR_IO_PENDING;
        if (!connected_ && !pending_) {
            if (error) *error = QStringLiteral("The vault pipe could not listen: Win32 error %1").arg(connectError);
            return false;
        }
    }
    return true;
}

HANDLE VaultWindowsPipe::acceptHandle(DWORD timeoutMs, QString* error) {
    if (pending_) {
        const DWORD result = WaitForSingleObject(connection_.hEvent, timeoutMs);
        if (result == WAIT_TIMEOUT) return INVALID_HANDLE_VALUE;
        if (result != WAIT_OBJECT_0) {
            if (error) *error = QStringLiteral("The vault pipe wait failed: %1").arg(GetLastError());
            return INVALID_HANDLE_VALUE;
        }
        DWORD transferred = 0;
        connected_ = GetOverlappedResult(pipe_, &connection_, &transferred, FALSE) != FALSE;
        pending_ = false;
        if (!connected_) {
            if (error) *error = QStringLiteral("The vault pipe connection failed: %1").arg(GetLastError());
            return INVALID_HANDLE_VALUE;
        }
    }
    if (!connected_) return INVALID_HANDLE_VALUE;
    const HANDLE accepted = pipe_;
    pipe_ = INVALID_HANDLE_VALUE;
    connected_ = false;
    return accepted;
}

bool VaultWindowsPipe::accept(QLocalSocket& socket, DWORD timeoutMs, QString* error) {
    const HANDLE pipe = acceptHandle(timeoutMs, error);
    return pipe != INVALID_HANDLE_VALUE && attachVaultWindowsPipeHandle(socket, pipe, error);
}

namespace {
constexpr quint32 MaximumVaultFrameBytes = 4U * 1024U * 1024U;

// Every operation owns its OVERLAPPED and event until completion, including
// cancellation. No Qt thread-pool callbacks or event-loop dispatch own the data.
bool transferPipeBytes(HANDLE pipe, char* bytes, DWORD size, bool writing, QElapsedTimer& elapsed, int timeoutMs, QString* error) {
    OVERLAPPED operation{};
    operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!operation.hEvent) {
        if (error) *error = QStringLiteral("The vault pipe I/O event could not be created: %1").arg(GetLastError());
        return false;
    }
    DWORD offset = 0;
    DWORD failure = ERROR_SUCCESS;
    while (offset < size) {
        const qint64 remaining = timeoutMs < 0 ? -1 : timeoutMs - elapsed.elapsed();
        if (timeoutMs >= 0 && remaining <= 0) { failure = ERROR_TIMEOUT; break; }
        ResetEvent(operation.hEvent);
        DWORD transferred = 0;
        const BOOL completed = writing
            ? WriteFile(pipe, bytes + offset, size - offset, &transferred, &operation)
            : ReadFile(pipe, bytes + offset, size - offset, &transferred, &operation);
        if (!completed) {
            failure = GetLastError();
            if (failure != ERROR_IO_PENDING) break;
            const DWORD waited = WaitForSingleObject(operation.hEvent, remaining < 0 ? INFINITE : static_cast<DWORD>(remaining));
            if (waited != WAIT_OBJECT_0) {
                failure = waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
                CancelIoEx(pipe, &operation);
                // The kernel may still reference bytes/operation after cancel.
                // Wait for completion before releasing either allocation.
                GetOverlappedResult(pipe, &operation, &transferred, TRUE);
                break;
            }
            if (!GetOverlappedResult(pipe, &operation, &transferred, FALSE)) { failure = GetLastError(); break; }
        }
        failure = ERROR_SUCCESS;
        if (transferred == 0 || transferred > size - offset) { failure = ERROR_BROKEN_PIPE; break; }
        offset += transferred;
    }
    CloseHandle(operation.hEvent);
    if (failure != ERROR_SUCCESS) {
        if (error) *error = QStringLiteral("Vault pipe %1 failed: Win32 error %2").arg(writing ? "write" : "read").arg(failure);
        return false;
    }
    return true;
}
}

bool writeVaultWindowsFrame(HANDLE pipe, const QByteArray& payload, int timeoutMs, QString* error) {
    if (!pipe || pipe == INVALID_HANDLE_VALUE || payload.isEmpty() || payload.size() > MaximumVaultFrameBytes || timeoutMs <= 0) {
        if (error) *error = "The vault pipe frame is invalid";
        return false;
    }
    QByteArray frame(4, '\0');
    qToBigEndian<quint32>(static_cast<quint32>(payload.size()), reinterpret_cast<uchar*>(frame.data()));
    frame.append(payload);
    QElapsedTimer elapsed;
    elapsed.start();
    return transferPipeBytes(pipe, frame.data(), static_cast<DWORD>(frame.size()), true, elapsed, timeoutMs, error);
}

QByteArray readVaultWindowsFrame(HANDLE pipe, int timeoutMs, QString* error, bool waitForFirstByte) {
    if (!pipe || pipe == INVALID_HANDLE_VALUE || timeoutMs <= 0) {
        if (error) *error = "The vault pipe is unavailable";
        return {};
    }
    QElapsedTimer elapsed;
    elapsed.start();
    QByteArray header(4, '\0');
    if (waitForFirstByte) {
        if (!transferPipeBytes(pipe, header.data(), 1, false, elapsed, -1, error)) return {};
        elapsed.restart();
        if (!transferPipeBytes(pipe, header.data() + 1, 3, false, elapsed, timeoutMs, error)) return {};
    } else if (!transferPipeBytes(pipe, header.data(), 4, false, elapsed, timeoutMs, error)) return {};
    const quint32 size = qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(header.constData()));
    if (size == 0 || size > MaximumVaultFrameBytes) {
        if (error) *error = "The vault pipe frame exceeded its safety bound";
        return {};
    }
    QByteArray payload(static_cast<qsizetype>(size), '\0');
    if (!transferPipeBytes(pipe, payload.data(), size, false, elapsed, timeoutMs, error)) return {};
    return payload;
}
#endif
