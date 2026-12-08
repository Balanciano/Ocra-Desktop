#include "VaultWindowsPipe.hpp"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QTextStream>
#include <QUuid>
#include <thread>

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const QString name = "LOCAL\\ocra-pipe-test-" + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const std::wstring fullName = ("\\\\.\\pipe\\" + name).toStdWString();
    HANDLE server = CreateNamedPipeW(fullName.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, nullptr);
    if (server == INVALID_HANDLE_VALUE) return 1;
    OVERLAPPED connection{};
    connection.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const BOOL connected = ConnectNamedPipe(server, &connection);
    const DWORD connectError = connected ? ERROR_SUCCESS : GetLastError();
    QString error;
    HANDLE client = openVaultWindowsPipeHandle(name, 1000, false, &error);
    DWORD ignored = 0;
    const bool accepted = connected || connectError == ERROR_PIPE_CONNECTED ||
        (connectError == ERROR_IO_PENDING && WaitForSingleObject(connection.hEvent, 1000) == WAIT_OBJECT_0 && GetOverlappedResult(server, &connection, &ignored, FALSE));
    if (client == INVALID_HANDLE_VALUE || !accepted) return 2;
    CloseHandle(connection.hEvent);
    int result = 0;
    // Exceeds the kernel pipe buffer: both directions must handle partial I/O.
    const QByteArray payload(1024 * 1024 + 17, '\x95');
    QString writerError;
    bool written = false;
    std::thread writer([&] { written = writeVaultWindowsFrame(client, payload, 3000, &writerError); });
    const QByteArray received = readVaultWindowsFrame(server, 3000, &error, true);
    writer.join();
    if (!written || received != payload) result = 3;
    if (!writeVaultWindowsFrame(server, "reply", 1000, &error) || readVaultWindowsFrame(client, 1000, &error) != "reply") result = 4;
    if (writeVaultWindowsFrame(client, {}, 1000, &error) || writeVaultWindowsFrame(client, QByteArray(4 * 1024 * 1024 + 1, 'x'), 1000, &error)) result = 5;
    QElapsedTimer timer;
    timer.start();
    if (!readVaultWindowsFrame(server, 30, &error).isEmpty() || !error.contains("1460") || timer.elapsed() > 2000) result = 6;
    // A timed-out overlapped read must be fully canceled before its stack and
    // buffer go away, and must not consume bytes from the following operation.
    if (!writeVaultWindowsFrame(client, "after cancellation", 1000, &error) || readVaultWindowsFrame(server, 1000, &error) != "after cancellation") result = 7;
    OVERLAPPED malformed{};
    malformed.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const char oversizedHeader[] = {'\x7f', '\xff', '\xff', '\xff'};
    DWORD sent = 0;
    const BOOL sentHeader = WriteFile(client, oversizedHeader, 4, &sent, &malformed);
    if (!sentHeader && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(client, &malformed, &sent, TRUE);
    CloseHandle(malformed.hEvent);
    if (sent != 4 || !readVaultWindowsFrame(server, 1000, &error).isEmpty() || !error.contains("safety bound")) result = 8;
    CloseHandle(client);
    if (!readVaultWindowsFrame(server, 1000, &error).isEmpty()) result = 9;
    CloseHandle(server);
    if (result) QTextStream(stderr) << "Vault pipe test " << result << " failed: " << error << " " << writerError << Qt::endl;
    return result;
}
