#include "VaultSandbox.hpp"

#include <QFileInfo>
#include <QJsonObject>
#include <QtGlobal>

#ifdef _WIN32
#include <windows.h>
#include <processthreadsapi.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#if __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#define GPQ_HAVE_LANDLOCK 1
#else
#define GPQ_HAVE_LANDLOCK 0
#endif
#endif

namespace {
#ifndef _WIN32
bool installNetworkDenyFilter() {
    const sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned int>(offsetof(struct seccomp_data, nr))),
#ifdef __NR_socket
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<unsigned int>(EPERM)),
#endif
#ifdef __NR_connect
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<unsigned int>(EPERM)),
#endif
#ifdef __NR_bind
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_bind, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<unsigned int>(EPERM)),
#endif
#ifdef __NR_listen
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_listen, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<unsigned int>(EPERM)),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    sock_fprog program{static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])), const_cast<sock_filter*>(filter)};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

bool applyLandlock(const QString& vaultPath) {
#if GPQ_HAVE_LANDLOCK
#ifndef __NR_landlock_create_ruleset
    return false;
#else
    const __u64 handled = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM;
    landlock_ruleset_attr ruleset{};
    ruleset.handled_access_fs = handled;
    const int rulesetFd = static_cast<int>(syscall(__NR_landlock_create_ruleset, &ruleset, sizeof(ruleset), 0));
    if (rulesetFd < 0) return false;
    const QByteArray directory = QFileInfo(vaultPath).absolutePath().toUtf8();
    const int directoryFd = open(directory.constData(), O_PATH | O_CLOEXEC);
    if (directoryFd < 0) {
        close(rulesetFd);
        return false;
    }
    landlock_path_beneath_attr rule{};
    rule.allowed_access = handled;
    rule.parent_fd = directoryFd;
    const bool added = syscall(__NR_landlock_add_rule, rulesetFd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == 0;
    close(directoryFd);
    const bool restricted = added && syscall(__NR_landlock_restrict_self, rulesetFd, 0) == 0;
    close(rulesetFd);
    return restricted;
#endif
#else
    Q_UNUSED(vaultPath);
    return false;
#endif
}
#endif
}

QJsonObject applyVaultSandbox(const QString& vaultPath) {
#ifdef _WIN32
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynamicCode{};
    dynamicCode.ProhibitDynamicCode = 1;
    const bool dynamicCodeSet = SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dynamicCode, sizeof(dynamicCode)) != FALSE;
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extensionPoints{};
    extensionPoints.DisableExtensionPoints = 1;
    const bool extensionPointsSet = SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &extensionPoints, sizeof(extensionPoints)) != FALSE;
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY signatures{};
    signatures.MicrosoftSignedOnly = 0;
    signatures.StoreSignedOnly = 0;
    bool restricted = false;
    bool appContainer = false;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        restricted = IsTokenRestricted(token) != FALSE;
        DWORD tokenIsAppContainer = 0;
        DWORD returned = 0;
        if (GetTokenInformation(token, TokenIsAppContainer, &tokenIsAppContainer, sizeof(tokenIsAppContainer), &returned)) appContainer = tokenIsAppContainer != 0;
        CloseHandle(token);
    }
    return {{"platform", "windows"}, {"restrictedToken", restricted}, {"appContainer", appContainer}, {"dynamicCodeDisabled", dynamicCodeSet}, {"extensionPointsDisabled", extensionPointsSet}, {"filesystemIsolation", appContainer}, {"networkSocketsBlocked", appContainer}};
#else
    rlimit zeroLimit{0, 0};
    const bool coreDisabled = setrlimit(RLIMIT_CORE, &zeroLimit) == 0;
    const bool noNewPrivileges = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
    const bool networkNamespace = unshare(CLONE_NEWNET) == 0;
    const bool ipcNamespace = unshare(CLONE_NEWIPC) == 0;
    const bool utsNamespace = unshare(CLONE_NEWUTS) == 0;
    const bool mountNamespace = unshare(CLONE_NEWNS) == 0;
    const bool filesystemRestricted = noNewPrivileges && applyLandlock(vaultPath);
    const bool networkSyscallsBlocked = noNewPrivileges && installNetworkDenyFilter();
    return {{"platform", "linux"}, {"noNewPrivileges", noNewPrivileges}, {"coreDumpsDisabled", coreDisabled}, {"networkNamespace", networkNamespace}, {"ipcNamespace", ipcNamespace}, {"utsNamespace", utsNamespace}, {"mountNamespace", mountNamespace}, {"seccompNetworkDeny", networkSyscallsBlocked}, {"filesystemIsolation", filesystemRestricted}, {"networkSocketsBlocked", networkNamespace || networkSyscallsBlocked}};
#endif
}
