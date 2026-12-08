#include "SecureMemory.hpp"

#include <algorithm>
#include <atomic>
#include <limits>
#include <mutex>
#include <openssl/crypto.h>

#ifdef _WIN32
#include <windows.h>
#include <werapi.h>
#else
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace {
#ifdef _WIN32
std::atomic<std::size_t> gLockedBytes{0};
std::mutex gWorkingSetMutex;

bool ensureWindowsLockBudget(std::size_t additionalBytes, std::size_t headroomBytes) {
    std::lock_guard<std::mutex> guard(gWorkingSetMutex);
    SIZE_T currentMinimum = 0;
    SIZE_T currentMaximum = 0;
    if (!GetProcessWorkingSetSize(GetCurrentProcess(), &currentMinimum, &currentMaximum)) return false;

    const std::size_t locked = gLockedBytes.load(std::memory_order_relaxed);
    if (additionalBytes > std::numeric_limits<std::size_t>::max() - locked ||
        headroomBytes > std::numeric_limits<std::size_t>::max() - locked - additionalBytes) return false;
    const std::size_t required = locked + additionalBytes + headroomBytes;
    constexpr std::size_t minimumFloor = 16U * 1024U * 1024U;
    constexpr std::size_t maximumFloor = 64U * 1024U * 1024U;
    constexpr std::size_t maximumSlack = 32U * 1024U * 1024U;
    const SIZE_T desiredMinimum = static_cast<SIZE_T>(std::max<std::size_t>({required, minimumFloor, static_cast<std::size_t>(currentMinimum)}));
    const std::size_t desiredMaximumValue = std::max<std::size_t>({maximumFloor, static_cast<std::size_t>(currentMaximum), static_cast<std::size_t>(desiredMinimum) + maximumSlack});
    const SIZE_T desiredMaximum = static_cast<SIZE_T>(desiredMaximumValue);
    return SetProcessWorkingSetSize(GetCurrentProcess(), desiredMinimum, desiredMaximum) != FALSE;
}
#endif

std::size_t pageSize() {
#ifdef _WIN32
    SYSTEM_INFO information{};
    GetSystemInfo(&information);
    return std::max<std::size_t>(4096, information.dwPageSize);
#else
    const long value = sysconf(_SC_PAGESIZE);
    return value > 0 ? static_cast<std::size_t>(value) : 4096;
#endif
}
}

SecureMemory::SecureMemory(std::size_t size) {
    allocate(size);
}

SecureMemory::~SecureMemory() {
    release();
}

SecureMemory::SecureMemory(SecureMemory&& other) noexcept
    : mapping_(other.mapping_), data_(other.data_), mappingSize_(other.mappingSize_), usableSize_(other.usableSize_), requestedSize_(other.requestedSize_), locked_(other.locked_) {
    other.mapping_ = nullptr;
    other.data_ = nullptr;
    other.mappingSize_ = 0;
    other.usableSize_ = 0;
    other.requestedSize_ = 0;
    other.locked_ = false;
}

SecureMemory& SecureMemory::operator=(SecureMemory&& other) noexcept {
    if (this == &other) return *this;
    release();
    mapping_ = other.mapping_;
    data_ = other.data_;
    mappingSize_ = other.mappingSize_;
    usableSize_ = other.usableSize_;
    requestedSize_ = other.requestedSize_;
    locked_ = other.locked_;
    other.mapping_ = nullptr;
    other.data_ = nullptr;
    other.mappingSize_ = 0;
    other.usableSize_ = 0;
    other.requestedSize_ = 0;
    other.locked_ = false;
    return *this;
}

bool SecureMemory::allocate(std::size_t size) {
    release();
    if (size == 0 || size > 1024U * 1024U) return false;
    const std::size_t page = pageSize();
    if (size > std::numeric_limits<std::size_t>::max() - page + 1) return false;
    const std::size_t usable = ((size + page - 1) / page) * page;
    if (usable > std::numeric_limits<std::size_t>::max() - 2 * page) return false;
    const std::size_t total = usable + 2 * page;
#ifdef _WIN32
    void* mapping = VirtualAlloc(nullptr, total, MEM_RESERVE, PAGE_NOACCESS);
    if (!mapping) return false;
    auto* middle = static_cast<std::uint8_t*>(mapping) + page;
    if (!VirtualAlloc(middle, usable, MEM_COMMIT, PAGE_READWRITE)) {
        VirtualFree(mapping, 0, MEM_RELEASE);
        return false;
    }
    // VirtualLock is constrained by the process minimum working-set size on
    // Windows.  The vault keeps every secret page locked, so a default process
    // working set can exhaust that quota after only a handful of ML-KEM /
    // ratchet allocations even though plenty of physical memory remains.
    // Reserve a bounded lock budget before the first attempt and grow it once
    // more if Windows still reports a quota failure.
    ensureWindowsLockBudget(usable, 8U * 1024U * 1024U);
    bool locked = VirtualLock(middle, usable) != 0;
    if (!locked) {
        ensureWindowsLockBudget(usable, 32U * 1024U * 1024U);
        locked = VirtualLock(middle, usable) != 0;
    }
    if (!locked) {
        cleanse(middle, usable);
        VirtualFree(mapping, 0, MEM_RELEASE);
        return false;
    }
    gLockedBytes.fetch_add(usable, std::memory_order_relaxed);
#else
    void* mapping = mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return false;
    auto* middle = static_cast<std::uint8_t*>(mapping) + page;
    if (mprotect(middle, usable, PROT_READ | PROT_WRITE) != 0) {
        munmap(mapping, total);
        return false;
    }
#ifdef MADV_DONTDUMP
    madvise(middle, usable, MADV_DONTDUMP);
#endif
#ifdef MADV_WIPEONFORK
    madvise(middle, usable, MADV_WIPEONFORK);
#endif
    const bool locked = mlock(middle, usable) == 0;
    if (!locked) {
        cleanse(middle, usable);
        mprotect(middle, usable, PROT_NONE);
        munmap(mapping, total);
        return false;
    }
#endif
    mapping_ = mapping;
    data_ = middle;
    mappingSize_ = total;
    usableSize_ = usable;
    requestedSize_ = size;
    locked_ = locked;
    cleanse(data_, usableSize_);
    return true;
}

void SecureMemory::release() {
    if (!mapping_) return;
    cleanse(data_, usableSize_);
#ifdef _WIN32
    DWORD previous = 0;
    VirtualProtect(data_, usableSize_, PAGE_NOACCESS, &previous);
    if (locked_) {
        VirtualUnlock(data_, usableSize_);
        const std::size_t current = gLockedBytes.load(std::memory_order_relaxed);
        if (current >= usableSize_) gLockedBytes.fetch_sub(usableSize_, std::memory_order_relaxed);
        else gLockedBytes.store(0, std::memory_order_relaxed);
    }
    VirtualFree(mapping_, 0, MEM_RELEASE);
#else
    if (locked_) munlock(data_, usableSize_);
    mprotect(data_, usableSize_, PROT_NONE);
    munmap(mapping_, mappingSize_);
#endif
    mapping_ = nullptr;
    data_ = nullptr;
    mappingSize_ = 0;
    usableSize_ = 0;
    requestedSize_ = 0;
    locked_ = false;
}

std::uint8_t* SecureMemory::data() { return data_; }
const std::uint8_t* SecureMemory::data() const { return data_; }
std::size_t SecureMemory::size() const { return requestedSize_; }
bool SecureMemory::empty() const { return data_ == nullptr || requestedSize_ == 0; }
bool SecureMemory::locked() const { return locked_; }

bool SecureMemory::hardenProcess() {
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    DWORD flags = WER_FAULT_REPORTING_NO_UI;
#ifdef WER_FAULT_REPORTING_FLAG_NOHEAP
    flags |= WER_FAULT_REPORTING_FLAG_NOHEAP;
#endif
    const bool crashUiDisabled = WerSetFlags(flags) == S_OK;
    const bool lockBudgetReady = ensureWindowsLockBudget(0, 16U * 1024U * 1024U);
    return crashUiDisabled && lockBudgetReady;
#else
    rlimit memoryLimit{};
    if (getrlimit(RLIMIT_MEMLOCK, &memoryLimit) == 0 && memoryLimit.rlim_cur < memoryLimit.rlim_max) {
        memoryLimit.rlim_cur = memoryLimit.rlim_max;
        setrlimit(RLIMIT_MEMLOCK, &memoryLimit);
    }
    rlimit coreLimit{};
    coreLimit.rlim_cur = 0;
    coreLimit.rlim_max = 0;
    const bool coreLimited = setrlimit(RLIMIT_CORE, &coreLimit) == 0;
    const bool nondumpable = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
    return coreLimited && nondumpable;
#endif
}

void SecureMemory::cleanse(void* data, std::size_t size) {
    if (!data || size == 0) return;
    OPENSSL_cleanse(data, size);
}
