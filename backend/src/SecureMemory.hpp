#pragma once

#include <cstddef>
#include <cstdint>

class SecureMemory final {
public:
    SecureMemory() = default;
    explicit SecureMemory(std::size_t size);
    ~SecureMemory();

    SecureMemory(const SecureMemory&) = delete;
    SecureMemory& operator=(const SecureMemory&) = delete;
    SecureMemory(SecureMemory&& other) noexcept;
    SecureMemory& operator=(SecureMemory&& other) noexcept;

    bool allocate(std::size_t size);
    void release();
    std::uint8_t* data();
    const std::uint8_t* data() const;
    std::size_t size() const;
    bool empty() const;
    bool locked() const;

    static bool hardenProcess();
    static void cleanse(void* data, std::size_t size);

private:
    void* mapping_ = nullptr;
    std::uint8_t* data_ = nullptr;
    std::size_t mappingSize_ = 0;
    std::size_t usableSize_ = 0;
    std::size_t requestedSize_ = 0;
    bool locked_ = false;
};
