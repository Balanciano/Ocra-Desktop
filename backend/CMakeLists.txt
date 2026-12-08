cmake_minimum_required(VERSION 3.24)

project(OcraBackend VERSION 1.0.43 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC OFF)
set(CMAKE_AUTORCC OFF)

if(WIN32)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN)
endif()

include(cmake/Sanitizers.cmake)
option(GPQ_BUILD_FUZZERS "Build libFuzzer targets" OFF)

find_package(Qt6 CONFIG REQUIRED COMPONENTS Core Network)
find_package(OpenSSL REQUIRED)
find_package(unofficial-argon2 CONFIG REQUIRED)
find_package(LibDataChannel CONFIG REQUIRED)
find_package(zstd CONFIG REQUIRED)
find_package(liboqs CONFIG QUIET)
find_package(OQS CONFIG QUIET)


set(ZSTD_LINK_TARGET "")
if(TARGET zstd::libzstd_shared)
    set(ZSTD_LINK_TARGET zstd::libzstd_shared)
elseif(TARGET zstd::libzstd_static)
    set(ZSTD_LINK_TARGET zstd::libzstd_static)
elseif(TARGET zstd::libzstd)
    set(ZSTD_LINK_TARGET zstd::libzstd)
else()
    message(FATAL_ERROR "A usable zstd CMake target was not found")
endif()

set(OQS_LINK_TARGET "")
if(TARGET OQS::oqs)
    set(OQS_LINK_TARGET OQS::oqs)
elseif(TARGET oqs)
    set(OQS_LINK_TARGET oqs)
elseif(TARGET liboqs)
    set(OQS_LINK_TARGET liboqs)
else()
    find_path(OQS_INCLUDE_DIR oqs/oqs.h REQUIRED)
    find_library(OQS_LIBRARY NAMES oqs liboqs REQUIRED)
    add_library(OcraOQS UNKNOWN IMPORTED)
    set_target_properties(OcraOQS PROPERTIES IMPORTED_LOCATION "${OQS_LIBRARY}" INTERFACE_INCLUDE_DIRECTORIES "${OQS_INCLUDE_DIR}")
    set(OQS_LINK_TARGET OcraOQS)
endif()

add_executable(OcraBackend
    src/main.cpp
    src/BackendBridge.cpp
    src/BackendBridge.hpp
    src/generated/IpcContracts.hpp
    src/AppConfig.cpp
    src/AppConfig.hpp
    src/SandboxPaths.cpp
    src/SandboxPaths.hpp
    src/CryptoSession.cpp
    src/CryptoSession.hpp
    src/PostCompromiseRatchet.cpp
    src/PostCompromiseRatchet.hpp
    src/NativeFrameParser.cpp
    src/NativeFrameParser.hpp
    src/DeviceIdentity.cpp
    src/DeviceIdentity.hpp
    src/SecureMemory.cpp
    src/SecureMemory.hpp
    src/VaultWindowsPipe.cpp
    src/VaultBrokerClient.cpp
    src/VaultBrokerClient.hpp
    src/NativeTorControl.cpp
    src/NativeTorControl.hpp
    src/PeerSession.cpp
    src/PeerSession.hpp
    src/session/SessionStateMachine.cpp
    src/session/HandshakeController.cpp
    src/session/SecureFrameCodec.cpp
    src/session/ChatProtocol.cpp
    src/session/TransferProtocol.cpp
    src/session/MediaProtocol.cpp
    src/session/LocalLinkProtocol.cpp
    src/session/HighPrivacyScheduler.cpp
    src/session/KeyRotationController.cpp
    src/session/PeerPolicyEnforcer.cpp
    src/session/SessionDiagnostics.cpp
)

add_executable(OcraVault
    src/vault_main.cpp
    src/VaultBrokerServer.cpp
    src/VaultBrokerServer.hpp
    src/VaultBrokerFrameCodec.cpp
    src/VaultBrokerFrameCodec.hpp
    src/VaultSandbox.cpp
    src/VaultSandbox.hpp
    src/VaultWindowsPipe.cpp
    src/VaultWindowsLauncher.cpp
    src/VaultWindowsLauncher.hpp
    src/SecureMemory.cpp
    src/SecureMemory.hpp
    src/SecureKeyVault.cpp
    src/SecureKeyVault.hpp
    src/PostCompromiseRatchet.cpp
    src/PostCompromiseRatchet.hpp
    src/NativeVaultOperations.cpp
    src/NativeVaultOperations.hpp
)

target_link_libraries(OcraVault PRIVATE
    Qt6::Core
    Qt6::Network
    OpenSSL::Crypto
    ${OQS_LINK_TARGET}
)

target_link_libraries(OcraBackend PRIVATE
    Qt6::Core
    Qt6::Network
    OpenSSL::Crypto
    unofficial::argon2::libargon2
    LibDataChannel::LibDataChannel
    ${ZSTD_LINK_TARGET}
    ${OQS_LINK_TARGET}
)

if(WIN32)
    target_link_libraries(OcraBackend PRIVATE Crypt32 Wer Userenv Advapi32)
    target_link_libraries(OcraVault PRIVATE Crypt32 Wer Userenv Advapi32)
    add_executable(OcraLauncher WIN32
        launcher/main.cpp
        launcher/OcraLauncher.rc
    )
    target_compile_definitions(OcraLauncher PRIVATE UNICODE _UNICODE)
    target_link_libraries(OcraLauncher PRIVATE Shell32)
    set_target_properties(OcraLauncher PROPERTIES OUTPUT_NAME "OcraLauncher")
    if(MSVC)
        set_property(TARGET OcraLauncher PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        target_compile_options(OcraLauncher PRIVATE /W4 /permissive- /EHsc)
    endif()
endif()

if(MSVC)
    target_compile_options(OcraBackend PRIVATE /W4 /permissive- /EHsc /we4062)
    target_compile_options(OcraVault PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(OcraBackend PRIVATE -Wall -Wextra -Wpedantic -Wswitch-enum -Werror=switch-enum)
    target_compile_options(OcraVault PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
    if(WIN32)
        add_executable(OcraVaultWindowsPipeTest tests/VaultWindowsPipeTest.cpp src/VaultWindowsPipe.cpp)
        target_include_directories(OcraVaultWindowsPipeTest PRIVATE src)
        target_link_libraries(OcraVaultWindowsPipeTest PRIVATE Qt6::Core Qt6::Network Userenv Advapi32)
        add_test(NAME OcraVaultWindowsPipeTest COMMAND OcraVaultWindowsPipeTest)
        set_tests_properties(OcraVaultWindowsPipeTest PROPERTIES TIMEOUT 15)
        add_executable(OcraVaultWindowsLauncherTest
            tests/VaultWindowsLauncherTest.cpp
            src/VaultWindowsPipe.cpp
            src/VaultWindowsLauncher.cpp
            src/SecureMemory.cpp
        )
        target_include_directories(OcraVaultWindowsLauncherTest PRIVATE src)
        target_link_libraries(OcraVaultWindowsLauncherTest PRIVATE Qt6::Core Qt6::Network OpenSSL::Crypto Userenv Advapi32 Wer)
        add_test(NAME OcraVaultWindowsLauncherTest COMMAND OcraVaultWindowsLauncherTest)
        set_tests_properties(OcraVaultWindowsLauncherTest PROPERTIES TIMEOUT 45)
        add_executable(OcraVaultBrokerWindowsTest
            tests/VaultBrokerWindowsTest.cpp
            src/VaultBrokerClient.cpp
            src/VaultWindowsPipe.cpp
            src/SecureMemory.cpp
        )
        target_include_directories(OcraVaultBrokerWindowsTest PRIVATE src)
        target_link_libraries(OcraVaultBrokerWindowsTest PRIVATE Qt6::Core Qt6::Network OpenSSL::Crypto Userenv Advapi32 Wer)
        add_dependencies(OcraVaultBrokerWindowsTest OcraVault)
        add_test(NAME OcraVaultBrokerWindowsTest COMMAND OcraVaultBrokerWindowsTest)
        set_tests_properties(OcraVaultBrokerWindowsTest PROPERTIES TIMEOUT 150)
    endif()
    add_executable(OcraCryptoTest
        tests/CryptoSessionTest.cpp
        src/CryptoSession.cpp
        src/CryptoSession.hpp
        src/PostCompromiseRatchet.cpp
        src/PostCompromiseRatchet.hpp
        src/VaultWindowsPipe.cpp
        src/VaultBrokerClient.cpp
        src/VaultBrokerClient.hpp
        src/SecureMemory.cpp
        src/SecureMemory.hpp
        src/NativeFrameParser.cpp
        src/NativeFrameParser.hpp
    )
    target_include_directories(OcraCryptoTest PRIVATE src)
    target_link_libraries(OcraCryptoTest PRIVATE Qt6::Core Qt6::Network OpenSSL::Crypto ${OQS_LINK_TARGET})
    if(MSVC)
        target_compile_options(OcraCryptoTest PRIVATE /W4 /permissive- /EHsc)
    else()
        target_compile_options(OcraCryptoTest PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    if(WIN32)
        target_link_libraries(OcraCryptoTest PRIVATE Userenv Advapi32 Wer)
    endif()
    add_test(NAME OcraCryptoTest COMMAND OcraCryptoTest)

    add_executable(OcraPostCompromiseRatchetTest
        tests/PostCompromiseRatchetTest.cpp
        src/PostCompromiseRatchet.cpp
        src/PostCompromiseRatchet.hpp
    )
    target_include_directories(OcraPostCompromiseRatchetTest PRIVATE src)
    target_link_libraries(OcraPostCompromiseRatchetTest PRIVATE Qt6::Core OpenSSL::Crypto)
    if(MSVC)
        target_compile_options(OcraPostCompromiseRatchetTest PRIVATE /W4 /permissive- /EHsc)
    else()
        target_compile_options(OcraPostCompromiseRatchetTest PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME OcraPostCompromiseRatchetTest COMMAND OcraPostCompromiseRatchetTest)

    add_executable(OcraTransferCodecTest
        tests/TransferCodecTest.cpp
    )
    target_link_libraries(OcraTransferCodecTest PRIVATE Qt6::Core ${ZSTD_LINK_TARGET})
    if(MSVC)
        target_compile_options(OcraTransferCodecTest PRIVATE /W4 /permissive- /EHsc)
    else()
        target_compile_options(OcraTransferCodecTest PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME OcraTransferCodecTest COMMAND OcraTransferCodecTest)

    add_executable(OcraSecureKeyVaultTest
        tests/SecureKeyVaultTest.cpp
        src/SecureMemory.cpp
        src/SecureMemory.hpp
        src/SecureKeyVault.cpp
        src/SecureKeyVault.hpp
    )
    target_include_directories(OcraSecureKeyVaultTest PRIVATE src)
    target_link_libraries(OcraSecureKeyVaultTest PRIVATE Qt6::Core OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(OcraSecureKeyVaultTest PRIVATE Crypt32 Wer)
    endif()
    if(MSVC)
        target_compile_options(OcraSecureKeyVaultTest PRIVATE /W4 /permissive- /EHsc)
    else()
        target_compile_options(OcraSecureKeyVaultTest PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME OcraSecureKeyVaultTest COMMAND OcraSecureKeyVaultTest)

    add_executable(OcraFrameParserTest
        tests/FrameParserTest.cpp
        src/NativeFrameParser.cpp
        src/NativeFrameParser.hpp
        src/VaultBrokerFrameCodec.cpp
        src/VaultBrokerFrameCodec.hpp
    )
    target_include_directories(OcraFrameParserTest PRIVATE src)
    target_link_libraries(OcraFrameParserTest PRIVATE Qt6::Core OpenSSL::Crypto)
    if(MSVC)
        target_compile_options(OcraFrameParserTest PRIVATE /W4 /permissive- /EHsc)
    else()
        target_compile_options(OcraFrameParserTest PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME OcraFrameParserTest COMMAND OcraFrameParserTest)
endif()

foreach(GPQ_SANITIZED_TARGET OcraBackend OcraVault OcraVaultWindowsPipeTest OcraVaultBrokerWindowsTest OcraCryptoTest OcraTransferCodecTest OcraSecureKeyVaultTest OcraFrameParserTest OcraPostCompromiseRatchetTest)
    if(TARGET ${GPQ_SANITIZED_TARGET})
        gpq_enable_sanitizers(${GPQ_SANITIZED_TARGET})
    endif()
endforeach()

if(GPQ_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "GPQ_BUILD_FUZZERS requires Clang with libFuzzer support")
    endif()
    add_executable(OcraNativeFrameParserFuzz
        fuzz/NativeFrameParserFuzz.cpp
        src/NativeFrameParser.cpp
        src/NativeFrameParser.hpp
    )
    target_include_directories(OcraNativeFrameParserFuzz PRIVATE src)
    target_link_libraries(OcraNativeFrameParserFuzz PRIVATE Qt6::Core)
    target_compile_options(OcraNativeFrameParserFuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(OcraNativeFrameParserFuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)

    add_executable(OcraVaultBrokerFrameFuzz
        fuzz/VaultBrokerAuthenticatedFrameFuzz.cpp
        src/VaultBrokerFrameCodec.cpp
        src/VaultBrokerFrameCodec.hpp
    )
    target_include_directories(OcraVaultBrokerFrameFuzz PRIVATE src)
    target_link_libraries(OcraVaultBrokerFrameFuzz PRIVATE Qt6::Core OpenSSL::Crypto)
    target_compile_options(OcraVaultBrokerFrameFuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(OcraVaultBrokerFrameFuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
endif()
