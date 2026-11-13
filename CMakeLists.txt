cmake_minimum_required(VERSION 3.20)
project(Firewall VERSION 2.0 LANGUAGES CXX)

# ── C++17 ──────────────────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ── Compiler warnings ──────────────────────────────────────────────────────
if(MSVC)
    add_compile_options(/W4 /WX- /utf-8 /permissive-)
    # Suppress common warnings from third-party headers (httplib)
    add_compile_options(/wd4996 /wd4267 /wd4244)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# ── Include paths ──────────────────────────────────────────────────────────
include_directories(${CMAKE_SOURCE_DIR}/backend/include)

# ── AddressSanitizer (ASan) ────────────────────────────────────────────────
option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
if(ENABLE_ASAN)
    message(STATUS "AddressSanitizer enabled for extreme fuzzing/memory detection")
    if(MSVC)
        add_compile_options(/fsanitize=address)
    else()
        add_compile_options(-fsanitize=address -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address)
    endif()
endif()

# ── Source files ───────────────────────────────────────────────────────────
set(SOURCES
    backend/src/main.cpp
    backend/src/packet.cpp
    backend/src/rule_engine.cpp
    backend/src/logger.cpp
    backend/src/config_parser.cpp
    backend/src/nfq_capture.cpp
    backend/src/api_server.cpp
    backend/src/process_monitor.cpp
    backend/src/dpi_engine.cpp
    backend/src/port_scan_detector.cpp
    backend/src/diode_threat_engine.cpp
    backend/src/diode_streamer.cpp
    backend/src/ipc_server.cpp
    backend/src/updater.cpp
)

# ── Executable ─────────────────────────────────────────────────────────────
# WIN32 keyword → /SUBSYSTEM:WINDOWS — suppresses the console window on Windows.
# The firewall runs silently; the dashboard opens in the browser automatically.
if(WIN32)
    add_executable(firewall WIN32 ${SOURCES})
else()
    add_executable(firewall ${SOURCES})
endif()

# ── Threads ────────────────────────────────────────────────────────────────
find_package(Threads REQUIRED)
target_link_libraries(firewall PRIVATE Threads::Threads)

# ── OpenSSL (Optional for HTTPS API Server) ────────────────────────────────
find_package(OpenSSL)
if(OpenSSL_FOUND)
    message(STATUS "Found OpenSSL: Enabling HTTPS API Server")
    target_link_libraries(firewall PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(firewall PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
else()
    message(STATUS "OpenSSL NOT found: API Server will run in HTTP mode")
endif()

# ══════════════════════════════════════════════════════════════════════════════
#  Platform-specific configuration
# ══════════════════════════════════════════════════════════════════════════════

if(WIN32)
    # ── Windows ─────────────────────────────────────────────────────────────
    message(STATUS "Platform: Windows")

    # Winsock2 (ws2_32) — always needed
    target_link_libraries(firewall PRIVATE ws2_32)

    # Windows Security & Cryptography APIs (privilege checks, DACL, DPAPI)
    target_link_libraries(firewall PRIVATE advapi32 crypt32 winhttp)

    # iphlpapi — GetExtendedTcpTable/GetExtendedUdpTable (process_monitor)
    target_link_libraries(firewall PRIVATE iphlpapi)

    # psapi — QueryFullProcessImageName (process_monitor, pipe client verification)
    target_link_libraries(firewall PRIVATE psapi)

    # shell32 — ShellExecuteW (open_browser in main.cpp)
    target_link_libraries(firewall PRIVATE shell32)

    # Optional static MinGW runtime. Keep the default dynamic runtime for
    # IDE-bundled toolchains unless a self-contained executable is requested.
    option(FIREWALL_STATIC_MINGW_RUNTIME "Link the MinGW runtime statically" OFF)
    if(MINGW)
        if(FIREWALL_STATIC_MINGW_RUNTIME)
            target_link_options(firewall PRIVATE -static -static-libgcc -static-libstdc++)
            message(STATUS "Toolchain: MinGW-w64 (static runtime)")
        else()
            message(STATUS "Toolchain: MinGW-w64 (default runtime)")
        endif()
    endif()

    # Windows capture is enforcement-only. Prefer the bundled, versioned
    # dependency; allow an explicit override for controlled deployments.
    if(NOT WINDIVERT_DIR)
        set(WINDIVERT_DIR "${CMAKE_SOURCE_DIR}/third_party/WinDivert/WinDivert-2.2.2-A"
            CACHE PATH "Directory containing the WinDivert distribution")
    endif()
    if(NOT EXISTS "${WINDIVERT_DIR}/include/windivert.h" OR
       NOT EXISTS "${WINDIVERT_DIR}/x64/WinDivert.dll" OR
       NOT EXISTS "${WINDIVERT_DIR}/x64/WinDivert.lib" OR
       NOT EXISTS "${WINDIVERT_DIR}/x64/WinDivert64.sys")
        message(FATAL_ERROR "WinDivert is required for Windows enforcement. Set WINDIVERT_DIR to a complete x64 WinDivert distribution.")
    endif()
    message(STATUS "WinDivert enforcement backend: ${WINDIVERT_DIR}")
    target_include_directories(firewall PRIVATE "${WINDIVERT_DIR}/include")
    target_link_directories(firewall PRIVATE "${WINDIVERT_DIR}/x64")
    target_link_libraries(firewall PRIVATE WinDivert)
    target_compile_definitions(firewall PRIVATE HAVE_WINDIVERT)
    foreach(WINDIVERT_RUNTIME IN ITEMS WinDivert.dll WinDivert64.sys)
        add_custom_command(TARGET firewall POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${WINDIVERT_DIR}/x64/${WINDIVERT_RUNTIME}"
                "$<TARGET_FILE_DIR:firewall>/${WINDIVERT_RUNTIME}"
            VERBATIM)
    endforeach()

    # Windows needs _WIN32_WINNT set (Vista+ for Winsock features used)
    target_compile_definitions(firewall PRIVATE
        _WIN32_WINNT=0x0A00   # Windows 10+ (required by httplib.h)
        _CRT_SECURE_NO_WARNINGS
    )

    # Make CLion-bundled MinGW executables launchable from the build
    # directory by placing their runtime DLLs beside the .exe files.
    if(MINGW)
        get_filename_component(MINGW_BIN_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
        foreach(RUNTIME_DLL IN ITEMS libwinpthread-1.dll libgcc_s_seh-1.dll libstdc++-6.dll)
            if(EXISTS "${MINGW_BIN_DIR}/${RUNTIME_DLL}")
                configure_file("${MINGW_BIN_DIR}/${RUNTIME_DLL}"
                               "${CMAKE_BINARY_DIR}/${RUNTIME_DLL}" COPYONLY)
            endif()
        endforeach()
    endif()

else()
    # ── Linux / macOS ────────────────────────────────────────────────────────
    message(STATUS "Platform: ${CMAKE_SYSTEM_NAME}")

    # libnetfilter_queue (optional — enables real blocking on Linux)
    find_library(NFQ_LIB NAMES netfilter_queue)
    if(NFQ_LIB)
        message(STATUS "Found libnetfilter_queue: ${NFQ_LIB} — real blocking enabled")
        target_compile_definitions(firewall PRIVATE HAVE_NFQUEUE)
        target_link_libraries(firewall PRIVATE ${NFQ_LIB})
    else()
        message(FATAL_ERROR "libnetfilter_queue is required for Linux enforcement. Install libnetfilter-queue-dev and reconfigure.")
    endif()

endif()

# ══════════════════════════════════════════════════════════════════════════════
#  Build assets (config + dashboard copied next to the executable)
# ══════════════════════════════════════════════════════════════════════════════
file(COPY ${CMAKE_SOURCE_DIR}/backend/config DESTINATION ${CMAKE_BINARY_DIR})
file(COPY ${CMAKE_SOURCE_DIR}/frontend/dashboard DESTINATION ${CMAKE_BINARY_DIR})
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/logs)
# Phase 2: cloud control plane bootstrap config
if(EXISTS "${CMAKE_SOURCE_DIR}/backend/config/cloud_config.json")
    file(COPY "${CMAKE_SOURCE_DIR}/backend/config/cloud_config.json"
         DESTINATION "${CMAKE_BINARY_DIR}/config")
endif()

# ══════════════════════════════════════════════════════════════════════════════
#  Testing
# ══════════════════════════════════════════════════════════════════════════════
enable_testing()
add_executable(test_engine backend/tests/test_engine.cpp backend/src/packet.cpp backend/src/rule_engine.cpp backend/src/dpi_engine.cpp backend/src/port_scan_detector.cpp backend/src/diode_threat_engine.cpp backend/src/diode_streamer.cpp)
if(WIN32)
    target_link_libraries(test_engine PRIVATE ws2_32)
endif()
target_include_directories(test_engine PRIVATE ${CMAKE_SOURCE_DIR}/backend/include)
target_link_libraries(test_engine PRIVATE Threads::Threads)
add_test(NAME rule_engine_test COMMAND test_engine)

# ── Diode Threat Detection Unit Tests ──────────────────────────────────────
add_executable(test_threat_detection
    backend/tests/test_threat_detection.cpp
    backend/src/packet.cpp
    backend/src/diode_threat_engine.cpp
    backend/src/diode_streamer.cpp
)
target_compile_definitions(test_threat_detection PRIVATE FW_ENABLE_TEST_JA3_SIGNATURE)
if(WIN32)
    target_link_libraries(test_threat_detection PRIVATE ws2_32)
endif()
target_include_directories(test_threat_detection PRIVATE ${CMAKE_SOURCE_DIR}/backend/include)
target_link_libraries(test_threat_detection PRIVATE Threads::Threads)
add_test(NAME threat_detection_test COMMAND test_threat_detection)
set_tests_properties(threat_detection_test PROPERTIES
    LABELS "diode;ai;threat-detection"
    TIMEOUT 60
)

# ── Security & Hardening Unit Tests ────────────────────────────────────────
add_executable(test_security
    backend/tests/test_security.cpp
    backend/src/packet.cpp
    backend/src/rule_engine.cpp
    backend/src/dpi_engine.cpp
    backend/src/port_scan_detector.cpp
    backend/src/diode_threat_engine.cpp
    backend/src/diode_streamer.cpp
    backend/src/config_parser.cpp
    backend/src/logger.cpp
    backend/src/ipc_server.cpp
    backend/src/updater.cpp
)
if(WIN32)
    target_link_libraries(test_security PRIVATE ws2_32 advapi32 crypt32 winhttp psapi)
endif()
target_include_directories(test_security PRIVATE ${CMAKE_SOURCE_DIR}/backend/include)
target_link_libraries(test_security PRIVATE Threads::Threads)
add_test(NAME security_hardening_test COMMAND test_security)

# ── Summary ────────────────────────────────────────────────────────────────
message(STATUS "")
message(STATUS "════════════════════════════════════════════")
message(STATUS " Firewall v2  build summary")
message(STATUS "════════════════════════════════════════════")
message(STATUS "  Build type : ${CMAKE_BUILD_TYPE}")
message(STATUS "  Compiler   : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  Standard   : C++${CMAKE_CXX_STANDARD}")
message(STATUS "")
message(STATUS "  Phase 2 Architecture:")
message(STATUS "    Pillar 1 ─ Port Demux (WinDivert DPI interceptor)")
message(STATUS "    Pillar 2 ─ BVUDP Batch-Verified UDP protocol stack")
message(STATUS "    Pillar 3 ─ Cloud Control Plane client")
message(STATUS "    Pillar 4 ─ Tamper-Proof Hash-Chain Ledger")
message(STATUS "    Crypto   ─ SHA-256 (header-only, zero deps)")
if(WIN32)
    message(STATUS "  Windows    : WinDivert IPv4 enforcement (IPv6 blocked until supported)")
    message(STATUS "  Linux      : Netfilter NFQUEUE enforcement")
    message(STATUS "")
    message(STATUS "  Run as Administrator in PowerShell:")
    message(STATUS "    cd cmake-build-debug")
    message(STATUS "    .\\firewall.exe")
    message(STATUS "  Cloud endpoint: set AEGIS_CONTROL_URL=http://your-api/config")
else()
    message(STATUS "  Linux      : NFQ mode available")
    message(STATUS "")
    message(STATUS "  iptables setup (run once before daemon):")
    message(STATUS "    sudo iptables -I INPUT   -j NFQUEUE --queue-num 0")
    message(STATUS "    sudo iptables -I OUTPUT  -j NFQUEUE --queue-num 0")
    message(STATUS "    sudo iptables -I FORWARD -j NFQUEUE --queue-num 0")
    message(STATUS "  Then: cd cmake-build-debug && sudo ./firewall")
endif()
message(STATUS "════════════════════════════════════════════")
