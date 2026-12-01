cmake_minimum_required(VERSION 3.21)
project(AegisXII VERSION 2.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC)
    # Static runtime /MT for Release, /MTd for Debug (ensures standalone portability)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    # C4324 is expected for the cache-line-aligned shared ring buffer.
    add_compile_options(/W4 /WX /utf-8 /permissive- /wd4996 /wd4267 /wd4244 /wd4324)
    # Anti-Reverse-Engineering & Hardening (Release):
    # /GL - Whole Program Optimization (inlines across compilation units)
    # /guard:cf - Control Flow Guard (compiler side)
    # /Gy - Function-level linking (enables folding and stripping)
    # /GF - String pooling
    # /GS - Buffer security checks (stack canaries)
    add_compile_options("$<$<CONFIG:Release>:/GL;/guard:cf;/Gy;/GF;/GS>")
    # Linker hardening:
    # /LTCG - Link-Time Code Generation (flattens and obfuscates decompiled control flow)
    # /GUARD:CF - Linker Control Flow Guard enforcement
    # /OPT:REF - Strip unreferenced functions and data
    # /OPT:ICF - Fold identical COMDATs (confuses disassemblers)
    # /INCREMENTAL:NO - Non-incremental link
    add_link_options("$<$<CONFIG:Release>:/LTCG;/GUARD:CF;/OPT:REF;/OPT:ICF;/INCREMENTAL:NO>")
else()
    add_compile_options(-Wall -Wextra -Wpedantic -fstack-protector-strong)
    add_compile_definitions(_FORTIFY_SOURCE=2)
endif()

# ── Dependencies via FetchContent ──────────────────────────────────────────
include(FetchContent)

# JSON parsing for security-sensitive cloud policy documents. Pin the release
# archive by its published SHA-256 rather than trusting a movable tag.
FetchContent_Declare(nlohmann_json
    URL      https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
    URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa
)
FetchContent_MakeAvailable(nlohmann_json)

# SQLite3
FetchContent_Declare(sqlite3
    GIT_REPOSITORY https://github.com/azadkuh/sqlite-amalgamation.git
    # Pin to an immutable commit so clean builds resolve the same source.
    GIT_TAG        15d0ff10ebc7e7225eced1de84bb52137000899b
)
FetchContent_MakeAvailable(sqlite3)

# GLFW
set(GLFW_BUILD_DOCS OFF CACHE BOOL "" FORCE)
set(GLFW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(GLFW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_Declare(glfw
    GIT_REPOSITORY https://github.com/glfw/glfw.git
    GIT_TAG        7b6aead9fb88b3623e3b3725ebb42670cbe4c579
)
FetchContent_MakeAvailable(glfw)

# Dear ImGui
FetchContent_Declare(imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        6d948ab47ecf984239af01434f3ed03808dbf188
)
FetchContent_MakeAvailable(imgui)

# ── Include paths ──────────────────────────────────────────────────────────
include_directories(
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/backend/include
    ${CMAKE_SOURCE_DIR}/gui/src
    ${sqlite3_SOURCE_DIR}
    ${glfw_SOURCE_DIR}/include
    ${imgui_SOURCE_DIR}
    ${imgui_SOURCE_DIR}/backends
)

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
set(IMGUI_SOURCES
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_demo.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_glfw.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
)

file(GLOB BACKEND_SOURCES CONFIGURE_DEPENDS "backend/src/*.cpp")
file(GLOB_RECURSE GUI_SOURCES CONFIGURE_DEPENDS "gui/src/*.cpp")

set(SOURCES
    ${BACKEND_SOURCES}
    ${GUI_SOURCES}
    ${IMGUI_SOURCES}
)

# ── Executable ─────────────────────────────────────────────────────────────
if(WIN32)
    # Using WINDOWS subsystem hides the console window. 
    # For AegisXII, we might want it hidden when run normally (GUI pops up).
    enable_language(RC)
    add_executable(AegisXII WIN32 ${SOURCES} "${CMAKE_SOURCE_DIR}/backend/src/aegisxii.rc")
else()
    add_executable(AegisXII ${SOURCES})
endif()

# ── Linking ────────────────────────────────────────────────────────────────
find_package(Threads REQUIRED)
target_link_libraries(AegisXII PRIVATE Threads::Threads SQLite3 glfw nlohmann_json::nlohmann_json)

if(WIN32)
    if(MSVC)
        target_link_options(AegisXII PRIVATE "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
    endif()
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_link_options(AegisXII PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
    target_link_libraries(AegisXII PRIVATE ws2_32 iphlpapi psapi shell32 opengl32 wintrust bcrypt)
    target_compile_definitions(AegisXII PRIVATE _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS NOMINMAX)

    if(DEFINED WINDIVERT_DIR)
        target_include_directories(AegisXII PRIVATE "${WINDIVERT_DIR}/include")
        target_link_directories(AegisXII PRIVATE "${WINDIVERT_DIR}/x64")
        target_link_libraries(AegisXII PRIVATE WinDivert)
        target_compile_definitions(AegisXII PRIVATE HAVE_WINDIVERT)
    endif()
else()
    find_package(OpenGL REQUIRED)
    target_link_libraries(AegisXII PRIVATE OpenGL::GL)
endif()

option(ENABLE_FUZZING "Build Clang libFuzzer parser targets" OFF)
if(ENABLE_FUZZING AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "ENABLE_FUZZING requires a Clang C++ compiler with libFuzzer support")
endif()

find_package(OpenSSL)
if(OpenSSL_FOUND)
    target_link_libraries(AegisXII PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(AegisXII PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
endif()

# ══════════════════════════════════════════════════════════════════════════════
#  Platform-specific configuration
# ══════════════════════════════════════════════════════════════════════════════

if(WIN32)
    # ── Windows ─────────────────────────────────────────────────────────────
    message(STATUS "Platform: Windows")

    # Winsock2 (ws2_32) — always needed
    target_link_libraries(AegisXII PRIVATE ws2_32)

    # Windows Security & Cryptography APIs (privilege checks, DACL, DPAPI)
    target_link_libraries(AegisXII PRIVATE advapi32 crypt32 winhttp)

    # iphlpapi — GetExtendedTcpTable/GetExtendedUdpTable (process_monitor)
    target_link_libraries(AegisXII PRIVATE iphlpapi)

    # psapi — QueryFullProcessImageName (process_monitor, pipe client verification)
    target_link_libraries(AegisXII PRIVATE psapi)

    # shell32 — ShellExecuteW (open_browser in main.cpp)
    target_link_libraries(AegisXII PRIVATE shell32)

    # Optional static MinGW runtime. Keep the default dynamic runtime for
    # IDE-bundled toolchains unless a self-contained executable is requested.
    option(FIREWALL_STATIC_MINGW_RUNTIME "Link the MinGW runtime statically" OFF)
    if(MINGW)
        if(FIREWALL_STATIC_MINGW_RUNTIME)
            target_link_options(AegisXII PRIVATE -static -static-libgcc -static-libstdc++)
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
    target_include_directories(AegisXII PRIVATE "${WINDIVERT_DIR}/include")
    target_link_directories(AegisXII PRIVATE "${WINDIVERT_DIR}/x64")
    target_link_libraries(AegisXII PRIVATE WinDivert)
    target_compile_definitions(AegisXII PRIVATE HAVE_WINDIVERT)
    foreach(WINDIVERT_RUNTIME IN ITEMS WinDivert.dll WinDivert64.sys)
        add_custom_command(TARGET AegisXII POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${WINDIVERT_DIR}/x64/${WINDIVERT_RUNTIME}"
                "$<TARGET_FILE_DIR:AegisXII>/${WINDIVERT_RUNTIME}"
            VERBATIM)
    endforeach()

    # Windows needs _WIN32_WINNT set (Vista+ for Winsock features used)
    target_compile_definitions(AegisXII PRIVATE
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

    # Linux v1 is an enforcement product: don't produce a Linux binary that
    # can only observe traffic and silently appear to be a firewall.
    find_library(NFQ_LIB NAMES netfilter_queue)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_path(NFQ_INCLUDE_DIR NAMES libnetfilter_queue/libnetfilter_queue.h)
        if(NOT NFQ_LIB OR NOT NFQ_INCLUDE_DIR)
            message(FATAL_ERROR
                "Linux builds require libnetfilter_queue-dev (library and headers) for v1 enforcement. "
                "Install the package and configure again.")
        endif()
        message(STATUS "Found libnetfilter_queue: ${NFQ_LIB} — enforcement enabled")
        target_include_directories(AegisXII PRIVATE ${NFQ_INCLUDE_DIR})
        target_compile_definitions(AegisXII PRIVATE HAVE_NFQUEUE)
        target_link_libraries(AegisXII PRIVATE ${NFQ_LIB})
    else()
        message(STATUS "libnetfilter_queue not required on ${CMAKE_SYSTEM_NAME}")
    endif()

endif()


# ══════════════════════════════════════════════════════════════════════════════
# Build dashboard assets beside the executable.
# ══════════════════════════════════════════════════════════════════════════════

add_custom_target(firewall_runtime_assets
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/frontend/dashboard" "${CMAKE_BINARY_DIR}/dashboard"
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/backend/config" "${CMAKE_BINARY_DIR}/config"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/logs"
    COMMENT "Preparing firewall runtime assets"
)
add_dependencies(AegisXII firewall_runtime_assets)

if(WIN32)
    # Build the Windows setup from an install tree containing the executable,
    # its non-system DLL dependencies, runtime files, and frontend assets.
    install(TARGETS AegisXII RUNTIME DESTINATION .)
    install(DIRECTORY "${CMAKE_SOURCE_DIR}/backend/config/" DESTINATION config)
    install(DIRECTORY "${CMAKE_SOURCE_DIR}/frontend/dashboard/" DESTINATION dashboard)

    # Make Visual C++ runtime DLLs available app-local on clean Windows hosts.
    set(CMAKE_INSTALL_SYSTEM_RUNTIME_DESTINATION .)
    include(InstallRequiredSystemLibraries)
endif()

# ══════════════════════════════════════════════════════════════════════════════
#  Tests
# ══════════════════════════════════════════════════════════════════════════════
include(CTest)
if(BUILD_TESTING)
    FetchContent_Declare(googletest
        URL      https://github.com/google/googletest/releases/download/v1.18.0/googletest-1.18.0.tar.gz
        URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    set(ENGINE_TEST_SOURCES
        backend/src/packet.cpp
        backend/src/rule_engine.cpp
        backend/src/traffic_shaper.cpp
        backend/src/dpi_engine.cpp
        backend/src/port_scan_detector.cpp
        backend/src/diode_threat_engine.cpp
        backend/src/diode_streamer.cpp
    )
    add_executable(test_engine backend/tests/test_engine.cpp ${ENGINE_TEST_SOURCES})
    target_link_libraries(test_engine PRIVATE Threads::Threads)
    add_test(NAME rule_engine_test COMMAND test_engine)

    add_executable(test_packet backend/tests/test_packet.cpp backend/src/packet.cpp)
    target_link_libraries(test_packet PRIVATE GTest::gtest_main)
    add_test(NAME packet_parser_test COMMAND test_packet)

    add_executable(test_launch_coordinator
        backend/tests/test_launch_coordinator.cpp
        gui/src/launch_coordinator.cpp
        gui/src/ipc_client/ipc_client.cpp
    )
    target_link_libraries(test_launch_coordinator PRIVATE GTest::gtest_main)
    add_test(NAME launch_coordinator_test COMMAND test_launch_coordinator)

    add_executable(test_ledger backend/tests/test_chain_ledger.cpp)
    target_link_libraries(test_ledger PRIVATE Threads::Threads GTest::gtest_main)
    add_test(NAME chain_ledger_recovery_test COMMAND test_ledger)

    add_executable(test_traffic_shaper
        backend/tests/test_traffic_shaper.cpp
        backend/src/traffic_shaper.cpp
    )
    target_link_libraries(test_traffic_shaper PRIVATE Threads::Threads GTest::gtest_main)
    add_test(NAME traffic_shaper_test COMMAND test_traffic_shaper)

    add_executable(test_control_plane_config
        backend/tests/test_control_plane_config.cpp
        backend/src/config_parser.cpp
    )
    target_link_libraries(test_control_plane_config PRIVATE GTest::gtest_main nlohmann_json::nlohmann_json)
    add_test(NAME control_plane_config_test COMMAND test_control_plane_config)

    add_executable(test_threat_detection
        backend/tests/test_threat_detection.cpp
        backend/src/packet.cpp
        backend/src/diode_threat_engine.cpp
        backend/src/diode_streamer.cpp
    )
    target_compile_definitions(test_threat_detection PRIVATE FW_ENABLE_TEST_JA3_SIGNATURE)
    target_link_libraries(test_threat_detection PRIVATE Threads::Threads)
    add_test(NAME threat_detection_test COMMAND test_threat_detection)
    set_tests_properties(threat_detection_test PROPERTIES
        LABELS "diode;ai;threat-detection"
        TIMEOUT 60
    )

    add_executable(test_security
        backend/tests/test_security.cpp
        backend/src/packet.cpp
        backend/src/rule_engine.cpp
        backend/src/traffic_shaper.cpp
        backend/src/dpi_engine.cpp
        backend/src/port_scan_detector.cpp
        backend/src/config_parser.cpp
        backend/src/logger.cpp
        backend/src/ipc_server.cpp
        backend/src/updater.cpp
        backend/src/diode_threat_engine.cpp
        backend/src/diode_streamer.cpp
    )
    target_link_libraries(test_security PRIVATE Threads::Threads)
    add_test(NAME security_hardening_test COMMAND test_security)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(test_nfq_integration
            backend/tests/test_nfq_integration.cpp
            ${ENGINE_TEST_SOURCES}
            backend/src/nfq_capture.cpp
            backend/src/process_monitor.cpp
            backend/src/correlation_engine.cpp
            backend/src/local_graph_store.cpp
        )
        target_include_directories(test_nfq_integration PRIVATE ${NFQ_INCLUDE_DIR})
        target_compile_definitions(test_nfq_integration PRIVATE HAVE_NFQUEUE)
        target_link_libraries(test_nfq_integration PRIVATE
            Threads::Threads SQLite3 nlohmann_json::nlohmann_json ${NFQ_LIB}
        )
    endif()

    if(ENABLE_FUZZING)
        foreach(fuzz_target IN ITEMS packet_parser config_parser)
            add_executable(fuzz_${fuzz_target}
                backend/tests/fuzz_${fuzz_target}.cpp
            )
            if(fuzz_target STREQUAL "packet_parser")
                target_sources(fuzz_${fuzz_target} PRIVATE backend/src/packet.cpp)
            else()
                target_sources(fuzz_${fuzz_target} PRIVATE backend/src/config_parser.cpp)
            endif()
            target_compile_options(fuzz_${fuzz_target} PRIVATE
                -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
            )
            target_link_options(fuzz_${fuzz_target} PRIVATE
                -fsanitize=fuzzer,address,undefined
            )
        endforeach()
    endif()

    if(WIN32)
        target_link_libraries(test_engine PRIVATE ws2_32)
        target_link_libraries(test_packet PRIVATE ws2_32)
        target_link_libraries(test_control_plane_config PRIVATE ws2_32)
        target_link_libraries(test_threat_detection PRIVATE ws2_32)
        target_link_libraries(test_security PRIVATE ws2_32 advapi32 crypt32 winhttp iphlpapi psapi)
    endif()
endif()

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
    message(STATUS "  Linux      : NFQUEUE enforcement required")
    message(STATUS "")
    message(STATUS "  Before daemon start (queues IPv4 and blocks IPv6):")
    message(STATUS "    sudo bash ./scripts/linux-nfq-guard.sh install")
    message(STATUS "  Then: cd cmake-build-debug && sudo ./firewall")
endif()
message(STATUS "════════════════════════════════════════════")
