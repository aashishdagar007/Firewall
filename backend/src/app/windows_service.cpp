#include "platform.hpp"
#include "runtime.hpp"
#include "shared/messages.h"
#include "logger.hpp"
#include <windows.h>
#include <winsvc.h>
#include <string>
#include <fstream>

namespace fw::app {
#ifdef _WIN32
#ifdef _WIN32
// ──────────────────────────────────────────────────────────────
// Windows SCM Integration
// ──────────────────────────────────────────────────────────────
SERVICE_STATUS        g_ServiceStatus = {};
SERVICE_STATUS_HANDLE g_StatusHandle = NULL;

static void WINAPI ServiceCtrlHandler(DWORD CtrlCode) {
    if (CtrlCode == SERVICE_CONTROL_STOP) {
        g_ServiceStatus.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_StatusHandle, &g_ServiceStatus);
        fw::app::request_stop(); // Stop capture and exit loop
    }
}

static void WINAPI ServiceMain(DWORD /* argc */, LPTSTR* /* argv */) {
    g_StatusHandle = RegisterServiceCtrlHandlerA("AegisXII", ServiceCtrlHandler);
    if (!g_StatusHandle) return;

    // Windows services start with System32 as their working directory. All
    // runtime assets (config, dashboard, and logs) are installed beside the
    // executable, so use that directory before starting the backend.
    char executable_path[MAX_PATH] = {};
    const DWORD executable_path_size =
        GetModuleFileNameA(nullptr, executable_path, static_cast<DWORD>(sizeof(executable_path)));
    if (executable_path_size > 0 && executable_path_size < static_cast<DWORD>(sizeof(executable_path))) {
        char* separator = std::strrchr(executable_path, '\\');
        if (separator) {
            *separator = '\0';
            SetCurrentDirectoryA(executable_path);
        }
    }

    g_ServiceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ServiceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ServiceStatus.dwCurrentState = SERVICE_START_PENDING;
    g_ServiceStatus.dwControlsAccepted = 0;
    g_ServiceStatus.dwWin32ExitCode = NO_ERROR;
    g_ServiceStatus.dwCheckPoint = 1;
    g_ServiceStatus.dwWaitHint = 30000;
    SetServiceStatus(g_StatusHandle, &g_ServiceStatus);

    const int service_exit_code = fw::app::run_core_service([]() {
        g_ServiceStatus.dwCurrentState = SERVICE_RUNNING;
        g_ServiceStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP;
        g_ServiceStatus.dwCheckPoint = 0;
        g_ServiceStatus.dwWaitHint = 0;
        SetServiceStatus(g_StatusHandle, &g_ServiceStatus);
    });

    g_ServiceStatus.dwCurrentState = SERVICE_STOPPED;
    g_ServiceStatus.dwControlsAccepted = 0;
    g_ServiceStatus.dwCheckPoint = 0;
    g_ServiceStatus.dwWaitHint = 0;
    if (service_exit_code != 0) {
        g_ServiceStatus.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_ServiceStatus.dwServiceSpecificExitCode = static_cast<DWORD>(service_exit_code);
    } else {
        g_ServiceStatus.dwWin32ExitCode = NO_ERROR;
        g_ServiceStatus.dwServiceSpecificExitCode = 0;
    }
    SetServiceStatus(g_StatusHandle, &g_ServiceStatus);
}

static DWORD g_service_install_error = ERROR_SUCCESS;
static DWORD g_service_install_stage = 0;

static bool InstallService() {
    g_service_install_stage = 1; // OpenSCManager
    SC_HANDLE hSCManager = OpenSCManager(NULL, NULL,
                                         SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!hSCManager) {
        g_service_install_error = GetLastError();
        return false;
    }

    g_service_install_stage = 2; // Resolve the installed executable path
    char path[MAX_PATH] = {};
    const DWORD path_length = GetModuleFileNameA(NULL, path, MAX_PATH);
    if (path_length == 0 || path_length >= MAX_PATH) {
        g_service_install_error = path_length == 0 ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
        CloseServiceHandle(hSCManager);
        return false;
    }
    std::string binPath = std::string("\"") + path + "\" --service";

    g_service_install_stage = 3; // Protect the service binary, config, and data directory (best effort).
    std::string install_directory(path);
    const size_t separator = install_directory.find_last_of("\\/");
    if (separator != std::string::npos) install_directory.resize(separator);
    apply_strict_install_directory_security(install_directory);
    apply_strict_install_directory_security(install_directory + "\\logs", true);

    g_service_install_stage = 4; // CreateService
    SC_HANDLE hService = CreateServiceA(
        hSCManager, "AegisXII", "Aegis XII Firewall Service",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binPath.c_str(), NULL, NULL, NULL, NULL, NULL
    );

    // Installer upgrades can encounter the service created by an earlier
    // installation. Point that service at this installation instead of
    // reporting ERROR_SERVICE_EXISTS as a fatal registration failure.
    if (!hService && GetLastError() == ERROR_SERVICE_EXISTS) {
        g_service_install_stage = 5; // Open and update an existing service.
        hService = OpenServiceA(hSCManager, "AegisXII",
                                SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS);
        if (!hService) {
            g_service_install_error = GetLastError();
            CloseServiceHandle(hSCManager);
            return false;
        }
        if (!ChangeServiceConfigA(hService, SERVICE_NO_CHANGE,
                                  SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                  binPath.c_str(), NULL, NULL, NULL, NULL,
                                  NULL, "Aegis XII Firewall Service")) {
            g_service_install_error = GetLastError();
            CloseServiceHandle(hService);
            CloseServiceHandle(hSCManager);
            return false;
        }
    }

    if (hService) {
        CloseServiceHandle(hService);
        CloseServiceHandle(hSCManager);
        return true;
    }
    g_service_install_error = GetLastError();
    CloseServiceHandle(hSCManager);
    return false;
}

static int run_service_install() {
    if (InstallService()) return 0;

    char message[512] = {};
    const DWORD message_length = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, g_service_install_error, 0, message,
        static_cast<DWORD>(sizeof(message)), nullptr);
    char temp_path[MAX_PATH] = {};
    const DWORD temp_path_length = GetTempPathA(
        static_cast<DWORD>(sizeof(temp_path)), temp_path);
    if (temp_path_length > 0 && temp_path_length < sizeof(temp_path)) {
        std::ofstream log(std::string(temp_path) + "AegisXII-service-install.log", std::ios::trunc);
        log << "Windows service registration failed. Win32 error "
            << g_service_install_error;
        if (message_length > 0) log << ": " << message;
        log << '\n';
    }
    return g_service_install_error == ERROR_SUCCESS
        ? ERROR_GEN_FAILURE
        : static_cast<int>(g_service_install_stage * 1000 + g_service_install_error);
}

static int run_service_uninstall() {
    SC_HANDLE hSCManager = OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hSCManager) return static_cast<int>(GetLastError());

    SC_HANDLE hService = OpenServiceA(
        hSCManager, "AegisXII",
        SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!hService) {
        const DWORD error = GetLastError();
        CloseServiceHandle(hSCManager);
        // If another uninstaller has only marked the service for deletion,
        // it may still be running. Refuse to let Inno remove its image until
        // the SCM reports that the service is actually gone.
        return error == ERROR_SERVICE_DOES_NOT_EXIST
            ? 0 : static_cast<int>(error);
    }

    const ULONGLONG deadline = GetTickCount64() + 30000;
    bool stop_requested = false;
    DWORD result = ERROR_SUCCESS;
    for (;;) {
        SERVICE_STATUS_PROCESS status{};
        DWORD bytes_needed = 0;
        if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO,
                                  reinterpret_cast<LPBYTE>(&status),
                                  sizeof(status), &bytes_needed)) {
            result = GetLastError();
            break;
        }
        if (status.dwCurrentState == SERVICE_STOPPED) break;

        const bool transitional =
            status.dwCurrentState == SERVICE_START_PENDING ||
            status.dwCurrentState == SERVICE_STOP_PENDING ||
            status.dwCurrentState == SERVICE_CONTINUE_PENDING ||
            status.dwCurrentState == SERVICE_PAUSE_PENDING;
        if (!transitional && !stop_requested) {
            SERVICE_STATUS ignored{};
            if (!ControlService(hService, SERVICE_CONTROL_STOP, &ignored)) {
                result = GetLastError();
                if (result != ERROR_SERVICE_NOT_ACTIVE) break;
            } else {
                stop_requested = true;
            }
        }

        if (GetTickCount64() >= deadline) {
            result = ERROR_TIMEOUT;
            break;
        }
        Sleep(250);
    }

    if (result == ERROR_SUCCESS && !DeleteService(hService)) {
        result = GetLastError();
        if (result == ERROR_SERVICE_MARKED_FOR_DELETE) result = ERROR_SUCCESS;
    }
    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);
    return static_cast<int>(result);
}
#endif
int run_service_dispatch() {
    SERVICE_TABLE_ENTRYA service_table[] = {
        {const_cast<LPSTR>("AegisXII"), ServiceMain},
        {nullptr, nullptr}
    };
    return StartServiceCtrlDispatcherA(service_table)
        ? 0 : static_cast<int>(GetLastError());
}

int install_service() {
    return run_service_install();
}

int uninstall_service() {
    return run_service_uninstall();
}
#endif
} // namespace fw::app
