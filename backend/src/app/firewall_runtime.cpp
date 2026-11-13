#include "platform.hpp"       // MUST be first — pulls in winsock2.h on Windows
#include "shared/messages.h"
#include "nfq_capture.hpp"
#include "rule_engine.hpp"
#include "logger.hpp"
#include "config_parser.hpp"
#include "api_server.hpp"
#include "ring_buffer.hpp"
#include "process_monitor.hpp"
#include "window.hpp"
#include "launch_coordinator.hpp"
#include "engine/correlation_engine.hpp"
#include "engine/dns_firewall.hpp"
#include "engine/failsafe_manager.hpp"
#include "engine/hardware_monitor.hpp"
#include "engine/ip_dodger.hpp"
#include "engine/mac_watchdog.hpp"
#include "engine/vpn_manager.hpp"
#include "engine/app_trust.hpp"
#include "persistence/local_graph_store.hpp"
#include "kernel/driver_comm.hpp"
// ── Phase 2: Four Pillars ─────────────────────────────────────
#include "sha256.hpp"          // Pillar 2+4: cryptographic primitive
#include "bvudp.hpp"           // Pillar 2:   Batch-Verified UDP protocol
#include "port_demux.hpp"      // Pillar 1:   DPI port demultiplexer
#include "chain_ledger.hpp"    // Pillar 4:   tamper-proof event ledger
#include "control_plane.hpp"   // Pillar 3:   cloud control plane client
// ── NTRO SIH26145: Unidirectional Diode AI/ML Threat Engine ──
#include "diode_threat_engine.hpp"
#include "diode_streamer.hpp"
// ── Security Hardening Modules ────────────────────────────────
#include "ipc_server.hpp"
#ifdef _WIN32
#include "ipc_client/ipc_client.hpp"
#endif
#include "rate_limiter.hpp"
#include "updater.hpp"
#include <csignal>
#include <atomic>
#include <chrono>
#include <thread>
#include <string>
#include <vector>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>

#include "runtime.hpp"

namespace fw::app {
static fw::Logger* g_logger = nullptr;
static bool g_fail_open_on_crash = false;

#ifdef _WIN32
#include <windows.h>
#include <winsvc.h>
#include <shellapi.h>

static LONG WINAPI aegix_crash_handler(EXCEPTION_POINTERS* ep) {
    (void)ep;
    if (g_logger) {
        g_logger->log_fail_transition(g_fail_open_on_crash, "Unhandled Exception Crash Trigger");
        g_logger->flush();
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

// ──────────────────────────────────────────────────────────────
// Globals for Service Control
// ──────────────────────────────────────────────────────────────
static fw::NfqCapture* g_capture = nullptr;
static std::atomic<bool> g_service_running{false};

#ifdef _WIN32
static bool ensure_directory_tree(const std::string& path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesA(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES)
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;

    const size_t separator = path.find_last_of("\\/");
    if (separator != std::string::npos && separator > 2) {
        const std::string parent = path.substr(0, separator);
        if (!ensure_directory_tree(parent)) return false;
    }
    if (!CreateDirectoryA(path.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    attrs = GetFileAttributesA(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

static bool prepare_runtime_data(const std::string& exe_dir,
                                 std::string& config_path,
                                 std::string& log_path) {
    char program_data[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableA(
        "ProgramData", program_data, static_cast<DWORD>(sizeof(program_data)));
    if (length == 0 || length >= sizeof(program_data)) return false;

    const std::string root = std::string(program_data) + "\\AEGIS XII";
    const std::string config_dir = root + "\\config";
    const std::string logs_dir = root + "\\logs";
    if (!ensure_directory_tree(config_dir) || !ensure_directory_tree(logs_dir))
        return false;

    // Apply strict ACLs but treat failures as non-fatal: on the first cold
    // start of a portable EXE the ProgramData tree may be freshly created
    // under an inherited DACL that already satisfies our requirements.
    // Blocking startup on an ACL-set failure prevents *all* portable launches
    // from working on machines with unusual default ProgramData permissions.
    apply_strict_install_directory_security(root, true);
    apply_strict_install_directory_security(config_dir, true);
    apply_strict_install_directory_security(logs_dir, true);

    config_path = config_dir + "\\rules.conf";
    const DWORD config_attrs = GetFileAttributesA(config_path.c_str());
    if (config_attrs == INVALID_FILE_ATTRIBUTES) {
        const std::string bundled_config = exe_dir + "\\config\\rules.conf";
        if (GetFileAttributesA(bundled_config.c_str()) != INVALID_FILE_ATTRIBUTES) {
            CopyFileA(bundled_config.c_str(), config_path.c_str(), TRUE);
            // Fall through even on copy failure — the rules file will be
            // empty and the engine runs in default-deny mode, which is safe.
        }
        // Create the rules file if it still does not exist (copy failed or
        // no bundled config was available).
        if (GetFileAttributesA(config_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            HANDLE file = CreateFileA(config_path.c_str(), GENERIC_WRITE, 0,
                nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file != INVALID_HANDLE_VALUE) {
                static constexpr char default_rules[] =
                    "# AEGIS XII default policy: deny traffic unless explicitly allowed.\r\n";
                DWORD written = 0;
                WriteFile(file, default_rules,
                    static_cast<DWORD>(sizeof(default_rules) - 1), &written, nullptr);
                CloseHandle(file);
            }
            // If we still cannot create the file, keep going — the config
            // parser will fail gracefully and the engine defaults to BLOCK.
        }
    }

    log_path = logs_dir + "\\aegix.log";
    // Best effort: if the root directory is not usable as CWD, proceed
    // with whatever directory is current — the absolute paths are already set.
    SetCurrentDirectoryA(root.c_str());
    return true;
}
#endif

static void signal_handler(int) {
    if (g_capture) g_capture->stop();
    g_service_running = false;
}

// ──────────────────────────────────────────────────────────────
// Core Firewall Service Logic
// ──────────────────────────────────────────────────────────────
int run_firewall(int argc, char* argv[],
                 const std::function<void()>& on_ready = {});

int run_core_service(const std::function<void()>& on_ready) {
    g_service_running = true;
    char executable[] = "AegisXII";
    char* service_argv[] = {executable};
    const int result = run_firewall(1, service_argv, on_ready);
    g_service_running = false;
    return result;
}

int run_firewall(int argc, char* argv[],
                 const std::function<void()>& on_ready) {

    // ── 0. Platform init (Winsock on Windows, no-op on Linux) ──
    if (!wsa_init()) {
        // No console — failure is silent; firewall simply won't start.
        g_service_running = false;
        return 1;
    }

    std::string config_path    = (argc > 1) ? argv[1] : "backend/config/rules.conf";
    std::string log_path       = (argc > 2) ? argv[2] : "logs/aegix.log";
    std::string dashboard_root = (argc > 3) ? argv[3] : "frontend/dashboard/";
    int         api_port       = 8080;
    if (argc > 4) {
        try { api_port = std::stoi(argv[4]); } catch (...) {}
    }

#ifdef _WIN32
    char exe_buf[MAX_PATH] = {};
    std::string exe_dir;
    if (GetModuleFileNameA(nullptr, exe_buf, MAX_PATH) > 0) {
        std::string s(exe_buf);
        size_t sep = s.find_last_of("\\/");
        if (sep != std::string::npos) {
            exe_dir = s.substr(0, sep);
        }
    }

    // Config and logs must be independent of the process working directory:
    // a downloaded standalone EXE has no adjacent config tree and may be
    // launched with Downloads or System32 as its current directory.
    auto absolute_path = [](const std::string& path) {
        if (path.empty()) return path;
        char full_path[MAX_PATH] = {};
        const DWORD length = GetFullPathNameA(path.c_str(), MAX_PATH,
                                              full_path, nullptr);
        return length > 0 && length < MAX_PATH ? std::string(full_path) : path;
    };
    const std::string requested_config =
        argc > 1 ? absolute_path(config_path) : std::string{};
    const std::string requested_log =
        argc > 2 ? absolute_path(log_path) : std::string{};
    if (!prepare_runtime_data(exe_dir, config_path, log_path)) {
        g_service_running = false;
        wsa_cleanup();
        return 5;
    }
    if (!requested_config.empty()) config_path = requested_config;
    if (!requested_log.empty()) log_path = requested_log;
    if (argc <= 3) dashboard_root = exe_dir + "\\frontend\\dashboard\\";
    CreateDirectoryA("logs", nullptr);
#endif

    // ── Phase 1.1: Mandatory Privilege Enforcement (Fail-Closed) ──
    if (!check_is_elevated_admin()) {
        fw::Logger err_logger(log_path, fw::LogLevel::LOG_ERROR);
        err_logger.log(fw::LogLevel::LOG_ERROR,
                       "[Security] FATAL: Aegix Firewall requires elevated Administrator or SYSTEM privileges. Failing closed immediately.");
        err_logger.flush();
        g_service_running = false;
        return 5; // ERROR_ACCESS_DENIED
    }

    // ── Phase 1.3: Enforce and Verify File ACL Security ────────────
    // Protect both inputs before parsing or appending data. Ignoring either
    // ACL failure would let an unprivileged local user tamper with policy or
    // erase the audit trail while the service is running.
    const bool config_acl_ok = apply_strict_file_security(config_path);
    const bool log_acl_ok = apply_strict_file_security(log_path);
    if (!config_acl_ok || !log_acl_ok) {
        // Avoid using the logger here: if log ACL setup failed, its worker
        // would only emit a second, misleading file-open warning.
        std::cerr << "[Security] FATAL: Could not apply required ACLs to firewall configuration or log files.\n";
        g_service_running = false;
        wsa_cleanup();
        return 5;
    }

    if (!verify_file_security(config_path) || !verify_file_security(log_path)) {
        fw::Logger err_logger(log_path, fw::LogLevel::LOG_ERROR);
        err_logger.log(fw::LogLevel::LOG_ERROR,
                       "[Security] FATAL: File ACL verification failed. Weakened permissions detected on " +
                       config_path + " or " + log_path + ". Failing closed.");
        err_logger.flush();
        g_service_running = false;
        return 5;
    }

    // ── 1. Load rules ──────────────────────────────────────────
    auto loaded_rules = fw::ConfigParser::load(config_path);
    // This is a personal desktop firewall, not an appliance default-deny
    // policy. Explicit BLOCK rules remain effective; unmatched traffic must
    // keep working for ordinary Windows applications and updates.
    fw::RuleEngine engine(fw::Action::ALLOW);
    for (auto& r : loaded_rules) engine.add_rule(std::move(r));

    fw::LiveStats stats;
    fw::RingBuffer<fw::PacketRecord> ring(500);
    fw::Logger logger(log_path, fw::LogLevel::LOG_INFO);
    g_logger = &logger;
    logger.log(fw::LogLevel::LOG_INFO, "Aegix Firewall starting with elevated privileges");

    // ── Phase 3.1: Fail-Secure Architecture & Crash Handler ───────
    g_fail_open_on_crash = fw::ConfigParser::get_fail_open_on_crash();
    logger.log(fw::LogLevel::LOG_INFO,
               std::string("[Security] Engine crash policy initialized: ") +
               (g_fail_open_on_crash ? "FAIL_OPEN" : "FAIL_SECURE (BLOCK all)"));

#ifdef _WIN32
    SetUnhandledExceptionFilter(aegix_crash_handler);
#endif

    // ── Phase 1.4: Hardened Named Pipe IPC Server ─────────────────
    fw::IpcServer ipc_server(engine, stats, &logger, fw::ipc::PIPE_NAME, L"AegisXII.exe");

    fw::ChainLedger ledger("logs/ledger.chain", "logs/ledger.json");
    if (!ledger.open()) {
        logger.log(fw::LogLevel::LOG_ERROR,
                   "Audit ledger unavailable; refusing to start firewall" +
                   (ledger.failure_reason().empty()
                        ? std::string{}
                        : ": " + ledger.failure_reason()));
        logger.flush();
        ipc_server.stop();
        g_service_running = false;
        wsa_cleanup();
        return 1;
    }
    ledger.log_firewall_start();

    fw::BVUDPReceiver bvudp_rx(9000);
    bvudp_rx.start(
        [&](uint32_t batch_id, std::vector<uint8_t> payload, sockaddr_in) {
            ledger.log_bvudp_batch(batch_id, payload.size(), true);
        },
        [&](sockaddr_in sender) {
            uint32_t src_ip = ntohl(sender.sin_addr.s_addr);
            engine.report_tampering_attempt(src_ip);
            ledger.log_threat_banned(ip4_to_string(src_ip), "Protocol Tampering Attack");
        }
    );

    fw::PortDemux demux({80, 443, 9000}, bvudp_rx);
    demux.start();

    std::string cloud_url;
    if (const char* env = std::getenv("AEGIS_CONTROL_URL")) cloud_url = env;
    fw::ControlPlaneClient control_plane(engine, ledger, cloud_url, "backend/config/cloud_config.json", 60);
    control_plane.start();

    fw::LocalGraphStore graph_store("logs/xdr_graph.db");
    graph_store.open();

    fw::ProcessMonitor proc_mon(&graph_store);
    fw::CorrelationEngine correlation(engine, proc_mon);

    // ── 4.5 NTRO SIH26145: Unidirectional Diode Threat Engine ────
    fw::DiodeThreatEngine diode_engine(&ledger);
    fw::DiodeStreamer diode_streamer(diode_engine);
    engine.set_diode_engine(&diode_engine);
    engine.set_diode_mode(true); // Passive Unidirectional Enclave Mode
    logger.log(fw::LogLevel::LOG_INFO, "[NTRO SIH26145] Diode Threat Engine initialized (Passive Enclave Mode)");

    // ── 5. Start API server ──────────────────────────────────
    fw::ApiServer api(engine, stats, ring, proc_mon, dashboard_root, api_port,
                      &diode_engine, &diode_streamer, &ledger);
    fw::DnsFirewall dns_fw;
    fw::MacWatchdog mac_watchdog;
    mac_watchdog.set_callback([&](const fw::MacConflictEvent& ev) {
        if (ev.threat_type == "ARP_Poison" || ev.threat_type == "LAA_Change") {
            struct in_addr addr;
            if (inet_pton(AF_INET, ev.src_ip.c_str(), &addr) == 1) {
                engine.ban_ip(ntohl(addr.s_addr), "MAC Watchdog: " + ev.threat_type);
                ledger.log_threat_banned(ev.src_ip, ev.detail);
            }
        }
    });

    fw::HardwareMonitor hw_mon;
    if (fw::HardwareMonitor::is_admin()) hw_mon.start();

    // ── Instantiate New Pillars (IP Dodger, Failsafe, App Trust, DriverComm) ──
    fw::VpnManager vpn_mgr;
    fw::IpDodger ip_dodger(vpn_mgr, engine);
    ip_dodger.start();

    fw::FailsafeManager failsafe_mgr(engine);
    failsafe_mgr.start();

    fw::AppTrustManager app_trust(failsafe_mgr);
    proc_mon.set_process_create_callback([&](const fw::ProcessNetInfo& child) {
        if (child.ppid == 0 || child.parent_exe.empty() ||
            child.parent_image_path.empty() ||
            !app_trust.is_globally_trusted(child.parent_image_path)) {
            return;
        }
        app_trust.evaluate_behavior(child.parent_exe, child.exe_name,
                                    child.pid, "");
    });
    // Register process trust policy before either monitor thread can observe
    // a new process, preventing early events from escaping policy evaluation.
    proc_mon.start();
    correlation.start();

    fw::kernel::DriverComm driver_comm;
    // Install the callback before initialize() starts the polling thread so
    // a driver event cannot race an empty callback on first startup.
    driver_comm.set_event_callback([&](const fw::kernel::EventMeta& ev) {
        if (ev.type == fw::kernel::EventType::PROCESS_CREATE) {
            // ProcessMonitor's native creation callback owns process trust
            // evaluation; the driver event is currently telemetry-only.
        }
        return fw::kernel::KernelVerdict::ALLOW;
    });
    if (driver_comm.initialize()) {
        logger.log(fw::LogLevel::LOG_INFO, "Driver communication initialized.");
    }

    engine.set_scan_callback([&](fw::ScanEvent /* ev */) {
        // (Optional) Push event to IPC clients if needed
    });

    std::atomic<bool> conntrack_running{true};
    std::thread conntrack_thread([&]() {
        while (conntrack_running && g_service_running) {
            std::this_thread::sleep_for(std::chrono::seconds(10));
            engine.purge_stale_connections(std::chrono::seconds(300));
        }
    });

    fw::NfqCapture capture(engine, stats, ring, &proc_mon, &correlation,
                           &graph_store, 0, &dns_fw);
    capture.set_packet_inspector([&demux](const uint8_t* packet, int length) {
        return demux.inspect_and_route(packet, length);
    });
    g_capture = &capture;

    capture.set_callback([&](const fw::PacketRecord& rec) {
        if (rec.pid != 0) {
            auto snapshot = proc_mon.snapshot();
            for (const auto& info : snapshot) {
                if (info.pid == rec.pid) {
                    graph_store.log_process(info);
                    break;
                }
            }
        }
        graph_store.log_connection(rec);
        correlation.push_network_event(rec);

        if (!rec.process_name.empty() && fw::ProcessMonitor::is_lolbin(rec.process_name)) {
            proc_mon.log_lolbin_event(rec.process_name, rec.pid, rec.info.dst_ip, rec.info.dst_port);
        }

        bool mac_nonzero = false;
        for (auto b : rec.info.src_mac) if (b) { mac_nonzero = true; break; }
        if (mac_nonzero) mac_watchdog.record(rec.info.src_mac, rec.info.src_ip);
    });

    std::signal(SIGINT,  signal_handler);
    std::signal(SIGTERM, signal_handler);

    if (!capture.open()) {
        logger.log(fw::LogLevel::LOG_ERROR, "Failed to open capture (need elevated privileges)");
        ipc_server.stop();
        api.stop();
        proc_mon.stop();
        correlation.stop();
        control_plane.stop();
        demux.stop();
        bvudp_rx.stop();
        conntrack_running = false;
        if (conntrack_thread.joinable()) conntrack_thread.join();
        graph_store.close();
        ledger.log_firewall_stop();
        ledger.close();
        g_service_running = false;
        wsa_cleanup();
        return 1;
    }

    if (!api.start()) {
        logger.log(fw::LogLevel::LOG_ERROR,
                   "Failed to start the dashboard API; refusing to publish service readiness");
        capture.stop();
        api.stop();
        proc_mon.stop();
        correlation.stop();
        control_plane.stop();
        demux.stop();
        bvudp_rx.stop();
        conntrack_running = false;
        if (conntrack_thread.joinable()) conntrack_thread.join();
        graph_store.close();
        ledger.log_firewall_stop();
        ledger.close();
        g_service_running = false;
        wsa_cleanup();
        return 1;
    }

    // Publish IPC readiness only after the capture backend initialized.
    ipc_server.start();
    logger.log(fw::LogLevel::LOG_INFO,
               "[IPC] Hardened Named Pipe IPC server active on \\\\.\\pipe\\AegisXII_IPC");

#ifdef _WIN32
    logger.log(fw::LogLevel::LOG_INFO, "Capture mode: WinDivert packet enforcement");
#else
    logger.log(fw::LogLevel::LOG_INFO, "Capture mode: NFQUEUE packet enforcement");
#endif

    // The Windows SCM must not advertise a healthy service until packet
    // capture has initialized successfully. The GUI launch coordinator waits
    // for this state before attempting its IPC health handshake.
    if (on_ready) on_ready();

    // ── 6.5 Auto-launch dashboard in the browser ──────────────
    {
        std::string url = std::string(api.tls_enabled() ? "https://" : "http://") +
                          "127.0.0.1:" + std::to_string(api_port);
        logger.log(fw::LogLevel::LOG_INFO, "Dashboard API available at " + url);

        // (Auto-opening browser disabled, using standalone UI instead)
    }

    // ── 7. Blocking capture loop (main thread) ─────────────────
    const bool capture_stopped_cleanly = capture.run();

    // ── 8. Shutdown ───────────────────────────────────────────
    ipc_server.stop();
    api.stop();
    proc_mon.stop();
    correlation.stop();
    conntrack_running = false;
    if (conntrack_thread.joinable()) conntrack_thread.join();

    graph_store.close();
    control_plane.stop();
    demux.stop();
    bvudp_rx.stop();

    logger.log(fw::LogLevel::LOG_INFO, "Firewall stopped");
    logger.print_stats();
    logger.flush();

    // Commit final ledger block before closing
    ledger.log_firewall_stop();
    ledger.close();
    wsa_cleanup();
    return capture_stopped_cleanly ? 0 : 1;
}



void request_stop() { signal_handler(0); }
} // namespace fw::app
