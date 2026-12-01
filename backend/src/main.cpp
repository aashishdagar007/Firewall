#include "platform.hpp"       // MUST be first — pulls in winsock2.h on Windows
#include "nfq_capture.hpp"
#include "rule_engine.hpp"
#include "logger.hpp"
#include "config_parser.hpp"
#include "api_server.hpp"
#include "ring_buffer.hpp"
#include "process_monitor.hpp"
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
#include "rate_limiter.hpp"
#include "updater.hpp"
#include <csignal>
#include <atomic>
#include <thread>
#include <string>
#include <vector>
#include <cstdlib>

#ifdef _WIN32
#include <shellapi.h>

static fw::Logger* g_logger = nullptr;
static bool g_fail_open_on_crash = false;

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
//  main.cpp  (v2 — Real Firewall + GUI  |  Windows + Linux)
//
//  Architecture:
//    Thread 1 (main)     → Packet capture loop (kernel verdicts on Linux)
//    Thread 2 (detached) → HTTP API server (dashboard backend)
//
//  Usage:
//    [sudo] ./firewall [config] [log] [dashboard_dir] [api_port]
//
//    config        default: config/rules.conf (from the CMake build directory)
//    log           default: logs/firewall.log
//    dashboard_dir default: dashboard/ (from the CMake build directory)
//    api_port      default: 8080
//
//  Windows notes:
//    • Run elevated; startup fails if the platform enforcement backend cannot attach.
//    • Startup diagnostics are written to the console and logs.
// ──────────────────────────────────────────────────────────────

static fw::NfqCapture* g_capture = nullptr;

static void signal_handler(int) {
    if (g_capture) g_capture->stop();
}

// ── Open a URL in the default browser without flashing a console window ──
[[maybe_unused]] static void open_browser(const std::string& url) {
#ifdef _WIN32
    // Convert to wide string for ShellExecuteW
    int wlen = MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, nullptr, 0);
    std::wstring wurl(wlen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, &wurl[0], wlen);

    // Try Chrome in app mode (frameless standalone window)
    std::wstring chrome_args = L"--app=\"" + wurl + L"\" --new-window";
    HINSTANCE rc = ShellExecuteW(nullptr, L"open", L"chrome", chrome_args.c_str(), nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(rc) > 32) return;

    // Fallback: Edge in app mode
    std::wstring edge_args = L"--app=\"" + wurl + L"\" --new-window";
    rc = ShellExecuteW(nullptr, L"open", L"msedge", edge_args.c_str(), nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(rc) > 32) return;

    // Final fallback: system default browser
    ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
#else
    std::string cmd = "xdg-open '" + url + "' 2>/dev/null &";
    std::system(cmd.c_str());
#endif
}

#ifdef _WIN32
// WinMain entry point for /SUBSYSTEM:WINDOWS (no console)
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    int    argc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    // Convert wide args to narrow for uniform handling below
    std::vector<std::string> args_storage;
    if (wargv) {
        for (int i = 0; i < argc; ++i) {
            int len = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
            std::string s(len, '\0');
            WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, &s[0], len, nullptr, nullptr);
            args_storage.push_back(s);
        }
        LocalFree(wargv);
    }
    std::vector<const char*> argv_ptrs;
    for (auto& s : args_storage) argv_ptrs.push_back(s.c_str());
    char** argv = const_cast<char**>(argv_ptrs.data());
#else
int main(int argc, char* argv[]) {
#endif

    // ── 0. Platform init (Winsock on Windows, no-op on Linux) ──
    if (!wsa_init()) {
        // No console — failure is silent; firewall simply won't start.
        return 1;
    }

    const std::string config_path    = (argc > 1) ? argv[1] : "config/rules.conf";
    const std::string log_path       = (argc > 2) ? argv[2] : "logs/aegix.log";
    const std::string dashboard_root = (argc > 3) ? argv[3] : "dashboard/";
    int               api_port       = 8080;
    if (argc > 4) {
        try { api_port = std::stoi(argv[4]); } catch (...) {}
    }

    // ── Phase 1.1: Mandatory Privilege Enforcement (Fail-Closed) ──
    if (!check_is_elevated_admin()) {
        fw::Logger err_logger(log_path, fw::LogLevel::LOG_ERROR);
        err_logger.log(fw::LogLevel::LOG_ERROR,
                       "[Security] FATAL: Aegix Firewall requires elevated Administrator or SYSTEM privileges. Failing closed immediately.");
        err_logger.flush();
        return 5; // ERROR_ACCESS_DENIED
    }

    // Ensure logs directory and log file exist before applying ACLs
#ifdef _WIN32
    CreateDirectoryW(L"logs", nullptr);
#endif
    {
        std::ofstream touch(log_path, std::ios::app);
    }

    // ── Phase 1.3: Enforce and Verify File ACL Security ────────────
    const bool config_acl_applied = apply_strict_file_security(config_path);
    const bool log_acl_applied = apply_strict_file_security(log_path);
    const bool config_acl_valid = config_acl_applied && verify_file_security(config_path);
    const bool log_acl_valid = log_acl_applied && verify_file_security(log_path);

    if (!config_acl_valid || !log_acl_valid) {
        fw::Logger err_logger(log_path, fw::LogLevel::LOG_WARN);
        err_logger.log(fw::LogLevel::LOG_WARN,
                       "[Security] Warning: File ACL verification partial (config: " +
                       config_path + (config_acl_valid ? " OK" : " WARN") +
                       ", log: " + log_path + (log_acl_valid ? " OK" : " WARN") +
                       "). Proceeding in resilient mode.");
        err_logger.flush();
    }

    // ── 1. Load rules ──────────────────────────────────────────
    auto loaded_rules = fw::ConfigParser::load(config_path);
    fw::RuleEngine engine(fw::Action::BLOCK);
    for (auto& r : loaded_rules)
        engine.add_rule(std::move(r));

    // ── 2. Shared state ────────────────────────────────────────
    fw::LiveStats                     stats;
    fw::RingBuffer<fw::PacketRecord>  ring(500);

    // ── 3. Logger ──────────────────────────────────────────────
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
    fw::IpcServer ipc_server(engine, stats, &logger, "\\\\.\\pipe\\aegix_ipc", L"aegix-ui.exe");
    ipc_server.start();
    logger.log(fw::LogLevel::LOG_INFO, "[IPC] Hardened Named Pipe IPC server active on \\\\.\\pipe\\aegix_ipc");

    // ── P2-A: Tamper-Proof Hash-Chain Ledger (Pillar 4) ──────
    fw::ChainLedger ledger("logs/ledger.chain", "logs/ledger.json");
    if (ledger.open()) {
        ledger.log_firewall_start();
        logger.log(fw::LogLevel::LOG_INFO, "[Pillar 4] Chain ledger initialized");
    } else {
        logger.log(fw::LogLevel::LOG_ERROR, "[Pillar 4] Failed to open chain ledger");
    }

    // ── P2-B: BVUDP Receiver (Pillar 2) ─────────────────────
    //   Listens on UDP port 9000 for Batch-Verified protocol traffic.
    //   The magic-byte check ensures only BVUDP packets are processed.
    fw::BVUDPReceiver bvudp_rx(9000);
    bvudp_rx.start(
        [&ledger, &logger](uint32_t batch_id, std::vector<uint8_t> payload, sockaddr_in /*sender*/) {
            ledger.log_bvudp_batch(batch_id, payload.size(), /*ok=*/true);
            logger.log(fw::LogLevel::LOG_INFO,
                       "[Pillar 2] BVUDP batch " + std::to_string(batch_id) +
                       " verified " + std::to_string(payload.size()) + " bytes");
            // TODO: dispatch payload to internal application handler
        },
        [&engine, &ledger, &logger](sockaddr_in sender) {
            uint32_t src_ip = ntohl(sender.sin_addr.s_addr);
            // 1. Report to engine to immediately auto-ban the IP
            engine.report_tampering_attempt(src_ip);
            
            // 2. Log tampering event to immutable ledger
            ledger.log_threat_banned(ip4_to_string(src_ip), "Protocol Tampering Attack (HMAC mismatch)");
            logger.log(fw::LogLevel::LOG_WARN, "[Pillar 2] HMAC Mismatch! Autobanning attacker.");
        }
    );
    logger.log(fw::LogLevel::LOG_INFO, "[Pillar 2] BVUDP receiver on UDP:9000");

    // ── P2-C: Packet demultiplexer (Pillar 1) ────────────────
    //   The capture backend owns interception and enforcement. BVUDP packets
    //   are routed here before ordinary packets reach the rule engine.
    fw::PortDemux demux({80, 443, 9000}, bvudp_rx);
    demux.start();
    logger.log(fw::LogLevel::LOG_INFO,
               "[Pillar 1] Port demux connected to enforced packet capture");

    // ── P2-D: Cloud Control Plane (Pillar 3) ─────────────────
    //   Remote URL is empty by default — uses local cloud_config.json.
    //   Set AEGIS_CONTROL_URL env var to enable remote endpoint.
    std::string cloud_url;
    if (const char* env = std::getenv("AEGIS_CONTROL_URL")) cloud_url = env;
    fw::ControlPlaneClient control_plane(engine, ledger, cloud_url,
                                         "backend/config/cloud_config.json", 60);
    control_plane.set_callback([&logger](const fw::CloudConfig& cfg) {
        logger.log(fw::LogLevel::LOG_INFO,
                   "[Pillar 3] Cloud config applied — " +
                   std::to_string(cfg.rules.size()) + " rules, " +
                   std::to_string(cfg.geo_blocks.size()) + " geo-blocks");
    });
    control_plane.start();
    logger.log(fw::LogLevel::LOG_INFO, "[Pillar 3] Control plane started");

    // ── 4. Start process monitor ──────────────────────────────
    fw::ProcessMonitor proc_mon;
    proc_mon.start();
    logger.log(fw::LogLevel::LOG_INFO, "ProcessMonitor started (port->PID->process mapping active)");

    // ── 4.5 NTRO SIH26145: Unidirectional Diode Threat Engine ────
    fw::DiodeThreatEngine diode_engine(&ledger);
    fw::DiodeStreamer diode_streamer(diode_engine);
    engine.set_diode_engine(&diode_engine);
    engine.set_diode_mode(true); // Passive Unidirectional Enclave Mode
    logger.log(fw::LogLevel::LOG_INFO, "[NTRO SIH26145] Diode Threat Engine initialized (Passive Enclave Mode)");

    // ── 5. Start API server ──────────────────────────────────
    fw::ApiServer api(engine, stats, ring, proc_mon, dashboard_root, api_port, &diode_engine, &diode_streamer);
    api.start();

    // ── 5.1 Wire port scan alerts: engine → API → dashboard ──
    // The callback is called from within evaluate() when a scan burst is
    // detected. It simply queues the event in the API server; the dashboard
    // polls GET /api/scans every 3 seconds to display alerts.
    engine.set_scan_callback([&api](fw::ScanEvent ev) {
        api.push_scan_alert(std::move(ev));
    });

    // ── 5.5 Conntrack cleanup thread ─────────────────────────
    std::atomic<bool> conntrack_running{true};
    std::thread conntrack_thread([&]() {
        while (conntrack_running) {
            std::this_thread::sleep_for(std::chrono::seconds(10));
            if (!conntrack_running) break;
            engine.purge_stale_connections(std::chrono::seconds(300));
        }
    });

    // ── 6. Open packet capture ─────────────────────────────────
    fw::NfqCapture capture(engine, stats, ring, &proc_mon);
    capture.set_packet_interceptor([&demux](const uint8_t* packet, int length) {
        return demux.inspect_and_route(packet, length);
    });
    g_capture = &capture;

    std::signal(SIGINT,  signal_handler);
    std::signal(SIGTERM, signal_handler);

    if (!capture.open()) {
        logger.log(fw::LogLevel::LOG_ERROR,
                   "Failed to attach packet enforcement backend; firewall will not start");
        ipc_server.stop();
        api.stop();
        conntrack_running = false;
        if (conntrack_thread.joinable()) conntrack_thread.join();
        wsa_cleanup();
        return 1;
    }

#ifdef _WIN32
    logger.log(fw::LogLevel::LOG_INFO, "Capture mode: WinDivert IPv4 enforcement (IPv6 blocked)");
#else
    logger.log(fw::LogLevel::LOG_INFO, "Capture mode: NFQUEUE packet enforcement");
#endif

    // ── 6.5 Auto-launch dashboard in the browser ──────────────
    {
        std::string url = "http://localhost:" + std::to_string(api_port);
        logger.log(fw::LogLevel::LOG_INFO, "Dashboard API available at " + url);

        open_browser(url);
    }

    // ── 7. Blocking capture loop (main thread) ─────────────────
    capture.run();

    // ── 8. Shutdown ───────────────────────────────────────────
    ipc_server.stop();
    api.stop();
    proc_mon.stop();
    conntrack_running = false;
    if (conntrack_thread.joinable()) conntrack_thread.join();

    // Phase 2 shutdown (order: control plane → demux → bvudp → ledger)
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
    return 0;
}
