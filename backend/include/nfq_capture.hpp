#pragma once
#include "platform.hpp"   // sock_t, INVALID_SOCK, etc. — MUST come first
#include "types.hpp"
#include "rule_engine.hpp"
#include "ring_buffer.hpp"
#include "process_monitor.hpp"
#include "rate_limiter.hpp"
#include <functional>
#include <atomic>
#include <string>
<<<<<<<< HEAD:backend/include/nfq_capture.hpp
#include <array>
#include <utility>

#ifdef HAVE_WINDIVERT
#include <windivert.h>
#endif
========
#include <utility>
>>>>>>>> origin/main:core/src/net/nfq_capture.hpp

// ──────────────────────────────────────────────────────────────
//  nfq_capture.hpp  –  cross-platform packet capture front-end
//
<<<<<<<< HEAD:backend/include/nfq_capture.hpp
//  Linux  + HAVE_NFQUEUE  → Enforcement via Netfilter NFQUEUE
//  Windows + HAVE_WINDIVERT → IPv4 enforcement via WinDivert
========
//  Linux  + HAVE_NFQUEUE  → Kernel-level blocking via Netfilter NFQUEUE
//  Linux  (no NFQ)        → Startup fails; enforcement is mandatory for v1
//  Windows                → Winsock2 promiscuous socket observer
//                           (needs Administrator; real blocking via WinDivert)
>>>>>>>> origin/main:core/src/net/nfq_capture.hpp
// ──────────────────────────────────────────────────────────────

// Forward-declare NFQ types so the header compiles without the lib
struct nfq_handle;
struct nfq_q_handle;
struct nfgenmsg;
struct nfq_data;

namespace fw {

class CorrelationEngine;
class LocalGraphStore;

// ── Extended packet record (stored in the ring buffer) ────────
struct PacketRecord {
    PacketInfo  info;
    EvalResult  result;
    std::string timestamp;
    std::string src_ip_str;
    std::string dst_ip_str;
    uint64_t    seq        = 0;   // global monotonic sequence number
    // Process attribution (filled by ProcessMonitor)
    std::string process_name;     // "chrome.exe"
    std::string process_display;  // "Google Chrome"
    uint32_t    pid        = 0;
};

// ── Live statistics exposed via REST API ─────────────────────
struct LiveStats {
    std::atomic<uint64_t> total      {0};
    std::atomic<uint64_t> allowed    {0};
    std::atomic<uint64_t> blocked    {0};
    std::atomic<uint64_t> tcp        {0};
    std::atomic<uint64_t> udp        {0};
    std::atomic<uint64_t> icmp       {0};
    std::atomic<uint64_t> ipv6       {0}; // IPv6 packets seen (groundwork)
    std::atomic<uint64_t> bytes_total{0};
    std::atomic<bool> enforcement_ready{false};
};

using PacketCallback = std::function<void(const PacketRecord&)>;

class NfqCapture {
public:
    explicit NfqCapture(RuleEngine&        engine,
                        LiveStats&         stats,
                        RingBuffer<PacketRecord>& ring,
                        ProcessMonitor*    proc_mon = nullptr,
                        CorrelationEngine* correlation = nullptr,
                        LocalGraphStore*   graph_store = nullptr,
                        int                queue_num = 0);
    ~NfqCapture();

    /// Opens the capture handle.
<<<<<<<< HEAD:backend/include/nfq_capture.hpp
    /// Opens the platform packet enforcement backend. Fails closed if it
    /// cannot attach; packet observation is not used as a fallback.
========
    /// Linux requires NFQUEUE enforcement. Other supported capture backends
    /// may be observer-only. Returns false if the required backend cannot start.
>>>>>>>> origin/main:core/src/net/nfq_capture.hpp
    bool open();

    // Install the observer callback before open()/run().
    void set_callback(PacketCallback callback) { callback_ = std::move(callback); }

    /// Blocking capture loop.  Call stop() from another thread to exit.
    void run();
    void stop();

    bool is_enforcement_active() const { return enforcement_active_; }

    void set_packet_interceptor(std::function<bool(const uint8_t*, int)> interceptor) {
        packet_interceptor_ = std::move(interceptor);
    }

    TokenBucketRateLimiter& rate_limiter() { return rate_limiter_; }

private:
    PacketCallback callback_;
    RuleEngine&              engine_;
    LiveStats&               stats_;
    RingBuffer<PacketRecord>& ring_;
    ProcessMonitor*          proc_mon_  = nullptr; // optional — may be null
    CorrelationEngine*       correlation_ = nullptr;
    LocalGraphStore*         graph_store_ = nullptr;
    int                      queue_num_;
    TokenBucketRateLimiter   rate_limiter_{100000.0, 50000.0};
    std::function<bool(const uint8_t*, int)> packet_interceptor_;

    // ── Linux NFQ handles ──────────────────────────────────────
    nfq_handle*   h_   = nullptr;
    nfq_q_handle* qh_  = nullptr;
    int           fd_  = -1;       // nfq_fd(), Linux only

    // ── Shared state ───────────────────────────────────────────
    std::atomic<bool> running_{false};
    bool              enforcement_active_ = false;
    uint64_t          seq_counter_ = 0;

#ifdef HAVE_WINDIVERT
    HANDLE divert_handle_ = INVALID_HANDLE_VALUE;
    WINDIVERT_ADDRESS divert_address_{};
    void run_windivert();
#endif

#ifdef HAVE_NFQUEUE
    static int nfq_callback(nfq_q_handle* qh, nfgenmsg* nfmsg,
                             nfq_data* nfa, void* data);
#endif

<<<<<<<< HEAD:backend/include/nfq_capture.hpp
    void process_packet(const uint8_t* buf, int len, uint32_t pkt_id);
========
    void process_packet(const uint8_t* buf, int len, uint32_t pkt_id,
                        uint32_t ingress_ifindex = 0,
                        std::string ingress_interface = {});
    void run_raw_fallback();
    void receive_one_raw(sock_t sock);
>>>>>>>> origin/main:core/src/net/nfq_capture.hpp

    static std::string make_timestamp();
    // ip4_to_string is now a free function in platform.hpp
};

} // namespace fw
