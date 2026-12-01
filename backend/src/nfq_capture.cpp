#include "nfq_capture.hpp"
#include "packet.hpp"
#include "platform.hpp"
#include "correlation_engine.hpp"
#include "local_graph_store.hpp"

<<<<<<<< HEAD:backend/src/nfq_capture.cpp
#ifndef _WIN32
========
#ifdef _WIN32
#include "win_packet.hpp"
#else
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#endif

#include <chrono>
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
#include <algorithm>
========
#include <cstdio>
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

// Conditionally include NFQ headers (Linux only)
#ifdef HAVE_NFQUEUE
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#include <net/if.h>
#endif

// ──────────────────────────────────────────────────────────────
//  nfq_capture.cpp  –  cross-platform enforcement backends
//
//  Mode selection:
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
//    Linux  + HAVE_NFQUEUE  → Kernel packet enforcement via NFQUEUE
//    Windows + HAVE_WINDIVERT → IPv4 packet enforcement via WinDivert
========
//    Linux  + HAVE_NFQUEUE  → Real kernel-level packet blocking via NFQUEUE
//    Linux  (no NFQ)        → Startup failure (v1 requires enforcement)
//    Windows                → Raw socket observer via Winsock2
//                             (Upgrade: use WinDivert for real blocking)
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
// ──────────────────────────────────────────────────────────────

namespace fw {

static constexpr int BUFSIZE = 65535;

#if defined(__linux__)
static bool verify_managed_nft_guard() {
  FILE* nft = popen("/usr/sbin/nft list table inet aegisxii 2>/dev/null", "r");
  if (!nft) return false;

  std::string rules;
  char buffer[512];
  while (std::fgets(buffer, sizeof(buffer), nft)) rules += buffer;
  const int status = pclose(nft);
  if (status != 0) return false;

  const auto chain_has_guard = [&rules](const char* name,
                                        const char* loopback_selector) {
    const std::string chain_marker = std::string("chain ") + name + " {";
    const size_t start = rules.find(chain_marker);
    if (start == std::string::npos) return false;
    const size_t end = rules.find('}', start);
    if (end == std::string::npos) return false;
    const std::string chain = rules.substr(start, end - start);
    if (chain.find(std::string("hook ") + name) == std::string::npos ||
        chain.find("type filter") == std::string::npos) {
      return false;
    }
    bool queues_ipv4 = false;
    bool drops_ipv6 = false;
    bool accepts_loopback = false;
    std::istringstream lines(chain);
    std::string line;
    while (std::getline(lines, line)) {
      if (line.find("meta nfproto ipv4") != std::string::npos &&
          (line.find("queue num 0") != std::string::npos ||
           line.find("queue to 0") != std::string::npos)) {
        queues_ipv4 = true;
      }
      if (line.find("meta nfproto ipv6") != std::string::npos &&
          line.find("drop") != std::string::npos) {
        drops_ipv6 = true;
      }
      if (line.find(loopback_selector) != std::string::npos &&
          line.find("accept") != std::string::npos) {
        accepts_loopback = true;
      }
    }
    return queues_ipv4 && drops_ipv6 && accepts_loopback;
  };

  return chain_has_guard("prerouting", "iifname \"lo\"") &&
         chain_has_guard("output", "oifname \"lo\"");
}
#endif

NfqCapture::NfqCapture(RuleEngine& engine, LiveStats& stats,
                       RingBuffer<PacketRecord>& ring,
                       ProcessMonitor* proc_mon,
                       CorrelationEngine* correlation,
                       LocalGraphStore* graph_store,
                       int queue_num)
    : engine_(engine), stats_(stats), ring_(ring),
      proc_mon_(proc_mon), correlation_(correlation), graph_store_(graph_store), queue_num_(queue_num) {}

NfqCapture::~NfqCapture() {
  stop();
#ifdef HAVE_NFQUEUE
  if (qh_) {
    nfq_destroy_queue(qh_);
    qh_ = nullptr;
  }
  if (h_) {
    nfq_close(h_);
    h_ = nullptr;
  }
#endif
#ifdef HAVE_WINDIVERT
  if (divert_handle_ != INVALID_HANDLE_VALUE) {
    WinDivertClose(divert_handle_);
    divert_handle_ = INVALID_HANDLE_VALUE;
  }
#endif
}

// ── open() ───────────────────────────────────────────────────
bool NfqCapture::open() {
#ifdef _WIN32
#ifdef HAVE_WINDIVERT
  divert_handle_ = WinDivertOpen("(ip or ipv6) and !impostor",
                                 WINDIVERT_LAYER_NETWORK, 0, 0);
  if (divert_handle_ == INVALID_HANDLE_VALUE) {
    std::cerr << "[Firewall] FATAL: WinDivert could not attach (Windows error "
              << GetLastError() << "). Enforcement is unavailable.\n";
    return false;
  }
  enforcement_active_ = true;
  std::cout << "[Firewall] WinDivert enforcement active. IPv6 packets are blocked "
               "until IPv6 rule parsing is implemented.\n";
  return true;
#else
  std::cerr << "[Firewall] FATAL: This Windows build has no WinDivert backend. "
               "Reconfigure with the bundled WinDivert dependency.\n";
  return false;
#endif
#else
#ifdef HAVE_NFQUEUE
#ifdef __linux__
  if (!verify_managed_nft_guard()) {
    std::cerr << "[NFQ] Managed IPv4/IPv6 nftables guard is missing or incomplete; "
                 "run scripts/linux-nfq-guard.sh install first\n";
    return false;
  }
#endif
  // ── Linux NFQ path ────────────────────────────────────────
  const auto fail_nfq_open = [this]() {
    if (qh_) {
      nfq_destroy_queue(qh_);
      qh_ = nullptr;
    }
    if (h_) {
      nfq_close(h_);
      h_ = nullptr;
    }
    fd_ = -1;
    nfq_mode_ = false;
    return false;
  };

  h_ = nfq_open();
  if (!h_) {
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
    std::cerr << "[Firewall] FATAL: nfq_open() failed; enforcement is unavailable.\n";
========
    std::cerr << "[NFQ] nfq_open() failed; enforcement unavailable\n";
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
    return false;
  }
  if (nfq_unbind_pf(h_, AF_INET) < 0) {
    std::cerr << "[NFQ] nfq_unbind_pf() failed\n";
  }
  if (nfq_bind_pf(h_, AF_INET) < 0) {
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
    std::cerr << "[Firewall] FATAL: nfq_bind_pf() failed.\n";
    nfq_close(h_);
    h_ = nullptr;
    return false;
  }
  qh_ = nfq_create_queue(h_, queue_num_, &NfqCapture::nfq_callback, this);
  if (!qh_) {
    std::cerr << "[Firewall] FATAL: nfq_create_queue() failed.\n";
    nfq_close(h_);
    h_ = nullptr;
    return false;
  }
  if (nfq_set_mode(qh_, NFQNL_COPY_PACKET, 0xFFFF) < 0) {
    std::cerr << "[NFQ] nfq_set_mode() failed\n";
    return false;
  }
  fd_ = nfq_fd(h_);
  enforcement_active_ = true;
  std::cout << "[NFQ] NFQUEUE mode active on queue " << queue_num_ << "\n";
  return true;

#else
  std::cerr << "[Firewall] FATAL: This Linux build has no NFQUEUE backend. "
               "Enforcement is unavailable.\n";
  return false;
#endif
========
    std::cerr << "[NFQ] nfq_bind_pf() failed; enforcement unavailable\n";
    return fail_nfq_open();
  }
  qh_ = nfq_create_queue(h_, queue_num_, &NfqCapture::nfq_callback, this);
  if (!qh_) {
    std::cerr << "[NFQ] nfq_create_queue() failed; enforcement unavailable\n";
    return fail_nfq_open();
  }
  if (nfq_set_mode(qh_, NFQNL_COPY_PACKET, 0xFFFF) < 0) {
    std::cerr << "[NFQ] nfq_set_mode() failed; enforcement unavailable\n";
    return fail_nfq_open();
  }
  fd_ = nfq_fd(h_);
  // Bound the blocking receive so stop() is observed even when the queue is
  // idle. Without this timeout the loop can sleep forever in recv().
  const timeval receive_timeout{0, 100000};
  if (fd_ < 0 ||
      setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout,
                 sizeof(receive_timeout)) < 0) {
    std::cerr << "[NFQ] Failed to configure bounded queue receive timeout\n";
    return fail_nfq_open();
  }
  nfq_mode_ = true;
  std::cout << "[NFQ] NFQUEUE mode active on queue " << queue_num_ << "\n";
  return true;

#endif // HAVE_NFQUEUE

  // Linux v1 is an enforcement product. Never silently downgrade it to
  // passive raw-socket observation when NFQUEUE is missing or unavailable.
#ifdef __linux__
  std::cerr << "[Capture] NFQUEUE enforcement is unavailable on this build\n";
  return false;
#else
  // Windows raw sockets are explicitly observer-only.
  return open_raw_sockets();
#endif
}

bool NfqCapture::open_raw_sockets() {
#ifdef _WIN32
  // ── Step 1: Resolve primary local NIC IP ─────────────────────────────────
  // SIO_RCVALL CANNOT be applied to a socket bound to INADDR_ANY (0.0.0.0).
  // It MUST be bound to a specific local adapter IP address.
  // We resolve the primary IP via gethostname → getaddrinfo.
  SOCKADDR_IN bind_addr{};
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_port = 0;
  bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // fallback

  char hostname[256] = {};
  if (gethostname(hostname, sizeof(hostname)) == 0) {
    struct addrinfo hints{};
    hints.ai_family = AF_INET; // IPv4 only
    hints.ai_socktype = SOCK_RAW;
    struct addrinfo *res = nullptr;
    if (getaddrinfo(hostname, nullptr, &hints, &res) == 0 && res) {
      // Use the first IPv4 result
      bind_addr.sin_addr =
          reinterpret_cast<SOCKADDR_IN *>(res->ai_addr)->sin_addr;
      freeaddrinfo(res);
      char ip_buf[INET_ADDRSTRLEN] = {};
      inet_ntop(AF_INET, &bind_addr.sin_addr, ip_buf, sizeof(ip_buf));
      std::cout << "[Capture] Binding to local adapter IP: " << ip_buf << "\n";
    } else {
      std::cerr << "[Capture] getaddrinfo failed — falling back to loopback\n";
    }
  }

  // ── Step 2: Create raw socket ─────────────────────────────────────────────
  tcp_sock_ = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
  if (!socket_valid(tcp_sock_)) {
    int err = last_net_error();
    std::cerr << "[Capture] socket(AF_INET, SOCK_RAW, IPPROTO_IP) failed.\n"
              << "          WSA error: " << err << "\n"
              << "          >>> Run as Administrator (WSA 10013 = access "
                 "denied) <<<\n";
    return false;
  }

  // ── Step 3: Bind to specific local IP (required for SIO_RCVALL) ──────────
  if (bind(tcp_sock_, reinterpret_cast<SOCKADDR *>(&bind_addr),
           sizeof(bind_addr)) == SOCKET_ERROR) {
    int err = last_net_error();
    std::cerr << "[Capture] bind() failed (WSA " << err << ").\n"
              << "          Ensure the IP is a valid local adapter address.\n";
    close_socket(tcp_sock_);
    tcp_sock_ = INVALID_SOCK;
    return false;
  }

  // ── Step 4: Enable promiscuous mode (SIO_RCVALL) ──────────────────────────
  // This captures ALL inbound IP packets on the bound adapter.
  // Requires Administrator and a non-INADDR_ANY bind address.
  DWORD opt = RCVALL_ON;
  DWORD ret = 0;
  if (WSAIoctl(tcp_sock_, SIO_RCVALL, &opt, sizeof(opt), nullptr, 0, &ret,
               nullptr, nullptr) == SOCKET_ERROR) {
    int err = last_net_error();
    std::cerr << "[Capture] SIO_RCVALL failed (WSA " << err << ").\n"
              << "          Common causes:\n"
              << "            - Not running as Administrator (WSA 10013)\n"
              << "            - Wi-Fi adapter may not support SIO_RCVALL\n"
              << "              (use an Ethernet/LAN adapter instead)\n"
              << "          See: "
                 "https://docs.microsoft.com/en-us/windows/win32/winsock/"
                 "sio-rcvall\n";
    close_socket(tcp_sock_);
    tcp_sock_ = INVALID_SOCK;
    return false;
  }

  // Single promiscuous socket captures all IP traffic
  udp_sock_ = INVALID_SOCK;
  icmp_sock_ = INVALID_SOCK;

  nfq_mode_ = false;
  std::cout
      << "[Capture] Windows raw-socket observer mode — active.\n"
      << "[Capture] Tip: for real packet blocking, integrate WinDivert.\n";
  return true;

#else
  // Legacy raw socket observer. Linux v1 never selects this path from open().
  tcp_sock_ = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
  udp_sock_ = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
  icmp_sock_ = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

  if (!socket_valid(tcp_sock_) || !socket_valid(udp_sock_) ||
      !socket_valid(icmp_sock_)) {
    std::cerr << "[Capture] Failed to open raw sockets. Run as root?\n";
    return false;
  }

  nfq_mode_ = false;
  std::cout << "[Capture] Raw socket observer mode (run as root; "
               "build with HAVE_NFQUEUE for real blocking)\n";
  return true;
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
#endif
}

// ── run() ─────────────────────────────────────────────────────
void NfqCapture::run() {
  running_ = true;
#ifdef _WIN32
#ifdef HAVE_WINDIVERT
  run_windivert();
#endif
#else
#ifdef HAVE_NFQUEUE
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
  if (enforcement_active_) {
========
  if (nfq_mode_) {
    stats_.enforcement_ready = true;
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
    static uint8_t buf[4096] __attribute__((aligned));
    while (running_) {
      int rv = recv(fd_, buf, sizeof(buf), 0);
      if (rv < 0) {
        if (errno == EINTR)
          continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
          continue;
        if (!running_)
          break;
        perror("[NFQ] recv");
        break;
      }
      nfq_handle_packet(h_, reinterpret_cast<char *>(buf), rv);
    }
    stats_.enforcement_ready = false;
    std::cout << "[Capture] Stopped.\n";
    return;
  }
#endif
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
#endif
========
  stats_.enforcement_ready = false;
  run_raw_fallback();
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp
  std::cout << "[Capture] Stopped.\n";
}

void NfqCapture::stop() {
  running_ = false;
<<<<<<<< HEAD:backend/src/nfq_capture.cpp
#ifdef HAVE_WINDIVERT
  if (divert_handle_ != INVALID_HANDLE_VALUE)
    WinDivertShutdown(divert_handle_, WINDIVERT_SHUTDOWN_RECV);
#endif
}

#ifdef HAVE_WINDIVERT
void NfqCapture::run_windivert() {
  std::array<uint8_t, BUFSIZE> buf{};
  while (running_) {
    UINT recv_len = 0;
    if (!WinDivertRecv(divert_handle_, buf.data(), static_cast<UINT>(buf.size()),
                       &recv_len, &divert_address_)) {
      if (!running_) break;
      std::cerr << "[Firewall] WinDivert receive failed (Windows error "
                << GetLastError() << "); stopping enforcement.\n";
      running_ = false;
      break;
    }

    // IPv6 is intercepted and blocked until it has a complete parser and
    // address-aware rule model. It is never passed through uninspected.
    if (recv_len == 0 || (buf[0] >> 4) != 4) {
      ++stats_.total;
      ++stats_.blocked;
      if (recv_len > 0 && (buf[0] >> 4) == 6) ++stats_.ipv6;
      continue;
    }

    process_packet(buf.data(), static_cast<int>(recv_len), 0);
  }
}
#endif
========
  stats_.enforcement_ready = false;
}
>>>>>>>> origin/main:core/src/net/nfq_capture.cpp

// ── NFQ static callback (Linux only) ─────────────────────────
#ifdef HAVE_NFQUEUE
int NfqCapture::nfq_callback(nfq_q_handle *qh, nfgenmsg * /*nfmsg*/,
                             nfq_data *nfa, void *data) {
  auto *self = static_cast<NfqCapture *>(data);
  uint32_t pkt_id = 0;
  nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
  if (!ph) {
    std::cerr << "[NFQ] Packet has no queue header; leaving it without an accept verdict\n";
    return 0;
  }
  pkt_id = ntohl(ph->packet_id);
  uint8_t *payload = nullptr;
  int len = nfq_get_payload(nfa, &payload);
  if (len < 0 || !payload) {
    self->stats_.total++;
    self->stats_.blocked++;
    return nfq_set_verdict(qh, pkt_id, NF_DROP, 0, nullptr);
  }
  const uint32_t ingress_ifindex = nfq_get_indev(nfa);
  std::string ingress_interface;
  if (ingress_ifindex != 0) {
    char interface_name[IF_NAMESIZE] = {};
    if (if_indextoname(ingress_ifindex, interface_name) != nullptr)
      ingress_interface = interface_name;
  }
  self->process_packet(payload, len, pkt_id, ingress_ifindex,
                       std::move(ingress_interface));
  return 0;
}
#endif

// ── process_packet ────────────────────────────────────────────
void NfqCapture::process_packet(const uint8_t *buf, int len, uint32_t pkt_id,
                                uint32_t ingress_ifindex,
                                std::string ingress_interface) {
  // pkt_id is only used when HAVE_NFQUEUE is defined (Linux kernel verdicts)
#ifndef HAVE_NFQUEUE
  (void)pkt_id;
#endif

  if (packet_interceptor_ && packet_interceptor_(buf, len)) {
    ++stats_.total;
    stats_.bytes_total += static_cast<uint64_t>(std::max(len, 0));
#ifdef HAVE_NFQUEUE
    if (enforcement_active_ && qh_)
      nfq_set_verdict(qh_, pkt_id, NF_DROP, 0, nullptr);
#endif
    return;
  }

  // ── Pre-parsing Rate Limiting ──────────────────────────────────
  // Drop excessive volumetric floods before spending CPU on deep parsing
  if (!rate_limiter_.allow()) {
    stats_.total++;
    stats_.blocked++;
#ifdef HAVE_NFQUEUE
    if (enforcement_active_ && qh_)
      nfq_set_verdict(qh_, pkt_id, NF_DROP, 0, nullptr);
#endif
    return;
  }

  PacketInfo pkt{};
  if (!PacketParser::parse(buf, len, pkt)) {
    stats_.total++;
    stats_.blocked++;
#ifdef HAVE_NFQUEUE
    if (enforcement_active_ && qh_)
      nfq_set_verdict(qh_, pkt_id, NF_DROP, 0, nullptr);
#endif
    return;
  }

#ifdef HAVE_WINDIVERT
  pkt.dir = divert_address_.Outbound ? Direction::OUTBOUND : Direction::INBOUND;
#endif

  // ── Process attribution (lookup before evaluation) ────────────
  pkt.ingress_ifindex = ingress_ifindex;
  pkt.ingress_interface = std::move(ingress_interface);

  if (proc_mon_) {
    // Try src_port first (outbound), then dst_port (inbound service)
    uint16_t probe_port = pkt.src_port ? pkt.src_port : pkt.dst_port;
    pkt.process_name = proc_mon_->process_name_for_port(probe_port);
    if (pkt.process_name.empty() && pkt.dst_port) {
      pkt.process_name = proc_mon_->process_name_for_port(pkt.dst_port);
    }
  }

  const bool supported_by_v1 = PacketParser::is_supported_by_v1(pkt);
  EvalResult result = supported_by_v1
      ? engine_.evaluate(pkt)
      : EvalResult{Action::BLOCK, nullptr};
  if (!supported_by_v1) {
    result.matched_rule_desc =
        "Unsupported IPv4 protocol or fragmented traffic (blocked by v1 policy)";
  }
  PacketRecord rec;
  rec.info      = pkt;
  rec.result    = result;
  rec.timestamp = make_timestamp();
  rec.src_ip_str = ip4_to_string(pkt.src_ip);
  rec.dst_ip_str = ip4_to_string(pkt.dst_ip);
  rec.seq       = ++seq_counter_;
  rec.process_name = pkt.process_name;

  if (proc_mon_) {
    uint16_t probe_port = pkt.src_port ? pkt.src_port : pkt.dst_port;
    rec.pid = proc_mon_->pid_for_port(probe_port);
    if (!rec.pid && pkt.dst_port) {
      rec.pid = proc_mon_->pid_for_port(pkt.dst_port);
    }
    // Credit bytes to the process
    if (rec.pid)
      proc_mon_->add_bytes(probe_port,
                           static_cast<uint32_t>(pkt.size),
                           /*outbound=*/ (pkt.dir == Direction::OUTBOUND));

    // Override verdict if this application is explicitly administratively blocked
    // (We also have a rule engine BLOCK_PROCESS but this is a fallback for dynamic dashboard blocks)
    if (!rec.process_name.empty() && proc_mon_->is_app_blocked(rec.process_name)) {
      result.verdict           = Action::BLOCK;
      result.matched_rule      = nullptr;
      result.matched_rule_owner.reset();
      result.matched_rule_id   = 0;    // app-block override: no specific rule matched
      result.matched_rule_desc = {};
      rec.result = result;
    }
  }

  // Count the final verdict after administrative application blocks have
  // been applied, so dashboard stats agree with the NFQUEUE verdict below.
  stats_.total++;
  stats_.bytes_total += pkt.size;
  if (result.verdict == Action::ALLOW)
    stats_.allowed++;
  else
    stats_.blocked++;
  switch (pkt.proto) {
  case Proto::TCP:
    stats_.tcp++;
    break;
  case Proto::UDP:
    stats_.udp++;
    break;
  case Proto::ICMP:
    stats_.icmp++;
    break;
  default:
    break;
  }

  ring_.push(rec);

  if (correlation_) correlation_->push_network_event(rec);
  if (graph_store_) graph_store_->log_connection(rec);
  if (callback_) {
      callback_(rec);
  }

  // ── Stdout logging (Disabled for performance) ────────────────
  // const char *vs = (result.verdict == Action::ALLOW) ? "ALLOW" : "BLOCK";
  // std::cout << rec.timestamp << "  " << vs << "  "
  //           << PacketParser::to_string(pkt);
  // if (result.has_matched_rule())
  //   std::cout << "  [rule #" << result.matched_rule_id << ": "
  //             << result.matched_rule_desc << "]";
  // else
  //   std::cout << "  [default policy]";
  // std::cout << "\n";

#ifdef HAVE_NFQUEUE
  if (enforcement_active_ && qh_) {
    uint32_t kv = (result.verdict == Action::ALLOW) ? NF_ACCEPT : NF_DROP;
    nfq_set_verdict(qh_, pkt_id, kv, 0, nullptr);
  }
#endif

#ifdef HAVE_WINDIVERT
  if (enforcement_active_ && result.verdict == Action::ALLOW) {
    UINT sent_len = 0;
    const BOOL checksums_ok = WinDivertHelperCalcChecksums(
        const_cast<uint8_t*>(buf), static_cast<UINT>(len), &divert_address_, 0);
    const BOOL sent = checksums_ok && WinDivertSend(
        divert_handle_, buf, static_cast<UINT>(len), &sent_len,
        &divert_address_);
    if (!sent || sent_len != static_cast<UINT>(len)) {
      ++stats_.blocked;
      std::cerr << "[Firewall] Packet reinjection failed (Windows error "
                << GetLastError() << "); packet dropped.\n";
    }
  }
#endif
}

// ── Helpers ───────────────────────────────────────────────────
std::string NfqCapture::make_timestamp() {
  auto now = std::chrono::system_clock::now();
  auto time = std::chrono::system_clock::to_time_t(now);
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()) %
            1000;
  std::ostringstream oss;
  oss << std::put_time(std::localtime(&time), "%Y-%m-%d %H:%M:%S") << "."
      << std::setfill('0') << std::setw(3) << ms.count();
  return oss.str();
}

} // namespace fw
