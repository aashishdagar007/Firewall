#include "nfq_capture.hpp"
#include "packet.hpp"
#include "platform.hpp"

#ifndef _WIN32
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#endif

#include <chrono>
#include <algorithm>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

// Conditionally include NFQ headers (Linux only)
#ifdef HAVE_NFQUEUE
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#endif

// ──────────────────────────────────────────────────────────────
//  nfq_capture.cpp  –  cross-platform enforcement backends
//
//  Mode selection:
//    Linux  + HAVE_NFQUEUE  → Kernel packet enforcement via NFQUEUE
//    Windows + HAVE_WINDIVERT → IPv4 packet enforcement via WinDivert
// ──────────────────────────────────────────────────────────────

namespace fw {

static constexpr int BUFSIZE = 65535;

NfqCapture::NfqCapture(RuleEngine& engine, LiveStats& stats,
                       RingBuffer<PacketRecord>& ring,
                       ProcessMonitor* proc_mon,
                       int queue_num)
    : engine_(engine), stats_(stats), ring_(ring),
      proc_mon_(proc_mon), queue_num_(queue_num) {}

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
  // ── Linux NFQ path ────────────────────────────────────────
  h_ = nfq_open();
  if (!h_) {
    std::cerr << "[Firewall] FATAL: nfq_open() failed; enforcement is unavailable.\n";
    return false;
  }
  if (nfq_unbind_pf(h_, AF_INET) < 0) {
    std::cerr << "[NFQ] nfq_unbind_pf() failed\n";
  }
  if (nfq_bind_pf(h_, AF_INET) < 0) {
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
  if (enforcement_active_) {
    static uint8_t buf[4096] __attribute__((aligned));
    while (running_) {
      int rv = recv(fd_, buf, sizeof(buf), 0);
      if (rv < 0) {
        if (errno == EINTR)
          continue;
        if (!running_)
          break;
        perror("[NFQ] recv");
        break;
      }
      nfq_handle_packet(h_, reinterpret_cast<char *>(buf), rv);
    }
    std::cout << "[Capture] Stopped.\n";
    return;
  }
#endif
#endif
  std::cout << "[Capture] Stopped.\n";
}

void NfqCapture::stop() {
  running_ = false;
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

// ── NFQ static callback (Linux only) ─────────────────────────
#ifdef HAVE_NFQUEUE
int NfqCapture::nfq_callback(nfq_q_handle *qh, nfgenmsg * /*nfmsg*/,
                             nfq_data *nfa, void *data) {
  auto *self = static_cast<NfqCapture *>(data);
  uint32_t pkt_id = 0;
  nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
  if (ph)
    pkt_id = ntohl(ph->packet_id);
  uint8_t *payload = nullptr;
  int len = nfq_get_payload(nfa, &payload);
  if (len < 0 || !payload)
    return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, nullptr);
  self->process_packet(payload, len, pkt_id);
  return 0;
}
#endif

// ── process_packet ────────────────────────────────────────────
void NfqCapture::process_packet(const uint8_t *buf, int len, uint32_t pkt_id) {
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
  if (proc_mon_) {
    // Try src_port first (outbound), then dst_port (inbound service)
    uint16_t probe_port = pkt.src_port ? pkt.src_port : pkt.dst_port;
    pkt.process_name = proc_mon_->process_name_for_port(probe_port);
    if (pkt.process_name.empty() && pkt.dst_port) {
      pkt.process_name = proc_mon_->process_name_for_port(pkt.dst_port);
    }
  }

  EvalResult result = engine_.evaluate(pkt);

  // ── Update live stats ──────────────────────────────────────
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
      result.verdict = Action::BLOCK;
      result.matched_rule = nullptr;
      rec.result = result;
    }
  }

  ring_.push(rec);

  // ── Stdout logging (Disabled for performance) ────────────────
  // const char *vs = (result.verdict == Action::ALLOW) ? "ALLOW" : "BLOCK";
  // std::cout << rec.timestamp << "  " << vs << "  "
  //           << PacketParser::to_string(pkt);
  // if (result.matched_rule)
  //   std::cout << "  [rule #" << result.matched_rule->id << ": "
  //             << result.matched_rule->description << "]";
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
