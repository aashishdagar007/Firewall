#pragma once

// Packet demultiplexing helper used by the active capture backend. This class
// does not open a capture handle; NfqCapture owns packet interception and
// enforcement so BVUDP and ordinary packets share one verdict path.

#include "platform.hpp"
#include "bvudp.hpp"

#include <atomic>
#include <cstring>
#include <utility>
#include <vector>

namespace fw {

struct DemuxStats {
    std::atomic<uint64_t> total_inspected{0};
    std::atomic<uint64_t> bvudp_pulled{0};
    std::atomic<uint64_t> http_reinjected{0};
    std::atomic<uint64_t> batches_verified{0};
    std::atomic<uint64_t> batches_rejected{0};
};

class PortDemux {
public:
    explicit PortDemux(std::vector<uint16_t> mux_ports, BVUDPReceiver& bvudp_rx)
        : mux_ports_(std::move(mux_ports)), bvudp_rx_(bvudp_rx) {}

    // Kept as a lifecycle-compatible no-op: packet capture is owned by
    // NfqCapture and is required to run in enforcement mode.
    bool start() { running_ = true; return true; }
    void stop() { running_ = false; }

    const DemuxStats& stats() const { return stats_; }

    // Returns true when BVUDP consumes the packet. All other packets continue
    // to the firewall rule engine for an allow/block verdict.
    bool inspect_and_route(const uint8_t* ip_packet, int len) {
        if (!running_ || !is_udp_on_mux_port(ip_packet, len)) return false;

        const int ip_hdr_len = (ip_packet[0] & 0x0F) * 4;
        if (len < ip_hdr_len + 8) return false;
        const uint8_t* udp_header = ip_packet + ip_hdr_len;
        const uint8_t* udp_payload = udp_header + 8;
        const int udp_payload_len = len - ip_hdr_len - 8;
        ++stats_.total_inspected;

        if (!BVUDPReceiver::is_bvudp(udp_payload, udp_payload_len)) {
            ++stats_.http_reinjected;
            return false;
        }

        ++stats_.bvudp_pulled;
        sockaddr_in sender{};
        sender.sin_family = AF_INET;
        std::memcpy(&sender.sin_addr.s_addr, ip_packet + 12, 4);
        std::memcpy(&sender.sin_port, udp_header, sizeof(sender.sin_port));
        bvudp_rx_.feed(udp_payload, udp_payload_len, sender);
        return true;
    }

private:
    std::vector<uint16_t> mux_ports_;
    BVUDPReceiver& bvudp_rx_;
    std::atomic<bool> running_{false};
    DemuxStats stats_;

    bool is_udp_on_mux_port(const uint8_t* ip, int len) const {
        if (!ip || len < 20 || (ip[0] >> 4) != 4 || ip[9] != 17) return false;
        const int ip_hdr_len = (ip[0] & 0x0F) * 4;
        if (ip_hdr_len < 20 || len < ip_hdr_len + 8) return false;
        const uint16_t dst_port = (static_cast<uint16_t>(ip[ip_hdr_len + 2]) << 8) |
                                  ip[ip_hdr_len + 3];
        for (uint16_t port : mux_ports_)
            if (dst_port == port) return true;
        return false;
    }
};

} // namespace fw
