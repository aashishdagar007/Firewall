#include "platform.hpp"
#include "net/nfq_capture.hpp"

#include <chrono>
#include <iostream>
#include <thread>

namespace {
bool bind_loopback_udp(SOCKET socket, sockaddr_in& address) {
    address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR)
        return false;
    int length = sizeof(address);
    return getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length) != SOCKET_ERROR;
}

int wait_for_packet(SOCKET socket, long timeout_microseconds) {
    timeval timeout{0, timeout_microseconds};
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(socket, &readable);
    return select(0, &readable, nullptr, nullptr, &timeout);
}
} // namespace

int main() {
    if (!wsa_init()) return 2;

    SOCKET blocked_receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET allowed_receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (blocked_receiver == INVALID_SOCKET || allowed_receiver == INVALID_SOCKET) return 3;
    sockaddr_in blocked_address{};
    sockaddr_in allowed_address{};
    if (!bind_loopback_udp(blocked_receiver, blocked_address) ||
        !bind_loopback_udp(allowed_receiver, allowed_address)) return 4;

    const auto blocked_port = ntohs(blocked_address.sin_port);
    const auto allowed_port = ntohs(allowed_address.sin_port);
    fw::RuleEngine engine(fw::Action::ALLOW);
    fw::Rule block_test_port;
    block_test_port.action = fw::Action::BLOCK;
    block_test_port.proto = fw::Proto::UDP;
    block_test_port.dst_port_start = blocked_port;
    block_test_port.dst_port_end = blocked_port;
    block_test_port.description = "WinDivert integration test drop";
    engine.add_rule(std::move(block_test_port));

    fw::LiveStats stats;
    fw::RingBuffer<fw::PacketRecord> records(32);
    const std::string filter = "udp.DstPort == " + std::to_string(blocked_port) +
        " or udp.DstPort == " + std::to_string(allowed_port);
    fw::NfqCapture capture(engine, stats, records, nullptr, nullptr, nullptr, 0,
                           nullptr, filter);
    if (!capture.open()) {
        const DWORD error = GetLastError();
        closesocket(blocked_receiver);
        closesocket(allowed_receiver);
        wsa_cleanup();
        std::cerr << "WinDivert capture initialization failed (Win32 " << error << ").\n";
        if (error == ERROR_ACCESS_DENIED) {
            std::cerr << "Run this test from an elevated Administrator process.\n";
            return 77;
        }
        return 6;
    }

    std::thread capture_thread([&capture] { capture.run(); });
    const auto ready_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!stats.enforcement_ready && std::chrono::steady_clock::now() < ready_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    SOCKET sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    const char blocked_payload[] = "must be blocked";
    const int blocked_sent = sender == INVALID_SOCKET ? SOCKET_ERROR : sendto(
        sender, blocked_payload, static_cast<int>(sizeof(blocked_payload)), 0,
        reinterpret_cast<sockaddr*>(&blocked_address), sizeof(blocked_address));
    const auto blocked_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (stats.blocked.load() == 0 && std::chrono::steady_clock::now() < blocked_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    const char allowed_payload[] = "must be allowed";
    const int allowed_sent = sender == INVALID_SOCKET ? SOCKET_ERROR : sendto(
        sender, allowed_payload, static_cast<int>(sizeof(allowed_payload)), 0,
        reinterpret_cast<sockaddr*>(&allowed_address), sizeof(allowed_address));
    const auto allowed_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (stats.allowed.load() == 0 && std::chrono::steady_clock::now() < allowed_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    const int blocked_received = wait_for_packet(blocked_receiver, 400000);
    const int allowed_received = wait_for_packet(allowed_receiver, 400000);
    capture.stop();
    if (capture_thread.joinable()) capture_thread.join();
    if (sender != INVALID_SOCKET) closesocket(sender);
    closesocket(blocked_receiver);
    closesocket(allowed_receiver);
    wsa_cleanup();

    const bool passed = blocked_sent != SOCKET_ERROR && allowed_sent != SOCKET_ERROR &&
        stats.blocked.load() > 0 && stats.allowed.load() > 0 &&
        blocked_received == 0 && allowed_received == 1;
    if (!passed) {
        std::cerr << "WinDivert allow/block verdicts failed: blocked=" << stats.blocked.load()
                  << " allowed=" << stats.allowed.load()
                  << " blocked_socket=" << blocked_received
                  << " allowed_socket=" << allowed_received << "\n";
        return 1;
    }
    std::cout << "WinDivert integration passed: BLOCK dropped its UDP packet; ALLOW reinjected its packet.\n";
    return 0;
}
