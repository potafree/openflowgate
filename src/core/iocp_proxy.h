// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace ofg {

// Compact binary wire header sent by the OpenFlowGate IOCP relay to the downstream
// proxy core's loopback listener so it receives the pre-resolved process path and
// original destination without calling GetExtendedTcpTable.
// Layout (all multi-byte integers little-endian, total = 32 + path_len bytes):
//   [0..3]   uint32_t magic       = 0x5247464F ('OFGR')
//   [4..5]   uint16_t version     = 1
//   [6..7]   uint16_t ip_family   = 2 (IPv4) | 23 (IPv6)
//   [8..9]   uint16_t orig_port   = host-order port (1..65535)
//   [10..11] uint16_t path_len    = UTF-8 process path length (0..1024)
//   [12..15] uint32_t pid         = originating process PID
//   [16..31] uint8_t  orig_ip[16] = IPv4 in bytes [0..3], IPv6 in [0..15]
//   [32..]   uint8_t  path[path_len]
inline constexpr uint32_t kOfgWireMagic = 0x5247464FU;
inline constexpr uint16_t kOfgWireVersion = 1U;
inline constexpr uint16_t kOfgWireVersionAuth = 2U;
inline constexpr size_t kOfgWireTokenBytes = 32U;
inline constexpr size_t kOfgWireFixedBytes = 32U;
inline constexpr size_t kOfgWireV2FixedBytes = 64U;
inline constexpr uint16_t kOfgWireMaxPathBytes = 1024U;

struct RedirectMetadata {
    uint16_t ip_family = 2; // AF_INET
    uint16_t orig_port = 0;
    uint8_t  orig_ip[16]{};
    uint32_t pid = 0;
    std::string process_path_utf8;
};

struct IocpProxyConfig {
    std::string listen_host = "127.0.0.1";
    uint16_t tcp_listen_port = 0; // 0 = ephemeral
    uint16_t udp_listen_port = 0; // 0 = disabled unless enable_udp is true
    bool enable_udp = false;

    std::string upstream_host = "127.0.0.1";
    uint16_t upstream_tcp_port = 0;
    uint16_t upstream_udp_port = 0;

    // 1 single IOCP worker thread by default (zero thread-per-connection).
    uint32_t worker_threads = 1;
    uint32_t accept_pool_size = 16;

    // If true, prepend OFG Redirect Frame header before pumping TCP bytes.
    // When has_auth_token is true, emits OFGR v2 with 32-byte per-session token.
    bool prepend_ofg_header = false;
    bool has_auth_token = false;
    uint8_t auth_token[32]{};
    // Optional resolver invoked on AcceptEx completion (falls back to WFP
    // SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT if unset).
    std::function<bool(uintptr_t accepted_socket, RedirectMetadata& out)> metadata_resolver;
};

struct IocpProxyStats {
    uint32_t worker_threads = 0;
    uint64_t active_tcp_sessions = 0;
    uint64_t total_tcp_sessions = 0;
    uint64_t total_tcp_bytes = 0;
    uint64_t total_udp_packets = 0;
    uint64_t total_udp_bytes = 0;
    uint64_t pool_alloc_hits = 0;
    uint64_t pool_alloc_misses = 0;
};

// Pure native Windows IOCP TCP + UDP proxy relay:
// - Single shared IOCP handle (CreateIoCompletionPort + GetQueuedCompletionStatusEx)
// - AcceptEx + ConnectEx + WSARecv/WSASend + WSARecvFrom/WSASendTo
// - Pooled 64 KiB slab buffers (leased only while a send is back-pressured), zero per-chunk heap allocation, zero thread-per-connection
class IocpProxyEngine {
public:
    IocpProxyEngine();
    ~IocpProxyEngine();

    IocpProxyEngine(const IocpProxyEngine&) = delete;
    IocpProxyEngine& operator=(const IocpProxyEngine&) = delete;

    bool start(const IocpProxyConfig& cfg, std::string* err_out = nullptr);
    void stop();

    bool is_running() const;
    uint16_t bound_tcp_port() const;
    uint16_t bound_udp_port() const;
    IocpProxyStats stats() const;

    // Encodes OFG Redirect Frame v1 header into out_buf (must be >= 32 + path_len).
    // Returns encoded byte count, or 0 on error.
    static size_t encode_ofg_wire_header(const RedirectMetadata& meta, uint8_t* out_buf, size_t cap);

    // Encodes OFG Redirect Frame v2 authenticated header (64 + path_len bytes).
    static size_t encode_ofg_wire_header_v2(
        const RedirectMetadata& meta, const uint8_t auth_token[32], uint8_t* out_buf, size_t cap);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ofg
