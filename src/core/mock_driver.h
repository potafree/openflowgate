// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ofg {

struct ProcKey {
    uint32_t pid = 0;
    uint64_t create_time_100ns = 0;
    bool operator<(const ProcKey& o) const {
        return (pid != o.pid) ? (pid < o.pid) : (create_time_100ns < o.create_time_100ns);
    }
};

struct MockProcNode {
    uint32_t pid = 0;
    uint32_t parent_pid = 0;
    uint64_t create_time_100ns = 0;
    std::wstring nt_path;
    bool alive = true;
    uint32_t inherited_rule_id = 0;
};

struct MockVerdictOutcome {
    uint32_t action = OFG_VERDICT_PERMIT;
    uint32_t target_proxy_pid = 0;
    uint8_t  redirect_addr[28]{};
    bool timed_out = false;
};

struct MockUdpPacket {
    uint64_t endpoint_id = 0;
    uint8_t  remote_addr[28]{};
    std::vector<uint8_t> data;
};

// Pure user-mode simulation of drivers/windows/ofg_wfp.sys for host-clean Tier-A tests.
class MockKernelDriver {
public:
    MockKernelDriver();

    void reset();

    // Session lifecycle & watchdog
    ofg_status_t session_start(const OFG_SESSION_CONFIG& cfg, uint64_t now_ms);
    void session_stop();
    void heartbeat(uint64_t now_ms);
    void tick_watchdog(uint64_t now_ms);
    void simulate_process_crash_cleanup();

    // Rules & Process tree
    void replace_rules(const std::vector<ofg_rule_t>& rules);
    void append_rule(const ofg_rule_t& rule, bool to_head);
    void clear_rules();
    size_t rule_count() const;

    void notify_process_create(uint32_t pid, uint32_t parent_pid, uint64_t create_time_100ns, std::wstring nt_path, uint32_t explicit_rule_id = 0);
    void notify_process_exit(uint32_t pid, uint64_t create_time_100ns);
    std::optional<std::wstring> query_process_path(uint32_t pid) const;
    std::optional<MockProcNode> lookup_alive_process(uint32_t pid) const;

    // Pool quota simulation (16 MiB total / 8 MiB pend bucket)
    void set_pend_pool_used_for_test(uint64_t bytes);
    OFG_KERNEL_STATS stats() const;

    // Pending classify & TCP/UDP event injection
    // Simulates an outbound TCP connect hitting ALE_CONNECT_REDIRECT:
    // invokes user callback (if USER_SYNC_VERDICT), waits for verdict or auto-PERMIT on timeout.
    MockVerdictOutcome simulate_tcp_connect(
        uint32_t pid,
        uint16_t ip_family,
        const uint8_t local_addr[28],
        const uint8_t remote_addr[28],
        uint64_t now_ms,
        const std::function<void(const ofg_conn_info_t&)>& on_connect_req,
        uint64_t simulated_callback_delay_ms = 0,
        uint64_t* out_endpoint_id = nullptr);

    ofg_status_t submit_verdict(uint64_t classify_id, const ofg_verdict_t& verdict);
    ofg_status_t disable_filtering(uint64_t endpoint_id, uint8_t protocol);
    ofg_status_t get_endpoint_info(uint64_t endpoint_id, uint8_t protocol, ofg_conn_info_t* out_info) const;

    // UDP simulation
    uint64_t simulate_udp_create(uint32_t pid, uint16_t ip_family, const uint8_t local_addr[28]);
    void simulate_udp_close(uint64_t endpoint_id);
    bool is_udp_filtered(uint64_t endpoint_id) const;
    ofg_status_t udp_inject_send(uint64_t endpoint_id, const uint8_t* remote_addr, size_t addr_len, const uint8_t* data, size_t len);
    ofg_status_t udp_inject_recv(uint64_t endpoint_id, const uint8_t* remote_addr, size_t addr_len, const uint8_t* data, size_t len);

    std::vector<MockUdpPacket> injected_sends() const;
    std::vector<MockUdpPacket> injected_recvs() const;

    OFG_SESSION_STATE state() const;
    uint32_t clamped_heartbeat_timeout_ms() const;

private:
    mutable std::mutex mu_;
    OFG_SESSION_STATE state_ = OFG_STATE_STANDBY;
    OFG_SESSION_CONFIG cfg_{};
    uint64_t last_heartbeat_ms_ = 0;
    uint64_t next_endpoint_id_ = 100;
    uint64_t next_classify_id_ = 1;

    uint64_t pool_proc_bytes_ = 0;
    uint64_t pool_flow_bytes_ = 0;
    uint64_t pool_pend_bytes_ = 0;
    uint32_t pool_failopen_count_ = 0;

    std::vector<ofg_rule_t> rules_;
    std::map<ProcKey, MockProcNode> proc_history_;
    std::map<uint32_t, ProcKey> alive_pid_index_;

    std::map<uint64_t, ofg_conn_info_t> tcp_endpoints_;
    std::map<uint64_t, ofg_conn_info_t> udp_endpoints_;
    std::map<uint64_t, bool> udp_bypassed_;
    std::map<uint64_t, MockVerdictOutcome> pending_verdicts_;
    std::map<uint64_t, bool> pending_resolved_;

    std::vector<MockUdpPacket> udp_sends_;
    std::vector<MockUdpPacket> udp_recvs_;

    bool matches_rules_locked(uint32_t pid, uint8_t protocol, uint16_t ip_family, uint32_t* out_flags) const;
};

// Shared process-local mock driver instance used when OFG_SESSION_FLAG_MOCK is set.
MockKernelDriver& global_mock_driver();

} // namespace ofg
