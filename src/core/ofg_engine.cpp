// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/mock_driver.h"
#include "core/proc_cache.h"
#include "core/win32_transport.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <cstring>
#include <memory>

namespace ofg {

MockKernelDriver& global_mock_driver() {
    static MockKernelDriver instance;
    return instance;
}

MockKernelDriver::MockKernelDriver() {
    reset();
}

void MockKernelDriver::reset() {
    std::lock_guard<std::mutex> lk(mu_);
    state_ = OFG_STATE_STANDBY;
    cfg_ = OFG_SESSION_CONFIG{};
    last_heartbeat_ms_ = 0;
    next_endpoint_id_ = 100;
    next_classify_id_ = 1;
    pool_proc_bytes_ = 0;
    pool_flow_bytes_ = 0;
    pool_pend_bytes_ = 0;
    pool_failopen_count_ = 0;
    rules_.clear();
    proc_history_.clear();
    alive_pid_index_.clear();
    tcp_endpoints_.clear();
    udp_endpoints_.clear();
    udp_bypassed_.clear();
    pending_verdicts_.clear();
    pending_resolved_.clear();
    udp_sends_.clear();
    udp_recvs_.clear();
}

ofg_status_t MockKernelDriver::session_start(const OFG_SESSION_CONFIG& cfg, uint64_t now_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    if (cfg.abi_version != OFG_ABI_VERSION) {
        return OFG_ERR_VERSION_MISMATCH;
    }
    cfg_ = cfg;
    uint32_t hb = cfg.heartbeat_timeout_ms == 0 ? OFG_HEARTBEAT_DEFAULT_MS : cfg.heartbeat_timeout_ms;
    cfg_.heartbeat_timeout_ms = std::clamp(hb, OFG_HEARTBEAT_MIN_MS, OFG_HEARTBEAT_MAX_MS);
    if (cfg_.verdict_timeout_ms == 0) cfg_.verdict_timeout_ms = OFG_VERDICT_TIMEOUT_DEFAULT_MS;
    last_heartbeat_ms_ = now_ms;
    state_ = OFG_STATE_ACTIVE;
    return OFG_OK;
}

void MockKernelDriver::session_stop() {
    std::lock_guard<std::mutex> lk(mu_);
    state_ = OFG_STATE_STANDBY;
    pending_verdicts_.clear();
    pending_resolved_.clear();
    pool_pend_bytes_ = 0;
}

void MockKernelDriver::heartbeat(uint64_t now_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    if (state_ == OFG_STATE_ACTIVE) {
        last_heartbeat_ms_ = now_ms;
    }
}

void MockKernelDriver::tick_watchdog(uint64_t now_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    if (state_ == OFG_STATE_ACTIVE && now_ms > last_heartbeat_ms_ &&
        (now_ms - last_heartbeat_ms_) > cfg_.heartbeat_timeout_ms) {
        state_ = OFG_STATE_FAIL_OPEN;
        pending_verdicts_.clear();
        pending_resolved_.clear();
        pool_pend_bytes_ = 0;
    }
}

void MockKernelDriver::simulate_process_crash_cleanup() {
    std::lock_guard<std::mutex> lk(mu_);
    state_ = OFG_STATE_FAIL_OPEN;
    pending_verdicts_.clear();
    pending_resolved_.clear();
    pool_pend_bytes_ = 0;
}

void MockKernelDriver::replace_rules(const std::vector<ofg_rule_t>& rules) {
    std::lock_guard<std::mutex> lk(mu_);
    rules_ = rules;
}

void MockKernelDriver::append_rule(const ofg_rule_t& rule, bool to_head) {
    std::lock_guard<std::mutex> lk(mu_);
    if (to_head) rules_.insert(rules_.begin(), rule);
    else rules_.push_back(rule);
}

void MockKernelDriver::clear_rules() {
    std::lock_guard<std::mutex> lk(mu_);
    rules_.clear();
}

size_t MockKernelDriver::rule_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return rules_.size();
}

void MockKernelDriver::notify_process_create(
    uint32_t pid,
    uint32_t parent_pid,
    uint64_t create_time_100ns,
    std::wstring nt_path,
    uint32_t explicit_rule_id) {
    std::lock_guard<std::mutex> lk(mu_);
    uint32_t inherited = explicit_rule_id;
    if (inherited == 0) {
        auto pit = alive_pid_index_.find(parent_pid);
        if (pit != alive_pid_index_.end()) {
            auto pnode = proc_history_.find(pit->second);
            if (pnode != proc_history_.end() && pnode->second.alive) {
                inherited = pnode->second.inherited_rule_id;
            }
        }
    }
    ProcKey key{pid, create_time_100ns};
    MockProcNode node;
    node.pid = pid;
    node.parent_pid = parent_pid;
    node.create_time_100ns = create_time_100ns;
    node.nt_path = std::move(nt_path);
    node.alive = true;
    node.inherited_rule_id = inherited;

    pool_proc_bytes_ += sizeof(MockProcNode) + node.nt_path.size() * sizeof(wchar_t);
    proc_history_[key] = std::move(node);
    alive_pid_index_[pid] = key;
}

void MockKernelDriver::notify_process_exit(uint32_t pid, uint64_t create_time_100ns) {
    std::lock_guard<std::mutex> lk(mu_);
    ProcKey key{pid, create_time_100ns};
    auto it = proc_history_.find(key);
    if (it != proc_history_.end()) {
        it->second.alive = false;
    }
    auto ait = alive_pid_index_.find(pid);
    if (ait != alive_pid_index_.end() && ait->second.create_time_100ns == create_time_100ns) {
        alive_pid_index_.erase(ait);
    }
}

std::optional<std::wstring> MockKernelDriver::query_process_path(uint32_t pid) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto ait = alive_pid_index_.find(pid);
    if (ait == alive_pid_index_.end()) return std::nullopt;
    auto it = proc_history_.find(ait->second);
    if (it == proc_history_.end() || !it->second.alive) return std::nullopt;
    return it->second.nt_path;
}

std::optional<MockProcNode> MockKernelDriver::lookup_alive_process(uint32_t pid) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto ait = alive_pid_index_.find(pid);
    if (ait == alive_pid_index_.end()) return std::nullopt;
    auto it = proc_history_.find(ait->second);
    if (it == proc_history_.end() || !it->second.alive) return std::nullopt;
    return it->second;
}

void MockKernelDriver::set_pend_pool_used_for_test(uint64_t bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    pool_pend_bytes_ = bytes;
}

OFG_KERNEL_STATS MockKernelDriver::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    OFG_KERNEL_STATS st{};
    st.session_state = static_cast<uint32_t>(state_);
    st.active_flows = static_cast<uint32_t>(tcp_endpoints_.size() + udp_endpoints_.size());
    st.pending_classifies = static_cast<uint32_t>(pending_verdicts_.size());
    st.pool_failopen_count = pool_failopen_count_;
    st.pool_proc_bytes = pool_proc_bytes_;
    st.pool_flow_bytes = pool_flow_bytes_;
    st.pool_pend_bytes = pool_pend_bytes_;
    st.total_pool_bytes = pool_proc_bytes_ + pool_flow_bytes_ + pool_pend_bytes_;
    return st;
}

bool MockKernelDriver::matches_rules_locked(uint32_t pid, uint8_t protocol, uint16_t ip_family, uint32_t* out_flags) const {
    for (const auto& r : rules_) {
        if (r.protocol != 0 && r.protocol != static_cast<int32_t>(protocol)) continue;
        if (r.process_id != 0 && r.process_id != pid) continue;
        if (r.ip_family != 0 && r.ip_family != ip_family) continue;
        *out_flags = r.action_flags;
        return true;
    }
    return false;
}

MockVerdictOutcome MockKernelDriver::simulate_tcp_connect(
    uint32_t pid,
    uint16_t ip_family,
    const uint8_t local_addr[28],
    const uint8_t remote_addr[28],
    uint64_t now_ms,
    const std::function<void(const ofg_conn_info_t&)>& on_connect_req,
    uint64_t simulated_callback_delay_ms,
    uint64_t* out_endpoint_id) {
    ofg_conn_info_t info{};
    uint64_t cid = 0;
    uint32_t verdict_timeout = OFG_VERDICT_TIMEOUT_DEFAULT_MS;

    {
        std::lock_guard<std::mutex> lk(mu_);
        // Fail-open if session not ACTIVE
        if (state_ != OFG_STATE_ACTIVE) {
            return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
        }
        // Check watchdog before classifying
        if (now_ms > last_heartbeat_ms_ && (now_ms - last_heartbeat_ms_) > cfg_.heartbeat_timeout_ms) {
            state_ = OFG_STATE_FAIL_OPEN;
            return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
        }
        // Exempt PIDs (the service process and its owning client) immediately PERMIT
        for (uint32_t i = 0; i < std::min<uint32_t>(cfg_.exempt_pid_count, 16U); ++i) {
            if (cfg_.exempt_pids[i].pid == pid) {
                return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
            }
        }
        // Pool bucket cap (8 MiB pend bucket) -> graceful Fail-Open PERMIT
        if (pool_pend_bytes_ + 512U > OFG_POOL_CAP_PEND_BYTES) {
            ++pool_failopen_count_;
            return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
        }

        uint32_t flags = OFG_ACTION_PERMIT;
        if (!matches_rules_locked(pid, 6, ip_family, &flags)) {
            return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
        }
        if (flags == OFG_ACTION_PERMIT) {
            return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
        }
        if (flags == OFG_ACTION_BLOCK) {
            return MockVerdictOutcome{OFG_VERDICT_BLOCK, 0, {}, false};
        }

        uint64_t eid = next_endpoint_id_++;
        cid = next_classify_id_++;
        info.endpoint_id = eid;
        info.classify_id = cid;
        info.process_id = pid;
        info.action_flags = flags;
        info.ip_family = ip_family;
        info.protocol = 6;
        info.direction = OFG_DIR_OUTBOUND;
        std::memcpy(info.local_addr, local_addr, 28);
        std::memcpy(info.remote_addr, remote_addr, 28);
        tcp_endpoints_[eid] = info;
        pool_flow_bytes_ += sizeof(ofg_conn_info_t);
        if (out_endpoint_id) *out_endpoint_id = eid;

        pending_verdicts_[cid] = MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, false};
        pending_resolved_[cid] = false;
        verdict_timeout = cfg_.verdict_timeout_ms;
    }

    // if user callback blocks longer than verdict_timeout_ms, kernel auto-PERMITs
    // and removes the pending entry BEFORE late verdict arrives.
    if (simulated_callback_delay_ms > verdict_timeout) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            pending_verdicts_.erase(cid);
            pending_resolved_.erase(cid);
        }
        if (on_connect_req) on_connect_req(info);
        return MockVerdictOutcome{OFG_VERDICT_PERMIT, 0, {}, true};
    }

    if (on_connect_req) on_connect_req(info);

    std::lock_guard<std::mutex> lk(mu_);
    MockVerdictOutcome outcome{OFG_VERDICT_PERMIT, 0, {}, false};
    auto it = pending_verdicts_.find(cid);
    if (it != pending_verdicts_.end()) {
        outcome = it->second;
        pending_verdicts_.erase(it);
    }
    pending_resolved_.erase(cid);
    return outcome;
}

ofg_status_t MockKernelDriver::submit_verdict(uint64_t classify_id, const ofg_verdict_t& verdict) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = pending_verdicts_.find(classify_id);
    if (it == pending_verdicts_.end()) {
        return OFG_ERR_ENDPOINT_NOT_FOUND;
    }
    MockVerdictOutcome out{};
    out.action = verdict.action;
    out.target_proxy_pid = verdict.target_proxy_pid;
    std::memcpy(out.redirect_addr, verdict.redirect_addr, 28);
    it->second = out;
    pending_resolved_[classify_id] = true;
    return OFG_OK;
}

ofg_status_t MockKernelDriver::disable_filtering(uint64_t endpoint_id, uint8_t protocol) {
    std::lock_guard<std::mutex> lk(mu_);
    if (protocol == 17) {
        if (udp_endpoints_.find(endpoint_id) == udp_endpoints_.end()) {
            return OFG_ERR_ENDPOINT_NOT_FOUND;
        }
        udp_bypassed_[endpoint_id] = true;
        return OFG_OK;
    }
    if (tcp_endpoints_.find(endpoint_id) == tcp_endpoints_.end()) {
        return OFG_ERR_ENDPOINT_NOT_FOUND;
    }
    return OFG_OK;
}

ofg_status_t MockKernelDriver::get_endpoint_info(uint64_t endpoint_id, uint8_t protocol, ofg_conn_info_t* out_info) const {
    if (!out_info) return OFG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lk(mu_);
    const auto& tbl = (protocol == 17) ? udp_endpoints_ : tcp_endpoints_;
    auto it = tbl.find(endpoint_id);
    if (it == tbl.end()) return OFG_ERR_ENDPOINT_NOT_FOUND;
    *out_info = it->second;
    return OFG_OK;
}

uint64_t MockKernelDriver::simulate_udp_create(uint32_t pid, uint16_t ip_family, const uint8_t local_addr[28]) {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t eid = next_endpoint_id_++;
    ofg_conn_info_t info{};
    info.endpoint_id = eid;
    info.process_id = pid;
    info.ip_family = ip_family;
    info.protocol = 17;
    info.direction = OFG_DIR_BOTH;
    std::memcpy(info.local_addr, local_addr, 28);
    udp_endpoints_[eid] = info;
    udp_bypassed_[eid] = false;
    return eid;
}

void MockKernelDriver::simulate_udp_close(uint64_t endpoint_id) {
    std::lock_guard<std::mutex> lk(mu_);
    udp_endpoints_.erase(endpoint_id);
    udp_bypassed_.erase(endpoint_id);
}

bool MockKernelDriver::is_udp_filtered(uint64_t endpoint_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = udp_bypassed_.find(endpoint_id);
    return it != udp_bypassed_.end() && !it->second;
}

ofg_status_t MockKernelDriver::udp_inject_send(
    uint64_t endpoint_id, const uint8_t* remote_addr, size_t addr_len, const uint8_t* data, size_t len) {
    if (!remote_addr || addr_len == 0 || (!data && len > 0)) return OFG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lk(mu_);
    if (udp_endpoints_.find(endpoint_id) == udp_endpoints_.end()) return OFG_ERR_ENDPOINT_NOT_FOUND;
    MockUdpPacket pkt{};
    pkt.endpoint_id = endpoint_id;
    std::memcpy(pkt.remote_addr, remote_addr, std::min<size_t>(addr_len, 28));
    if (len > 0) pkt.data.assign(data, data + len);
    udp_sends_.push_back(std::move(pkt));
    return OFG_OK;
}

ofg_status_t MockKernelDriver::udp_inject_recv(
    uint64_t endpoint_id, const uint8_t* remote_addr, size_t addr_len, const uint8_t* data, size_t len) {
    if (!remote_addr || addr_len == 0 || (!data && len > 0)) return OFG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lk(mu_);
    if (udp_endpoints_.find(endpoint_id) == udp_endpoints_.end()) return OFG_ERR_ENDPOINT_NOT_FOUND;
    MockUdpPacket pkt{};
    pkt.endpoint_id = endpoint_id;
    std::memcpy(pkt.remote_addr, remote_addr, std::min<size_t>(addr_len, 28));
    if (len > 0) pkt.data.assign(data, data + len);
    udp_recvs_.push_back(std::move(pkt));
    return OFG_OK;
}

std::vector<MockUdpPacket> MockKernelDriver::injected_sends() const {
    std::lock_guard<std::mutex> lk(mu_);
    return udp_sends_;
}

std::vector<MockUdpPacket> MockKernelDriver::injected_recvs() const {
    std::lock_guard<std::mutex> lk(mu_);
    return udp_recvs_;
}

OFG_SESSION_STATE MockKernelDriver::state() const {
    std::lock_guard<std::mutex> lk(mu_);
    return state_;
}

uint32_t MockKernelDriver::clamped_heartbeat_timeout_ms() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cfg_.heartbeat_timeout_ms;
}

} // namespace ofg

// --- Unified C ABI Implementation (include/openflowgate/ofg_api.h) ---

struct ofg_engine_s {
    bool use_mock = false;
    ofg_callbacks_t cbs{};
    void* user_data = nullptr;
    std::unique_ptr<ofg::Win32KernelTransport> win32_transport;
};

extern "C" {

ofg_status_t OFG_CC ofg_get_capabilities(uint64_t* out_caps, uint32_t* out_abi_version) {
    if (out_caps) {
        // Only report what the real kernel-backed session implements through this C ABI.
        // Package-id matching, unconnected-UDP interception and C-ABI rule installation are not implemented.
        *out_caps = OFG_CAP_MATCH_PROC_PATH |
                    OFG_CAP_TCP_SYNC_VERDICT;
    }
    if (out_abi_version) {
        *out_abi_version = OFG_ABI_VERSION;
    }
    return OFG_OK;
}

ofg_status_t OFG_CC ofg_driver_install(const char* service_name, const char* driver_sys_path) {
    if (!service_name || !service_name[0]) return OFG_ERR_INVALID_ARG;
    (void)driver_sys_path;
    // Driver installation is performed by the signed INF package (pnputil / installer), not by this library.
    return OFG_ERR_NOT_SUPPORTED;
}

ofg_status_t OFG_CC ofg_driver_uninstall(const char* service_name) {
    if (!service_name || !service_name[0]) return OFG_ERR_INVALID_ARG;
    return OFG_ERR_NOT_SUPPORTED;
}

ofg_status_t OFG_CC ofg_session_open(const ofg_session_opts_t* opts,
                                     const ofg_callbacks_t* cbs,
                                     void* user_data,
                                     ofg_handle_t* out_h) {
    if (!opts || !out_h) return OFG_ERR_INVALID_ARG;
    if (opts->abi_version != OFG_ABI_VERSION) return OFG_ERR_VERSION_MISMATCH;

    OFG_SESSION_CONFIG cfg{};
    cfg.abi_version = opts->abi_version;
    const bool all_users = (opts->flags & OFG_SESSION_FLAG_ALL_USERS) != 0;
    cfg.mode_flags = opts->flags & ~OFG_SESSION_FLAG_ALL_USERS;
    if (all_users) cfg.mode_flags |= OFG_MODE_FLAG_ALLOW_ALL_USERS;
    cfg.target_proxy_pid = opts->target_proxy_pid;
    cfg.heartbeat_timeout_ms = opts->heartbeat_timeout_ms;
    cfg.verdict_timeout_ms = opts->verdict_timeout_ms;
    cfg.local_tcp_v4_port = opts->local_tcp_v4_port;
    cfg.local_tcp_v6_port = opts->local_tcp_v6_port;
#if defined(_WIN32)
    /* Always exempt the session-owning process so its outbound sockets never loop back */
    cfg.exempt_pid_count = 1;
    cfg.exempt_pids[0].pid = static_cast<uint32_t>(GetCurrentProcessId());
#endif

    bool is_mock = (opts->flags & OFG_SESSION_FLAG_MOCK) != 0;
    if (!is_mock) {
#if defined(_WIN32)
        if (!all_users) {
            // Default to the calling user's SID; refuse to open if it cannot be determined.
            if (!ofg::query_current_process_user_sid(cfg.target_user_sid, cfg.target_user_sid_len)) {
                return OFG_ERR_PERMISSION_DENIED;
            }
        }
        auto transport = std::make_unique<ofg::Win32KernelTransport>();
        ofg_callbacks_t cb_copy{};
        if (cbs) cb_copy = *cbs;
        ofg_status_t st = transport->open(cfg, cb_copy, user_data);
        if (st != OFG_OK) return st;
        auto* eng = new ofg_engine_s();
        eng->use_mock = false;
        eng->cbs = cb_copy;
        eng->user_data = user_data;
        eng->win32_transport = std::move(transport);
        *out_h = eng;
        return OFG_OK;
#else
        return OFG_ERR_DRIVER_UNAVAILABLE;
#endif
    }

    ofg_status_t st = ofg::global_mock_driver().session_start(cfg, 1000);
    if (st != OFG_OK) return st;

    auto* eng = new ofg_engine_s();
    eng->use_mock = true;
    if (cbs) eng->cbs = *cbs;
    eng->user_data = user_data;
    if (eng->cbs.on_thread_start) {
        eng->cbs.on_thread_start(eng->user_data);
    }
    *out_h = eng;
    return OFG_OK;
}

ofg_status_t OFG_CC ofg_session_close(ofg_handle_t h) {
    if (!h) return OFG_ERR_INVALID_ARG;
    if (h->use_mock) {
        if (h->cbs.on_thread_end) {
            h->cbs.on_thread_end(h->user_data);
        }
        ofg::global_mock_driver().session_stop();
    } else if (h->win32_transport) {
        h->win32_transport->close();
    }
    delete h;
    return OFG_OK;
}

ofg_status_t OFG_CC ofg_rules_replace(ofg_handle_t h, const ofg_rule_t* rules, size_t count) {
    if (!h || (!rules && count > 0)) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    std::vector<ofg_rule_t> vec;
    if (count > 0) vec.assign(rules, rules + count);
    ofg::global_mock_driver().replace_rules(vec);
    return OFG_OK;
}

ofg_status_t OFG_CC ofg_rules_append(ofg_handle_t h, const ofg_rule_t* rule, int32_t to_head) {
    if (!h || !rule) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    ofg::global_mock_driver().append_rule(*rule, to_head != 0);
    return OFG_OK;
}

ofg_status_t OFG_CC ofg_rules_clear(ofg_handle_t h) {
    if (!h) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    ofg::global_mock_driver().clear_rules();
    return OFG_OK;
}

ofg_status_t OFG_CC ofg_verdict_submit(ofg_handle_t h, uint64_t classify_id, const ofg_verdict_t* verdict) {
    if (!h || !verdict) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) {
        if (!h->win32_transport) return OFG_ERR_NOT_INITIALIZED;
        return h->win32_transport->submit_verdict(classify_id, *verdict);
    }
    return ofg::global_mock_driver().submit_verdict(classify_id, *verdict);
}

ofg_status_t OFG_CC ofg_endpoint_disable_filtering(ofg_handle_t h, uint64_t endpoint_id, uint8_t protocol) {
    if (!h) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    return ofg::global_mock_driver().disable_filtering(endpoint_id, protocol);
}

ofg_status_t OFG_CC ofg_endpoint_get_info(ofg_handle_t h, uint64_t endpoint_id, uint8_t protocol, ofg_conn_info_t* out_info) {
    if (!h || !out_info) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    return ofg::global_mock_driver().get_endpoint_info(endpoint_id, protocol, out_info);
}

ofg_status_t OFG_CC ofg_udp_inject_send(ofg_handle_t h,
                                        uint64_t endpoint_id,
                                        const uint8_t* remote_sockaddr,
                                        size_t addr_len,
                                        const uint8_t* data,
                                        size_t len) {
    if (!h) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    return ofg::global_mock_driver().udp_inject_send(endpoint_id, remote_sockaddr, addr_len, data, len);
}

ofg_status_t OFG_CC ofg_udp_inject_recv(ofg_handle_t h,
                                        uint64_t endpoint_id,
                                        const uint8_t* remote_sockaddr,
                                        size_t addr_len,
                                        const uint8_t* data,
                                        size_t len) {
    if (!h) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) return OFG_ERR_NOT_SUPPORTED;
    return ofg::global_mock_driver().udp_inject_recv(endpoint_id, remote_sockaddr, addr_len, data, len);
}

ofg_status_t OFG_CC ofg_process_query_path_w(ofg_handle_t h,
                                             uint32_t pid,
                                             uint16_t* out_utf16_buf,
                                             uint32_t buf_chars) {
    if (!h || !out_utf16_buf || buf_chars == 0) return OFG_ERR_INVALID_ARG;
    if (!h->use_mock) {
        // Fast correctness-verified (PID, CreateTime) cache before kernel IOCTL fallback
        if (ofg::global_proc_cache().query_live_pid(pid, out_utf16_buf, buf_chars)) {
            return OFG_OK;
        }
        if (h->win32_transport) {
            return h->win32_transport->query_process_path(pid, out_utf16_buf, buf_chars);
        }
        return OFG_ERR_ENDPOINT_NOT_FOUND;
    }
    auto path = ofg::global_mock_driver().query_process_path(pid);
    if (!path) return OFG_ERR_ENDPOINT_NOT_FOUND;
    size_t n = std::min<size_t>(path->size(), static_cast<size_t>(buf_chars - 1));
    for (size_t i = 0; i < n; ++i) {
        out_utf16_buf[i] = static_cast<uint16_t>((*path)[i]);
    }
    out_utf16_buf[n] = 0;
    return OFG_OK;
}

} // extern "C"
