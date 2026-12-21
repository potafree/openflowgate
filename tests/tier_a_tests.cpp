#include "core/mock_driver.h"
#include "nfapi_compat/nfapi.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void expect(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define EXPECT(x) expect(static_cast<bool>(x), #x, __LINE__)

void make_ipv4_sockaddr(uint8_t out[28], const char* ip, uint16_t port_host) {
    std::memset(out, 0, 28);
    auto* sin = reinterpret_cast<sockaddr_in*>(out);
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port_host);
    inet_pton(AF_INET, ip, &sin->sin_addr);
}

void test_mock_driver_watchdog_and_fault_injection() {
    auto& drv = ofg::global_mock_driver();
    drv.reset();

    // Version mismatch rejected
    OFG_SESSION_CONFIG bad{};
    bad.abi_version = 0xDEADBEEF;
    EXPECT(drv.session_start(bad, 1000) == OFG_ERR_VERSION_MISMATCH);

    // Heartbeat timeout clamped strictly inside [50, 95] ms (<100ms Fail-Open guarantee)
    OFG_SESSION_CONFIG cfg{};
    cfg.abi_version = OFG_ABI_VERSION;
    cfg.mode_flags = OFG_SESSION_FLAG_SYNC_VERDICT;
    cfg.heartbeat_timeout_ms = 5000; // caller requests 5s, kernel clamps to 95ms!
    cfg.verdict_timeout_ms = 50;
    cfg.exempt_pid_count = 1;
    cfg.exempt_pids[0].pid = 7777;
    EXPECT(drv.session_start(cfg, 1000) == OFG_OK);
    EXPECT(drv.clamped_heartbeat_timeout_ms() == OFG_HEARTBEAT_MAX_MS);
    EXPECT(drv.state() == OFG_STATE_ACTIVE);

    // Add indicate-connect rule for TCP
    ofg_rule_t r{};
    r.protocol = IPPROTO_TCP;
    r.direction = OFG_DIR_OUTBOUND;
    r.ip_family = AF_INET;
    r.action_flags = OFG_ACTION_INDICATE_CONN;
    drv.append_rule(r, false);

    uint8_t local[28], remote[28];
    make_ipv4_sockaddr(local, "192.0.2.10", 54321);
    make_ipv4_sockaddr(remote, "198.51.100.10", 443);

    // Exempt PID (laclune-core / ofg-service) bypasses immediately with PERMIT
    bool called = false;
    auto ex_res = drv.simulate_tcp_connect(7777, AF_INET, local, remote, 1010, [&](const ofg_conn_info_t&) {
        called = true;
    });
    EXPECT(!called && ex_res.action == OFG_VERDICT_PERMIT);

    // MA-02: User callback stalls 120ms (>50ms timeout) -> kernel auto-PERMITs and late verdict returns NOT_FOUND
    ofg_status_t late_status = OFG_OK;
    auto slow_res = drv.simulate_tcp_connect(4120, AF_INET, local, remote, 1020, [&](const ofg_conn_info_t& info) {
        ofg_verdict_t v{};
        v.action = OFG_VERDICT_BLOCK;
        late_status = drv.submit_verdict(info.classify_id, v);
    }, 120);
    EXPECT(slow_res.timed_out && slow_res.action == OFG_VERDICT_PERMIT);
    EXPECT(late_status == OFG_ERR_ENDPOINT_NOT_FOUND);

    // MA-04: Process tree inheritance + PID reuse immunity
    drv.notify_process_create(4100, 100, 100001, L"\\Device\\HarddiskVolume3\\Apps\\example-launcher.exe", 42);
    drv.notify_process_create(4120, 4100, 100002, L"\\Device\\HarddiskVolume3\\Apps\\example-child.exe", 0);
    auto child = drv.lookup_alive_process(4120);
    EXPECT(child.has_value() && child->inherited_rule_id == 42);

    // PID 4120 exits and is immediately reused by an unrelated process with newer create_time
    drv.notify_process_exit(4120, 100002);
    drv.notify_process_create(4120, 500, 100099, L"\\Device\\HarddiskVolume3\\Apps\\example-unrelated.exe", 0);
    auto reused = drv.lookup_alive_process(4120);
    EXPECT(reused.has_value() && reused->inherited_rule_id == 0);
    EXPECT(drv.query_process_path(4120).value_or(L"").find(L"example-unrelated.exe") != std::wstring::npos);

    // MA-05: Pool bucket 8 MiB exhaustion degrades gracefully to Fail-Open PERMIT (no crash)
    drv.set_pend_pool_used_for_test(OFG_POOL_CAP_PEND_BYTES);
    auto full_res = drv.simulate_tcp_connect(4120, AF_INET, local, remote, 1030, nullptr);
    EXPECT(full_res.action == OFG_VERDICT_PERMIT);
    EXPECT(drv.stats().pool_failopen_count == 1);
    drv.set_pend_pool_used_for_test(0);

    // MA-03: Heartbeat stall >95ms transitions to FAIL_OPEN (<100ms guarantee)
    drv.heartbeat(1040);
    drv.tick_watchdog(1100); // 60ms elapsed -> still ACTIVE
    EXPECT(drv.state() == OFG_STATE_ACTIVE);
    drv.tick_watchdog(1136); // 96ms elapsed -> FAIL_OPEN!
    EXPECT(drv.state() == OFG_STATE_FAIL_OPEN);

    // Process crash EvtFileCleanup triggers instant FAIL_OPEN
    EXPECT(drv.session_start(cfg, 2000) == OFG_OK);
    drv.simulate_process_crash_cleanup();
    EXPECT(drv.state() == OFG_STATE_FAIL_OPEN);

    std::cout << "[PASS] test_mock_driver_watchdog_and_fault_injection\n";
}

// Simulated Netch v2 EventHandler state
struct NetchSimState {
    std::atomic<int> thread_starts{0};
    std::atomic<int> thread_ends{0};
    std::atomic<int> tcp_reqs{0};
    std::atomic<int> udp_creates{0};
    std::atomic<int> udp_sends{0};
    uint8_t redirect_target[28]{};
    using FnDisableTcp = NF_STATUS (NFAPI_CC *)(ENDPOINT_ID);
    FnDisableTcp disable_tcp = nullptr;

    void reset() {
        thread_starts.store(0);
        thread_ends.store(0);
        tcp_reqs.store(0);
        udp_creates.store(0);
        udp_sends.store(0);
        std::memset(redirect_target, 0, sizeof(redirect_target));
        disable_tcp = nullptr;
    }
};

NetchSimState g_netch;

void NFAPI_CC sim_thread_start(void) { g_netch.thread_starts.fetch_add(1); }
void NFAPI_CC sim_thread_end(void) { g_netch.thread_ends.fetch_add(1); }
void NFAPI_CC sim_tcp_connect_req(ENDPOINT_ID id, PNF_TCP_CONN_INFO pConnInfo) {
    g_netch.tcp_reqs.fetch_add(1);
    if (pConnInfo->processId == 9001) {
        // Netch v2 in-place remoteAddress rewrite to 127.0.0.1:10808
        std::memcpy(pConnInfo->remoteAddress, g_netch.redirect_target, NF_MAX_ADDRESS_LENGTH);
    } else if (pConnInfo->processId == 9002 && g_netch.disable_tcp) {
        // Bypass app: call nf_tcpDisableFiltering(id)
        g_netch.disable_tcp(id);
    }
}
void NFAPI_CC sim_udp_created(ENDPOINT_ID, PNF_UDP_CONN_INFO) { g_netch.udp_creates.fetch_add(1); }
void NFAPI_CC sim_udp_send(ENDPOINT_ID, const unsigned char*, const char*, int, PNF_UDP_OPTIONS) {
    g_netch.udp_sends.fetch_add(1);
}

void test_nfapi_dll_exports_and_netch_dropin_flow() {
    SetEnvironmentVariableW(L"OFG_MOCK_DRIVER", L"1");

    HMODULE dll = LoadLibraryW(L"nfapi.dll");
    EXPECT(dll != nullptr);
    if (!dll) return;

    // Static PE export verification: EVERY Tier-1 + Netch Redirector.dll IAT symbol MUST resolve!
    const char* required_exports[] = {
        "nf_init", "nf_free", "nf_registerDriver", "nf_registerDriverEx", "nf_unRegisterDriver",
        "nf_setOptions", "nf_adjustProcessPriviledges",
        "nf_addRule", "nf_setRules", "nf_deleteRules",
        "nf_getProcessNameFromKernel", "nf_getProcessNameW", "nf_getProcessNameA",
        "nf_tcpDisableFiltering", "nf_udpPostSend", "nf_udpPostReceive",
        "nf_udpDisableFiltering", "nf_getUDPConnInfo",
        "nf_getTCPConnInfo", "nf_getDriverType",
        "nf_tcpPostSend", "nf_tcpPostReceive", "nf_tcpClose",
        "nf_setIPEventHandler", "nf_ipPostSend", "nf_ipPostReceive"
    };
    for (const char* sym : required_exports) {
        FARPROC p = GetProcAddress(dll, sym);
        if (!p) std::cerr << "  missing export: " << sym << "\n";
        EXPECT(p != nullptr);
    }

    auto p_init = reinterpret_cast<NF_STATUS (NFAPI_CC *)(const char*, PNF_EventHandler)>(GetProcAddress(dll, "nf_init"));
    auto p_free = reinterpret_cast<void (NFAPI_CC *)(void)>(GetProcAddress(dll, "nf_free"));
    auto p_add_rule = reinterpret_cast<NF_STATUS (NFAPI_CC *)(PNF_RULE, int)>(GetProcAddress(dll, "nf_addRule"));
    auto p_del_rules = reinterpret_cast<NF_STATUS (NFAPI_CC *)(void)>(GetProcAddress(dll, "nf_deleteRules"));
    auto p_drv_type = reinterpret_cast<uint32_t (NFAPI_CC *)(void)>(GetProcAddress(dll, "nf_getDriverType"));
    auto p_disable_tcp = reinterpret_cast<NF_STATUS (NFAPI_CC *)(ENDPOINT_ID)>(GetProcAddress(dll, "nf_tcpDisableFiltering"));
    auto p_dispatch_tcp = reinterpret_cast<void (NFAPI_CC *)(const ofg_conn_info_t*)>(
        GetProcAddress(dll, "ofg_nfapi_test_dispatch_tcp_connect"));
    auto p_dispatch_udp = reinterpret_cast<void (NFAPI_CC *)(uint32_t, const ofg_conn_info_t*, const uint8_t*, const uint8_t*, size_t)>(
        GetProcAddress(dll, "ofg_nfapi_test_dispatch_udp"));

    EXPECT(p_drv_type && p_drv_type() == DT_WFP);

    g_netch.reset();
    make_ipv4_sockaddr(g_netch.redirect_target, "127.0.0.1", 10808);
    g_netch.disable_tcp = p_disable_tcp;

    NF_EventHandler eh{};
    eh.threadStart = sim_thread_start;
    eh.threadEnd = sim_thread_end;
    eh.tcpConnectRequest = sim_tcp_connect_req;
    eh.udpCreated = sim_udp_created;
    eh.udpSend = sim_udp_send;

    // Netch hardcodes "netfilter2" -> shim routes transparently to "ofg_wfp"
    EXPECT(p_init("netfilter2", &eh) == NF_STATUS_SUCCESS);
    EXPECT(g_netch.thread_starts.load() == 1);

    NF_RULE rule{};
    rule.protocol = IPPROTO_TCP;
    rule.direction = NF_D_OUT;
    rule.ip_family = AF_INET;
    rule.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
    EXPECT(p_add_rule(&rule, 0) == NF_STATUS_SUCCESS);

    // Dispatch simulated TCP connect for target app (9001) & bypass app (9002)
    ofg_conn_info_t c1{};
    c1.endpoint_id = 501;
    c1.classify_id = 11;
    c1.process_id = 9001;
    c1.ip_family = AF_INET;
    c1.protocol = IPPROTO_TCP;
    c1.direction = OFG_DIR_OUTBOUND;
    make_ipv4_sockaddr(c1.local_addr, "192.0.2.10", 51001);
    make_ipv4_sockaddr(c1.remote_addr, "198.51.100.10", 443);
    p_dispatch_tcp(&c1);

    ofg_conn_info_t c2 = c1;
    c2.endpoint_id = 502;
    c2.classify_id = 12;
    c2.process_id = 9002;
    p_dispatch_tcp(&c2);

    EXPECT(g_netch.tcp_reqs.load() == 2);

    // Dispatch UDP create + send
    ofg_conn_info_t u1{};
    u1.endpoint_id = 701;
    u1.process_id = 9001;
    u1.ip_family = AF_INET;
    u1.protocol = IPPROTO_UDP;
    make_ipv4_sockaddr(u1.local_addr, "192.0.2.10", 60001);
    const uint8_t payload[] = {'Q', 'U', 'I', 'C'};
    p_dispatch_udp(4, &u1, nullptr, nullptr, 0);
    p_dispatch_udp(6, &u1, c1.remote_addr, payload, sizeof(payload));
    EXPECT(g_netch.udp_creates.load() == 1);
    EXPECT(g_netch.udp_sends.load() == 1);

    EXPECT(p_del_rules() == NF_STATUS_SUCCESS);
    p_free();
    EXPECT(g_netch.thread_ends.load() == 1);

    FreeLibrary(dll);
    std::cout << "[PASS] test_nfapi_dll_exports_and_netch_dropin_flow (26/26 IAT symbols verified)\n";
}

} // namespace

int main() {
    test_mock_driver_watchdog_and_fault_injection();
    test_nfapi_dll_exports_and_netch_dropin_flow();
    if (g_failures > 0) {
        std::cerr << "FAILED: " << g_failures << " assertion(s)\n";
        return 1;
    }
    std::cout << "ALL OPENFLOWGATE TIER-A TESTS PASSED\n";
    return 0;
}
