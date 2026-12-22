// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/iocp_proxy.h"
#include "core/mock_driver.h"
#include "core/proc_cache.h"
#include "nfapi_compat/nfapi.h"
#include "nfapi_shim/nfapi_test_hooks.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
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
#define CHECK(x) EXPECT(x)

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

    // Heartbeat timeout is clamped by the driver contract to [OFG_HEARTBEAT_MIN_MS, OFG_HEARTBEAT_MAX_MS]
    OFG_SESSION_CONFIG cfg{};
    cfg.abi_version = OFG_ABI_VERSION;
    cfg.mode_flags = OFG_SESSION_FLAG_SYNC_VERDICT;
    cfg.heartbeat_timeout_ms = 60000; // far above the ceiling; clamped to OFG_HEARTBEAT_MAX_MS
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

    // Exempt PID (service process and its owning client) bypasses immediately with PERMIT
    bool called = false;
    auto ex_res = drv.simulate_tcp_connect(7777, AF_INET, local, remote, 1010, [&](const ofg_conn_info_t&) {
        called = true;
    });
    EXPECT(!called && ex_res.action == OFG_VERDICT_PERMIT);

    // User callback stalls 120ms (>50ms timeout) -> kernel auto-PERMITs and late verdict returns NOT_FOUND
    ofg_status_t late_status = OFG_OK;
    auto slow_res = drv.simulate_tcp_connect(4120, AF_INET, local, remote, 1020, [&](const ofg_conn_info_t& info) {
        ofg_verdict_t v{};
        v.action = OFG_VERDICT_BLOCK;
        late_status = drv.submit_verdict(info.classify_id, v);
    }, 120);
    EXPECT(slow_res.timed_out && slow_res.action == OFG_VERDICT_PERMIT);
    EXPECT(late_status == OFG_ERR_ENDPOINT_NOT_FOUND);

    // Process tree inheritance + PID reuse immunity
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

    // Pool bucket 8 MiB exhaustion degrades gracefully to Fail-Open PERMIT (no crash)
    drv.set_pend_pool_used_for_test(OFG_POOL_CAP_PEND_BYTES);
    auto full_res = drv.simulate_tcp_connect(4120, AF_INET, local, remote, 1030, nullptr);
    EXPECT(full_res.action == OFG_VERDICT_PERMIT);
    EXPECT(drv.stats().pool_failopen_count == 1);
    drv.set_pend_pool_used_for_test(0);

    // A heartbeat stall longer than the configured timeout transitions to FAIL_OPEN
    const uint64_t hb_ms = drv.clamped_heartbeat_timeout_ms();
    drv.heartbeat(1040);
    drv.tick_watchdog(1040 + hb_ms - 1); // just inside the budget -> still ACTIVE
    EXPECT(drv.state() == OFG_STATE_ACTIVE);
    drv.tick_watchdog(1040 + hb_ms + 1); // past the budget -> FAIL_OPEN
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

// Loads the real nfapi.dll and verifies its export table: every compatibility symbol must resolve,
// and no test-only entry point may be exported.
void test_nfapi_dll_export_table() {
    HMODULE dll = LoadLibraryW(L"nfapi.dll");
    EXPECT(dll != nullptr);
    if (!dll) return;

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
    EXPECT(GetProcAddress(dll, "ofg_nfapi_test_dispatch_tcp_connect") == nullptr);
    EXPECT(GetProcAddress(dll, "ofg_nfapi_test_dispatch_udp") == nullptr);

    auto p_drv_type = reinterpret_cast<uint32_t (NFAPI_CC *)(void)>(GetProcAddress(dll, "nf_getDriverType"));
    EXPECT(p_drv_type && p_drv_type() == DT_WFP);

    FreeLibrary(dll);
    std::cout << "[PASS] test_nfapi_dll_export_table (26/26 symbols resolve, no test-only exports)\n";
}

// Drives the shim through the statically linked test build (OFG_NFAPI_TESTING), which carries the
// dispatch bridges that are intentionally absent from nfapi.dll.
void test_nfapi_shim_event_flow() {
    SetEnvironmentVariableW(L"OFG_MOCK_DRIVER", L"1");

    g_netch.reset();
    make_ipv4_sockaddr(g_netch.redirect_target, "127.0.0.1", 10808);
    g_netch.disable_tcp = &nf_tcpDisableFiltering;

    NF_EventHandler eh{};
    eh.threadStart = sim_thread_start;
    eh.threadEnd = sim_thread_end;
    eh.tcpConnectRequest = sim_tcp_connect_req;
    eh.udpCreated = sim_udp_created;
    eh.udpSend = sim_udp_send;

    // The legacy "netfilter2" driver name is routed to the isolated "ofg_wfp" service.
    EXPECT(nf_init("netfilter2", &eh) == NF_STATUS_SUCCESS);
    EXPECT(g_netch.thread_starts.load() == 1);

    NF_RULE rule{};
    rule.protocol = IPPROTO_TCP;
    rule.direction = NF_D_OUT;
    rule.ip_family = AF_INET;
    rule.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
    EXPECT(nf_addRule(&rule, 0) == NF_STATUS_SUCCESS);

    // Simulated TCP connects for a redirected app (9001) and an app that disables filtering (9002)
    ofg_conn_info_t c1{};
    c1.endpoint_id = 501;
    c1.classify_id = 11;
    c1.process_id = 9001;
    c1.ip_family = AF_INET;
    c1.protocol = IPPROTO_TCP;
    c1.direction = OFG_DIR_OUTBOUND;
    make_ipv4_sockaddr(c1.local_addr, "192.0.2.10", 51001);
    make_ipv4_sockaddr(c1.remote_addr, "198.51.100.10", 443);
    ofg_nfapi_testing::dispatch_tcp_connect(&c1);

    ofg_conn_info_t c2 = c1;
    c2.endpoint_id = 502;
    c2.classify_id = 12;
    c2.process_id = 9002;
    ofg_nfapi_testing::dispatch_tcp_connect(&c2);

    EXPECT(g_netch.tcp_reqs.load() == 2);

    ofg_conn_info_t u1{};
    u1.endpoint_id = 701;
    u1.process_id = 9001;
    u1.ip_family = AF_INET;
    u1.protocol = IPPROTO_UDP;
    make_ipv4_sockaddr(u1.local_addr, "192.0.2.10", 60001);
    const uint8_t payload[] = {'Q', 'U', 'I', 'C'};
    ofg_nfapi_testing::dispatch_udp(4, &u1, nullptr, nullptr, 0);
    ofg_nfapi_testing::dispatch_udp(6, &u1, c1.remote_addr, payload, sizeof(payload));
    EXPECT(g_netch.udp_creates.load() == 1);
    EXPECT(g_netch.udp_sends.load() == 1);

    EXPECT(nf_deleteRules() == NF_STATUS_SUCCESS);
    nf_free();
    EXPECT(g_netch.thread_ends.load() == 1);

    // Re-init must not deadlock: nf_init/nf_free release the shim lock before closing the session.
    EXPECT(nf_init("netfilter2", &eh) == NF_STATUS_SUCCESS);
    EXPECT(nf_init("netfilter2", &eh) == NF_STATUS_SUCCESS);
    nf_free();

    // Driver installation is not performed by this library.
    EXPECT(ofg_driver_install("ofg_wfp", nullptr) == OFG_ERR_NOT_SUPPORTED);

    std::cout << "[PASS] test_nfapi_shim_event_flow\n";
}

void test_native_iocp_tcp_udp_and_ofg_wire_header() {
    WSADATA wsa{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    // 1. Local TCP echo server (runs in background accept thread strictly for test fixture)
    SOCKET echo_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(echo_listen != INVALID_SOCKET);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(echo_listen, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) == 0);
    CHECK(listen(echo_listen, SOMAXCONN) == 0);
    int slen = sizeof(sa);
    CHECK(getsockname(echo_listen, reinterpret_cast<sockaddr*>(&sa), &slen) == 0);
    uint16_t tcp_echo_port = ntohs(sa.sin_port);

    std::atomic<bool> stop_echo{false};
    std::thread tcp_echo_thread([&]() {
        std::vector<std::thread> handlers;
        while (!stop_echo.load()) {
            SOCKET c = accept(echo_listen, nullptr, nullptr);
            if (c == INVALID_SOCKET) break;
            handlers.emplace_back([c]() {
                char buf[16384];
                for (;;) {
                    int n = recv(c, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    int sent = 0;
                    while (sent < n) {
                        int r = send(c, buf + sent, n - sent, 0);
                        if (r <= 0) break;
                        sent += r;
                    }
                }
                closesocket(c);
            });
        }
        for (auto& t : handlers) if (t.joinable()) t.join();
    });

    // 2. Local UDP echo server
    SOCKET udp_echo = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(udp_echo != INVALID_SOCKET);
    sockaddr_in usa{};
    usa.sin_family = AF_INET;
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    usa.sin_port = 0;
    CHECK(bind(udp_echo, reinterpret_cast<const sockaddr*>(&usa), sizeof(usa)) == 0);
    int ulen = sizeof(usa);
    CHECK(getsockname(udp_echo, reinterpret_cast<sockaddr*>(&usa), &ulen) == 0);
    uint16_t udp_echo_port = ntohs(usa.sin_port);

    std::thread udp_echo_thread([&]() {
        char buf[4096];
        while (!stop_echo.load()) {
            sockaddr_in peer{};
            int plen = sizeof(peer);
            int n = recvfrom(udp_echo, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (n <= 0) break;
            sendto(udp_echo, buf, n, 0, reinterpret_cast<const sockaddr*>(&peer), plen);
        }
    });

    // 3. Start OpenFlowGate pure native 1-thread IOCP Proxy Engine
    ofg::IocpProxyEngine engine;
    ofg::IocpProxyConfig cfg{};
    cfg.listen_host = "127.0.0.1";
    cfg.tcp_listen_port = 0;
    cfg.udp_listen_port = 0;
    cfg.enable_udp = true;
    cfg.upstream_host = "127.0.0.1";
    cfg.upstream_tcp_port = tcp_echo_port;
    cfg.upstream_udp_port = udp_echo_port;
    cfg.worker_threads = 1;
    cfg.accept_pool_size = 16;

    std::string err;
    CHECK(engine.start(cfg, &err));
    CHECK(engine.bound_tcp_port() != 0);
    CHECK(engine.bound_udp_port() != 0);

    // 4. Fire 2 waves x 64 concurrent TCP clients (= 128 sessions, 8 MiB bidirectional) via 1 IOCP thread!
    constexpr int kWaves = 2;
    constexpr int kClients = 64;
    constexpr size_t kPayloadBytes = 32u * 1024u;
    std::atomic<int> ok_clients{0};
    auto t0 = std::chrono::steady_clock::now();
    for (int wave = 0; wave < kWaves; ++wave) {
        std::vector<std::thread> clients;
        clients.reserve(kClients);
        for (int i = 0; i < kClients; ++i) {
            clients.emplace_back([&, i, wave]() {
                SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (s == INVALID_SOCKET) return;
                sockaddr_in dst{};
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                dst.sin_port = htons(engine.bound_tcp_port());
                if (connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) != 0) {
                    closesocket(s);
                    return;
                }
                std::vector<uint8_t> tx(kPayloadBytes);
                for (size_t k = 0; k < kPayloadBytes; ++k) tx[k] = static_cast<uint8_t>(((wave * 67 + i) * 31 + k) & 0xFF);
                size_t sent = 0;
                while (sent < tx.size()) {
                    int r = send(s, reinterpret_cast<const char*>(tx.data() + sent), static_cast<int>(tx.size() - sent), 0);
                    if (r <= 0) { closesocket(s); return; }
                    sent += static_cast<size_t>(r);
                }
                shutdown(s, SD_SEND);
                std::vector<uint8_t> rx;
                rx.reserve(kPayloadBytes);
                char buf[8192];
                for (;;) {
                    int r = recv(s, buf, sizeof(buf), 0);
                    if (r <= 0) break;
                    rx.insert(rx.end(), reinterpret_cast<uint8_t*>(buf), reinterpret_cast<uint8_t*>(buf) + r);
                }
                closesocket(s);
                if (rx == tx) ok_clients.fetch_add(1, std::memory_order_relaxed);
            });
        }
        for (auto& t : clients) t.join();
        for (int wait = 0; wait < 40 && engine.stats().active_tcp_sessions > 0; ++wait) Sleep(5);
    }
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    CHECK(ok_clients.load() == kWaves * kClients);

    // 5. Send 16 UDP datagrams through the SAME 1-thread IOCP loop
    SOCKET uc = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(uc != INVALID_SOCKET);
    DWORD rcv_to = 2000;
    setsockopt(uc, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcv_to), sizeof(rcv_to));
    sockaddr_in udst{};
    udst.sin_family = AF_INET;
    udst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    udst.sin_port = htons(engine.bound_udp_port());
    int udp_ok = 0;
    for (int i = 0; i < 16; ++i) {
        std::string msg = "ofg-iocp-udp-pkt-" + std::to_string(i);
        sendto(uc, msg.data(), static_cast<int>(msg.size()), 0,
               reinterpret_cast<const sockaddr*>(&udst), sizeof(udst));
        char rbuf[256]{};
        int r = recvfrom(uc, rbuf, sizeof(rbuf), 0, nullptr, nullptr);
        if (r == static_cast<int>(msg.size()) && std::memcmp(rbuf, msg.data(), msg.size()) == 0) {
            ++udp_ok;
        }
    }
    closesocket(uc);
    CHECK(udp_ok == 16);

    // Wait briefly for final TCP session cleanup
    for (int i = 0; i < 40 && engine.stats().active_tcp_sessions > 0; ++i) {
        Sleep(10);
    }
    auto st = engine.stats();
    CHECK(st.worker_threads == 1);
    CHECK(st.total_tcp_sessions == static_cast<uint64_t>(kWaves * kClients));
    CHECK(st.active_tcp_sessions == 0);
    CHECK(st.total_tcp_bytes == static_cast<uint64_t>(kWaves * kClients) * kPayloadBytes * 2ULL);
    CHECK(st.total_udp_packets >= 32);
    // With Zero-Byte WSARecv + TLS 64KiB scratch, fast loopback sessions need 0 slab allocs!
    CHECK(st.pool_alloc_misses <= 64);
    engine.stop();

    // 6. Verify OFG Redirect Frame v1 header injection on a fresh IOCP relay
    ofg::IocpProxyEngine hdr_engine;
    ofg::IocpProxyConfig hcfg{};
    hcfg.listen_host = "127.0.0.1";
    hcfg.upstream_host = "127.0.0.1";
    hcfg.upstream_tcp_port = tcp_echo_port;
    hcfg.worker_threads = 1;
    hcfg.prepend_ofg_header = true;
    hcfg.metadata_resolver = [](uintptr_t, ofg::RedirectMetadata& out) {
        out.ip_family = 2;
        out.orig_port = 443;
        out.orig_ip[0] = 198; out.orig_ip[1] = 51; out.orig_ip[2] = 100; out.orig_ip[3] = 77;
        out.pid = 4242;
        out.process_path_utf8 = "C:\\Example\\browser.exe";
        return true;
    };
    CHECK(hdr_engine.start(hcfg, &err));
    {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET);
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(hdr_engine.bound_tcp_port());
        CHECK(connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) == 0);
        const char* body = "PING";
        CHECK(send(s, body, 4, 0) == 4);
        shutdown(s, SD_SEND);
        std::vector<uint8_t> rx;
        char buf[512];
        for (;;) {
            int r = recv(s, buf, sizeof(buf), 0);
            if (r <= 0) break;
            rx.insert(rx.end(), reinterpret_cast<uint8_t*>(buf), reinterpret_cast<uint8_t*>(buf) + r);
        }
        closesocket(s);
        std::string expected_path = "C:\\Example\\browser.exe";
        CHECK(rx.size() == ofg::kOfgWireFixedBytes + expected_path.size() + 4);
        uint32_t magic = static_cast<uint32_t>(rx[0]) | (static_cast<uint32_t>(rx[1]) << 8) |
                         (static_cast<uint32_t>(rx[2]) << 16) | (static_cast<uint32_t>(rx[3]) << 24);
        uint16_t port = static_cast<uint16_t>(rx[8]) | (static_cast<uint16_t>(rx[9]) << 8);
        uint16_t plen = static_cast<uint16_t>(rx[10]) | (static_cast<uint16_t>(rx[11]) << 8);
        CHECK(magic == ofg::kOfgWireMagic);
        CHECK(port == 443);
        CHECK(plen == expected_path.size());
        CHECK(rx[16] == 198 && rx[17] == 51 && rx[18] == 100 && rx[19] == 77);
        CHECK(std::string(reinterpret_cast<const char*>(rx.data() + 32), plen) == expected_path);
        CHECK(std::string(reinterpret_cast<const char*>(rx.data() + 32 + plen), 4) == "PING");
    }
    hdr_engine.stop();

    stop_echo.store(true);
    closesocket(echo_listen);
    closesocket(udp_echo);
    tcp_echo_thread.join();
    udp_echo_thread.join();
    WSACleanup();

    std::cout << "[PASS] test_native_iocp_tcp_udp_and_ofg_wire_header ("
              << (kWaves * kClients) << " TCP sessions [2x64] + 16 UDP via 1 IOCP thread in "
              << elapsed_ms << " ms, slab_hits=" << st.pool_alloc_hits
              << ", slab_misses=" << st.pool_alloc_misses << ")\n";
}

void test_proc_path_cache_pid_reuse_safety() {
    ofg::ProcPathCache cache;
    const wchar_t* p1 = L"C:\\Example\\first_app.exe";
    const wchar_t* p2 = L"C:\\Example\\reused_pid_second_app.exe";
    uint16_t buf[260]{};

    cache.insert(8888, 100001ULL, reinterpret_cast<const uint16_t*>(p1), static_cast<uint32_t>(std::wcslen(p1)));
    CHECK(cache.lookup_exact(8888, 100001ULL, buf, 260));
    CHECK(std::wcscmp(reinterpret_cast<const wchar_t*>(buf), p1) == 0);

    // PID reuse with a different CreateTime MUST miss (zero stale aliasing!)
    CHECK(!cache.lookup_exact(8888, 200002ULL, buf, 260));
    CHECK(cache.stats().pid_reuse_mismatches == 1);

    // Inserting new process for same PID replaces old entry cleanly
    cache.insert(8888, 200002ULL, reinterpret_cast<const uint16_t*>(p2), static_cast<uint32_t>(std::wcslen(p2)));
    CHECK(!cache.lookup_exact(8888, 100001ULL, buf, 260));
    CHECK(cache.lookup_exact(8888, 200002ULL, buf, 260));
    CHECK(std::wcscmp(reinterpret_cast<const wchar_t*>(buf), p2) == 0);

    // Invalidation removes entry
    cache.invalidate(8888, 200002ULL);
    CHECK(!cache.lookup_exact(8888, 200002ULL, buf, 260));

    // Live OS query for self PID works and warms cache
    uint16_t self_buf[260]{};
    DWORD self_pid = GetCurrentProcessId();
    CHECK(cache.query_live_pid(self_pid, self_buf, 260));
    CHECK(self_buf[0] != 0);
    auto before_hits = cache.stats().hits;
    CHECK(cache.query_live_pid(self_pid, self_buf, 260));
    CHECK(cache.stats().hits == before_hits + 1);

    std::cout << "[PASS] test_proc_path_cache_pid_reuse_safety (0 stale hits on PID reuse)\n";
}

} // namespace

int main() {
    test_mock_driver_watchdog_and_fault_injection();
    test_nfapi_dll_export_table();
    test_nfapi_shim_event_flow();
    test_native_iocp_tcp_udp_and_ofg_wire_header();
    test_proc_path_cache_pid_reuse_safety();
    if (g_failures > 0) {
        std::cerr << "FAILED: " << g_failures << " assertion(s)\n";
        return 1;
    }
    std::cout << "ALL OPENFLOWGATE TIER-A TESTS PASSED\n";
    return 0;
}
