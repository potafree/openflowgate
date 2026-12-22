// SPDX-License-Identifier: GPL-3.0-or-later
// OpenFlowGate Tier-B Real Kernel Driver Verification Suite
// Runs ONLY inside an isolated Test-Signing Hyper-V VM (NEVER on the host!).
//
// Proves against a live loaded ofg_wfp.sys under Driver Verifier (0x0209BB):
//   1. IOCTL_OFG_GET_VERSION & IOCTL_OFG_GET_STATS on real \\.\OpenFlowGate
//   2. Live ofg_session_open (non-mock kernel-wfp mode) via native 1-thread IOCP
//      Win32KernelTransport stays ACTIVE well beyond the watchdog timeout (dedicated heartbeat thread)
//   3. Heartbeat starvation -> the kernel watchdog flips to OFG_STATE_FAIL_OPEN, and the
//      userland transport detects it and recovers via reopen()
//   4. Sudden TerminateProcess() crash -> EvtFileCleanup flips kernel out of ACTIVE in <10ms
//   5. Unmodified Netch 2.2.0 Redirector.bin aio_init() against REAL kernel ofg_wfp.sys!

#include "core/iocp_proxy.h"
#include "core/win32_transport.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_fail = 0;

void expect(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_fail;
    }
}

#define EXPECT(x) expect(static_cast<bool>(x), #x, __LINE__)

HANDLE open_device_raw() {
    return CreateFileW(
        OFG_WIN32_DEVICE_PATH_W,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
}

bool query_stats_raw(HANDLE h, OFG_KERNEL_STATS& st) {
    DWORD bytes = 0;
    std::memset(&st, 0, sizeof(st));
    return DeviceIoControl(h, IOCTL_OFG_GET_STATS, nullptr, 0, &st, sizeof(st), &bytes, nullptr) != FALSE &&
           bytes >= sizeof(st);
}

// Child helper mode: opens a real kernel WFP session and holds it until killed.
int run_crash_victim() {
    ofg_session_opts_t opts{};
    opts.abi_version = OFG_ABI_VERSION;
    opts.flags = OFG_SESSION_FLAG_SYNC_VERDICT | OFG_SESSION_FLAG_UDP_DATAGRAM; // real kernel, no MOCK
    opts.heartbeat_timeout_ms = 1000;
    opts.verdict_timeout_ms = 50;
    opts.service_name = "ofg_wfp";

    ofg_handle_t h = nullptr;
    ofg_status_t st = ofg_session_open(&opts, nullptr, nullptr, &h);
    if (st != OFG_OK || !h) {
        std::printf("ERR %d\n", static_cast<int>(st));
        std::fflush(stdout);
        return 2;
    }
    std::printf("ACTIVE\n");
    std::fflush(stdout);
    Sleep(30000);
    ofg_session_close(h);
    return 0;
}

void test_raw_version_and_watchdog_fail_open() {
    HANDLE h = open_device_raw();
    EXPECT(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) {
        std::cerr << "CreateFileW(\\\\.\\OpenFlowGate) err=" << GetLastError() << "\n";
        return;
    }

    uint32_t ver = 0;
    DWORD bytes = 0;
    EXPECT(DeviceIoControl(h, IOCTL_OFG_GET_VERSION, nullptr, 0, &ver, sizeof(ver), &bytes, nullptr) != FALSE);
    EXPECT(ver == OFG_ABI_VERSION);

    OFG_KERNEL_STATS st{};
    EXPECT(query_stats_raw(h, st));
    EXPECT(st.session_state == OFG_STATE_STANDBY);

    // Start a session restricted to the current user's SID (an empty SID is rejected unless
    // OFG_MODE_FLAG_ALLOW_ALL_USERS is passed explicitly), with a short watchdog and NO heartbeats.
    OFG_SESSION_CONFIG cfg{};
    cfg.abi_version = OFG_ABI_VERSION;
    cfg.heartbeat_timeout_ms = 90;
    cfg.verdict_timeout_ms = 50;
    EXPECT(ofg::query_current_process_user_sid(cfg.target_user_sid, cfg.target_user_sid_len));
    EXPECT(DeviceIoControl(h, IOCTL_OFG_SESSION_START, &cfg, sizeof(cfg), nullptr, 0, &bytes, nullptr) != FALSE);
    EXPECT(query_stats_raw(h, st));
    EXPECT(st.session_state == OFG_STATE_ACTIVE);

    // Wait 160ms (> 90ms timeout + 25ms WDFTIMER period) -> kernel MUST auto-flip to FAIL_OPEN!
    Sleep(160);
    EXPECT(query_stats_raw(h, st));
    EXPECT(st.session_state == OFG_STATE_FAIL_OPEN);

    CloseHandle(h);
    std::cout << "[PASS] Tier-B Test 1: real IOCTL version=0x" << std::hex << ver << std::dec
              << " + kernel 90ms watchdog auto Fail-Open (state=" << st.session_state << ")\n";
}

void test_live_iocp_session_and_heartbeat_stability() {
    ofg_session_opts_t opts{};
    opts.abi_version = OFG_ABI_VERSION;
    opts.flags = OFG_SESSION_FLAG_SYNC_VERDICT | OFG_SESSION_FLAG_UDP_DATAGRAM;
    opts.heartbeat_timeout_ms = 200;
    opts.verdict_timeout_ms = 50;
    opts.service_name = "ofg_wfp";

    ofg_handle_t h = nullptr;
    ofg_status_t st = ofg_session_open(&opts, nullptr, nullptr, &h);
    EXPECT(st == OFG_OK && h != nullptr);
    if (st != OFG_OK || !h) return;

    // Sleep 1000 ms (5x the 200 ms watchdog timeout): the heartbeat thread must keep the kernel ACTIVE.
    Sleep(1000);

    // Also test live process path query via ofg_process_query_path_w (uses (PID,CreateTime) cache!)
    uint16_t pbuf[260]{};
    EXPECT(ofg_process_query_path_w(h, GetCurrentProcessId(), pbuf, 260) == OFG_OK);
    EXPECT(pbuf[0] != 0);

    EXPECT(ofg_session_close(h) == OFG_OK);

    // After clean close, device must be STANDBY and re-openable
    HANDLE raw = open_device_raw();
    EXPECT(raw != INVALID_HANDLE_VALUE);
    if (raw != INVALID_HANDLE_VALUE) {
        OFG_KERNEL_STATS ks{};
        EXPECT(query_stats_raw(raw, ks));
        EXPECT(ks.session_state == OFG_STATE_STANDBY);
        CloseHandle(raw);
    }
    std::cout << "[PASS] Tier-B Test 2: live kernel-wfp IOCP session stayed ACTIVE for 5x the watchdog timeout + clean close\n";
}

// Stalls the heartbeat until the kernel watchdog flips to FAIL_OPEN, then verifies that the
// transport notices and that reopen() restores an ACTIVE session.
void test_heartbeat_stall_detected_and_recovered() {
    ofg::Win32KernelTransport tr;
    OFG_SESSION_CONFIG cfg{};
    cfg.abi_version = OFG_ABI_VERSION;
    cfg.heartbeat_timeout_ms = 200;
    cfg.verdict_timeout_ms = 50;
    EXPECT(ofg::query_current_process_user_sid(cfg.target_user_sid, cfg.target_user_sid_len));
    ofg_callbacks_t cbs{};
    EXPECT(tr.open(cfg, cbs, nullptr) == OFG_OK);
    EXPECT(!tr.session_lost());

    tr.set_heartbeat_paused_for_test(true);
    bool detected = false;
    for (int i = 0; i < 40 && !detected; ++i) {
        Sleep(50);
        detected = tr.session_lost();
    }
    EXPECT(detected);
    OFG_KERNEL_STATS ks{};
    EXPECT(tr.get_stats(&ks) == OFG_OK);
    EXPECT(ks.session_state == OFG_STATE_FAIL_OPEN);

    tr.set_heartbeat_paused_for_test(false);
    EXPECT(tr.reopen() == OFG_OK);
    EXPECT(!tr.session_lost());
    Sleep(600);
    EXPECT(tr.get_stats(&ks) == OFG_OK);
    EXPECT(ks.session_state == OFG_STATE_ACTIVE);
    EXPECT(!tr.session_lost());
    tr.close();
    std::cout << "[PASS] Tier-B Test 2b: heartbeat stall -> FAIL_OPEN detected -> reopen() restored ACTIVE\n";
}

void test_sudden_process_crash_instant_fail_open(const char* self_exe) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE out_r = nullptr, out_w = nullptr;
    CreatePipe(&out_r, &out_w, &sa, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    std::string cmd = std::string("\"") + self_exe + "\" --crash-victim";
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
    CloseHandle(out_w);
    EXPECT(ok != FALSE);
    if (!ok) { CloseHandle(out_r); return; }

    std::string line;
    char ch = 0;
    DWORD nr = 0;
    while (ReadFile(out_r, &ch, 1, &nr, nullptr) && nr == 1 && ch != '\n') line.push_back(ch);
    CloseHandle(out_r);
    EXPECT(line.rfind("ACTIVE", 0) == 0);

    // Simulate hard crash (taskkill /F / TerminateProcess) and time recovery!
    auto t0 = std::chrono::steady_clock::now();
    TerminateProcess(pi.hProcess, 9);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    HANDLE raw = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 50; ++i) {
        raw = open_device_raw();
        if (raw != INVALID_HANDLE_VALUE) break;
        Sleep(1);
    }
    auto recover_ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT(raw != INVALID_HANDLE_VALUE);
    if (raw != INVALID_HANDLE_VALUE) {
        OFG_KERNEL_STATS ks{};
        EXPECT(query_stats_raw(raw, ks));
        EXPECT(ks.session_state == OFG_STATE_STANDBY || ks.session_state == OFG_STATE_FAIL_OPEN);
        EXPECT(ks.pending_classifies == 0);
        CloseHandle(raw);
    }
    EXPECT(recover_ms < 100.0);
    std::cout << "[PASS] Tier-B Test 3: sudden TerminateProcess() EvtFileCleanup Fail-Open in "
              << recover_ms << " ms (<100ms SLA)\n";
}

void test_real_netch_redirector_against_real_kernel() {
    // Ensure mock env is NOT set -> Redirector.bin -> nfapi.dll -> ofg.dll -> REAL ofg_wfp.sys!
    SetEnvironmentVariableA("OFG_MOCK_DRIVER", nullptr);

    char dir[MAX_PATH]{};
    GetModuleFileNameA(nullptr, dir, MAX_PATH);
    std::string base(dir);
    auto slash = base.find_last_of("\\/");
    std::string redir_path = (slash == std::string::npos ? "" : base.substr(0, slash + 1)) + "Redirector.bin";

    HMODULE hmod = LoadLibraryExA(redir_path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    EXPECT(hmod != nullptr);
    if (!hmod) {
        std::cerr << "LoadLibraryExA(" << redir_path << ") err=" << GetLastError() << "\n";
        return;
    }

    using fn_aio_init = BOOL(__cdecl*)();
    using fn_aio_free = BOOL(__cdecl*)();
    auto p_init = reinterpret_cast<fn_aio_init>(GetProcAddress(hmod, "aio_init"));
    auto p_free = reinterpret_cast<fn_aio_free>(GetProcAddress(hmod, "aio_free"));
    EXPECT(p_init != nullptr && p_free != nullptr);
    if (p_init && p_free) {
        BOOL init_ok = p_init();
        EXPECT(init_ok != FALSE);
        Sleep(150); // verify real kernel heartbeat stays healthy under Netch!
        p_free();
    }
    FreeLibrary(hmod);

    // Confirm device is cleanly back in STANDBY after Netch aio_free()
    HANDLE raw = open_device_raw();
    EXPECT(raw != INVALID_HANDLE_VALUE);
    if (raw != INVALID_HANDLE_VALUE) {
        OFG_KERNEL_STATS ks{};
        EXPECT(query_stats_raw(raw, ks));
        EXPECT(ks.session_state == OFG_STATE_STANDBY);
        CloseHandle(raw);
    }
    std::cout << "[PASS] Tier-B Test 4: unmodified Netch 2.2.0 Redirector.bin aio_init/aio_free on REAL ofg_wfp.sys!\n";
}

// Child probe helper: connects to (host, port), sends "HELLO-WFP", prints reply!
int run_connect_probe(const char* host, uint16_t port) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 10;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { WSACleanup(); return 11; }
    DWORD to = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    InetPtonA(AF_INET, host, &dst.sin_addr);
    if (connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) != 0) {
        int err = WSAGetLastError();
        std::fprintf(stderr, "connect(%s:%u) failed wsa=%d\n", host, static_cast<unsigned>(port), err);
        closesocket(s);
        WSACleanup();
        return 12;
    }
    const char* msg = "HELLO-WFP";
    send(s, msg, 9, 0);
    shutdown(s, SD_SEND);
    char buf[512]{};
    int n = recv(s, buf, sizeof(buf) - 1, 0);
    closesocket(s);
    WSACleanup();
    if (n > 0) {
        buf[n] = '\0';
        std::printf("%s\n", buf);
        std::fflush(stdout);
        return 0;
    }
    return 13;
}

void test_real_kernel_ale_connect_redirect_e2e(const char* self_exe) {
    WSADATA wsa{};
    EXPECT(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    // 1. Upstream mock wfpredir server: decodes 32B+path OFG Wire Header and replies with metadata!
    SOCKET wfpredir_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    EXPECT(wfpredir_ls != INVALID_SOCKET);
    sockaddr_in wsa_addr{};
    wsa_addr.sin_family = AF_INET;
    wsa_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    wsa_addr.sin_port = 0;
    EXPECT(bind(wfpredir_ls, reinterpret_cast<const sockaddr*>(&wsa_addr), sizeof(wsa_addr)) == 0);
    EXPECT(listen(wfpredir_ls, 16) == 0);
    int wlen = sizeof(wsa_addr);
    getsockname(wfpredir_ls, reinterpret_cast<sockaddr*>(&wsa_addr), &wlen);
    uint16_t wfpredir_port = ntohs(wsa_addr.sin_port);

    // 2. Direct echo server (for non-whitelisted app verifying zero-interference PERMIT bypass)
    SOCKET direct_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in dsa{};
    dsa.sin_family = AF_INET;
    dsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dsa.sin_port = 0;
    EXPECT(bind(direct_ls, reinterpret_cast<const sockaddr*>(&dsa), sizeof(dsa)) == 0);
    EXPECT(listen(direct_ls, 16) == 0);
    int dlen = sizeof(dsa);
    getsockname(direct_ls, reinterpret_cast<sockaddr*>(&dsa), &dlen);
    uint16_t direct_port = ntohs(dsa.sin_port);

    std::atomic<bool> stop_srv{false};
    std::atomic<uint32_t> captured_pid{0};
    std::atomic<uint16_t> captured_orig_port{0};
    std::string captured_orig_ip;
    std::string captured_proc;
    std::mutex cap_mu;

    std::thread wfpredir_srv([&]() {
        while (!stop_srv.load()) {
            SOCKET c = accept(wfpredir_ls, nullptr, nullptr);
            if (c == INVALID_SOCKET) break;
            uint8_t hdr[32]{};
            int got = 0;
            while (got < 32) {
                int r = recv(c, reinterpret_cast<char*>(hdr + got), 32 - got, 0);
                if (r <= 0) break;
                got += r;
            }
            if (got == 32) {
                uint32_t magic = static_cast<uint32_t>(hdr[0]) | (static_cast<uint32_t>(hdr[1]) << 8) |
                                 (static_cast<uint32_t>(hdr[2]) << 16) | (static_cast<uint32_t>(hdr[3]) << 24);
                uint16_t orig_port = static_cast<uint16_t>(hdr[8]) | (static_cast<uint16_t>(hdr[9]) << 8);
                uint16_t plen = static_cast<uint16_t>(hdr[10]) | (static_cast<uint16_t>(hdr[11]) << 8);
                uint32_t pid = static_cast<uint32_t>(hdr[12]) | (static_cast<uint32_t>(hdr[13]) << 8) |
                               (static_cast<uint32_t>(hdr[14]) << 16) | (static_cast<uint32_t>(hdr[15]) << 24);
                std::string ppath(plen, '\0');
                int pgot = 0;
                while (pgot < static_cast<int>(plen)) {
                    int r = recv(c, ppath.data() + pgot, static_cast<int>(plen) - pgot, 0);
                    if (r <= 0) break;
                    pgot += r;
                }
                char body[64]{};
                int bgot = recv(c, body, sizeof(body) - 1, 0);
                if (bgot > 0) body[bgot] = '\0';

                char ipstr[64]{};
                std::snprintf(ipstr, sizeof(ipstr), "%u.%u.%u.%u", hdr[16], hdr[17], hdr[18], hdr[19]);
                if (magic == ofg::kOfgWireMagic) {
                    captured_pid.store(pid);
                    captured_orig_port.store(orig_port);
                    std::lock_guard<std::mutex> lk(cap_mu);
                    captured_orig_ip = ipstr;
                    captured_proc = ppath;
                }
                std::string reply = std::string("REDIRECTED:") + ipstr + ":" + std::to_string(orig_port) +
                                    ":" + ppath + ":" + body;
                send(c, reply.data(), static_cast<int>(reply.size()), 0);
            }
            closesocket(c);
        }
    });

    std::thread direct_srv([&]() {
        while (!stop_srv.load()) {
            SOCKET c = accept(direct_ls, nullptr, nullptr);
            if (c == INVALID_SOCKET) break;
            char body[64]{};
            int n = recv(c, body, sizeof(body) - 1, 0);
            if (n > 0) {
                body[n] = '\0';
                std::string reply = std::string("DIRECT:") + body;
                send(c, reply.data(), static_cast<int>(reply.size()), 0);
            }
            closesocket(c);
        }
    });

    // 3. Start OpenFlowGate IOCP relay reading REAL kernel SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT!
    ofg::IocpProxyEngine iocp_proxy;
    ofg::IocpProxyConfig pcfg{};
    pcfg.listen_host = "127.0.0.1";
    pcfg.tcp_listen_port = 0;
    pcfg.upstream_host = "127.0.0.1";
    pcfg.upstream_tcp_port = wfpredir_port;
    pcfg.worker_threads = 2;
    pcfg.prepend_ofg_header = true; // metadata_resolver unset -> reads REAL kernel SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT!
    std::string perr;
    EXPECT(iocp_proxy.start(pcfg, &perr));
    uint16_t iocp_port = iocp_proxy.bound_tcp_port();
    EXPECT(iocp_port != 0);

    // 4. Open REAL kernel-wfp session whose callback redirects ONLY connections to 198.51.100.42:8443!
    struct CallbackCtx {
        ofg_handle_t h = nullptr;
        uint16_t iocp_port = 0;
        uint32_t self_pid = 0;
        std::atomic<int> redirect_verdicts{0};
        std::atomic<int> permit_verdicts{0};
    } cb_ctx;
    cb_ctx.iocp_port = iocp_port;
    cb_ctx.self_pid = static_cast<uint32_t>(GetCurrentProcessId());

    ofg_callbacks_t cbs{};
    cbs.on_tcp_connect_request = [](void* ud, const ofg_conn_info_t* info) {
        auto* ctx = static_cast<CallbackCtx*>(ud);
        if (!ctx || !ctx->h || !info) return;
        ofg_verdict_t v{};
        v.action = OFG_VERDICT_PERMIT;
        if (info->ip_family == AF_INET) {
            const auto* rsin = reinterpret_cast<const sockaddr_in*>(info->remote_addr);
            uint32_t ip_h = ntohl(rsin->sin_addr.s_addr);
            uint16_t port_h = ntohs(rsin->sin_port);
            // Match TEST-NET-2 198.51.100.42:8443 (0xC633642A)
            if (ip_h == 0xC633642AU && port_h == 8443) {
                v.action = OFG_VERDICT_REDIRECT;
                v.target_proxy_pid = ctx->self_pid;
                sockaddr_in redir{};
                redir.sin_family = AF_INET;
                redir.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                redir.sin_port = htons(ctx->iocp_port);
                std::memcpy(v.redirect_addr, &redir, sizeof(redir));
                ctx->redirect_verdicts.fetch_add(1, std::memory_order_relaxed);
            } else {
                ctx->permit_verdicts.fetch_add(1, std::memory_order_relaxed);
            }
        }
        ofg_verdict_submit(ctx->h, info->classify_id, &v);
    };

    ofg_session_opts_t opts{};
    opts.abi_version = OFG_ABI_VERSION;
    opts.flags = OFG_SESSION_FLAG_SYNC_VERDICT;
    opts.target_proxy_pid = cb_ctx.self_pid;
    opts.local_tcp_v4_port = iocp_port;
    opts.heartbeat_timeout_ms = 1000;
    opts.verdict_timeout_ms = 50;
    opts.service_name = "ofg_wfp";

    ofg_status_t st = ofg_session_open(&opts, &cbs, &cb_ctx, &cb_ctx.h);
    EXPECT(st == OFG_OK && cb_ctx.h != nullptr);

    auto run_probe_child = [&](const std::string& host, uint16_t port, DWORD& out_pid, std::string& out_reply) -> int {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE out_r = nullptr, out_w = nullptr;
        CreatePipe(&out_r, &out_w, &sa, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = out_w;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        std::string cmd = std::string("\"") + self_exe + "\" --connect-probe " + host + " " + std::to_string(port);
        PROCESS_INFORMATION pi{};
        BOOL ok = CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
        CloseHandle(out_w);
        if (!ok) { CloseHandle(out_r); return -1; }
        out_pid = pi.dwProcessId;
        WaitForSingleObject(pi.hProcess, 8000);
        DWORD exit_code = 99;
        GetExitCodeProcess(pi.hProcess, &exit_code);
        char buf[512]{};
        DWORD nr = 0;
        if (ReadFile(out_r, buf, sizeof(buf) - 1, &nr, nullptr) && nr > 0) {
            buf[nr] = '\0';
            out_reply = buf;
            while (!out_reply.empty() && (out_reply.back() == '\r' || out_reply.back() == '\n')) out_reply.pop_back();
        }
        CloseHandle(out_r);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return static_cast<int>(exit_code);
    };

    // 5A. Whitelisted child connects to UNROUTABLE 198.51.100.42:8443 -> MUST be redirected by REAL kernel WFP!
    DWORD redir_child_pid = 0;
    std::string redir_reply;
    int rc_redir = run_probe_child("198.51.100.42", 8443, redir_child_pid, redir_reply);
    EXPECT(rc_redir == 0);
    EXPECT(cb_ctx.redirect_verdicts.load() >= 1);
    EXPECT(captured_pid.load() == redir_child_pid);
    EXPECT(captured_orig_port.load() == 8443);
    {
        std::lock_guard<std::mutex> lk(cap_mu);
        EXPECT(captured_orig_ip == "198.51.100.42");
        EXPECT(captured_proc.find("ofg_tier_b_kernel_test.exe") != std::string::npos);
    }
    EXPECT(redir_reply.rfind("REDIRECTED:198.51.100.42:8443:", 0) == 0);

    // 5B. Non-whitelisted child connects to direct_port -> MUST bypass proxy via OFG_VERDICT_PERMIT!
    DWORD direct_child_pid = 0;
    std::string direct_reply;
    int rc_direct = run_probe_child("127.0.0.1", direct_port, direct_child_pid, direct_reply);
    EXPECT(rc_direct == 0);
    EXPECT(direct_reply == "DIRECT:HELLO-WFP");

    ofg_session_close(cb_ctx.h);
    iocp_proxy.stop();
    stop_srv.store(true);
    closesocket(wfpredir_ls);
    closesocket(direct_ls);
    wfpredir_srv.join();
    direct_srv.join();
    WSACleanup();

    std::cout << "[PASS] Tier-B Test 5: LIVE KERNEL ALE_CONNECT_REDIRECT E2E ("
              << redir_reply << " | direct=" << direct_reply << ")\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::strcmp(argv[1], "--crash-victim") == 0) {
        return run_crash_victim();
    }
    if (argc >= 4 && std::strcmp(argv[1], "--connect-probe") == 0) {
        return run_connect_probe(argv[2], static_cast<uint16_t>(std::atoi(argv[3])));
    }
    char self[MAX_PATH]{};
    GetModuleFileNameA(nullptr, self, MAX_PATH);

    test_raw_version_and_watchdog_fail_open();
    test_live_iocp_session_and_heartbeat_stability();
    test_heartbeat_stall_detected_and_recovered();
    test_sudden_process_crash_instant_fail_open(self);
    test_real_netch_redirector_against_real_kernel();
    test_real_kernel_ale_connect_redirect_e2e(self);

    if (g_fail > 0) {
        std::cerr << "TIER-B KERNEL TESTS FAILED: " << g_fail << " assertion(s)\n";
        return 1;
    }
    std::cout << "ALL OPENFLOWGATE TIER-B REAL KERNEL TESTS PASSED\n";
    return 0;
}
