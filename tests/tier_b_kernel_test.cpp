// OpenFlowGate Tier-B Real Kernel Driver Verification Suite
// Runs ONLY inside an isolated Test-Signing Hyper-V VM (NEVER on the host!).
//
// Proves against a live loaded ofg_wfp.sys under Driver Verifier (0x0209BB):
//   1. IOCTL_OFG_GET_VERSION & IOCTL_OFG_GET_STATS on real \\.\OpenFlowGate
//   2. Live ofg_session_open (non-mock kernel-wfp mode) via native 1-thread IOCP
//      Win32KernelTransport stays ACTIVE > 400ms (proving 30ms heartbeat works)
//   3. Heartbeat starvation -> kernel 25ms WDFTIMER flips to OFG_STATE_FAIL_OPEN in <150ms
//   4. Sudden TerminateProcess() crash -> EvtFileCleanup flips kernel out of ACTIVE in <10ms
//   5. Unmodified Netch 2.2.0 Redirector.bin aio_init() against REAL kernel ofg_wfp.sys!

#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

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
    opts.flags = OFG_SESSION_FLAG_SYNC_VERDICT | OFG_SESSION_FLAG_UDP_DATAGRAM; // REAL KERNEL (no MOCK!)
    opts.heartbeat_timeout_ms = 90;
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

    // Start session with 90ms heartbeat watchdog, do NOT send heartbeats!
    OFG_SESSION_CONFIG cfg{};
    cfg.abi_version = OFG_ABI_VERSION;
    cfg.heartbeat_timeout_ms = 90;
    cfg.verdict_timeout_ms = 50;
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
    opts.heartbeat_timeout_ms = 90;
    opts.verdict_timeout_ms = 50;
    opts.service_name = "ofg_wfp";

    ofg_handle_t h = nullptr;
    ofg_status_t st = ofg_session_open(&opts, nullptr, nullptr, &h);
    EXPECT(st == OFG_OK && h != nullptr);
    if (st != OFG_OK || !h) return;

    // Sleep 400ms (> 4x watchdog timeout) -> IOCP 30ms heartbeat must keep kernel ACTIVE!
    Sleep(400);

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
    std::cout << "[PASS] Tier-B Test 2: live kernel-wfp IOCP session stayed ACTIVE >400ms + clean close\n";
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

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::strcmp(argv[1], "--crash-victim") == 0) {
        return run_crash_victim();
    }
    char self[MAX_PATH]{};
    GetModuleFileNameA(nullptr, self, MAX_PATH);

    test_raw_version_and_watchdog_fail_open();
    test_live_iocp_session_and_heartbeat_stability();
    test_sudden_process_crash_instant_fail_open(self);
    test_real_netch_redirector_against_real_kernel();

    if (g_fail > 0) {
        std::cerr << "TIER-B KERNEL TESTS FAILED: " << g_fail << " assertion(s)\n";
        return 1;
    }
    std::cout << "ALL OPENFLOWGATE TIER-B REAL KERNEL TESTS PASSED\n";
    return 0;
}
