// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/iocp_proxy.h"
#include "core/proc_cache.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <numeric>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

uint32_t count_process_threads(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    uint32_t count = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) ++count;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return count;
}

struct ProcMetrics {
    double private_mib = 0.0;
    double working_set_mib = 0.0;
    double cpu_ms = 0.0;
    uint32_t threads = 0;
};

ProcMetrics sample_process_metrics(HANDLE hproc, DWORD pid) {
    ProcMetrics m{};
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(hproc, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
        m.private_mib = static_cast<double>(pmc.PrivateUsage) / (1024.0 * 1024.0);
        m.working_set_mib = static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0);
    }
    FILETIME fc{}, fe{}, fk{}, fu{};
    if (GetProcessTimes(hproc, &fc, &fe, &fk, &fu)) {
        uint64_t kt = (static_cast<uint64_t>(fk.dwHighDateTime) << 32) | fk.dwLowDateTime;
        uint64_t ut = (static_cast<uint64_t>(fu.dwHighDateTime) << 32) | fu.dwLowDateTime;
        m.cpu_ms = static_cast<double>(kt + ut) / 10000.0; // 100ns -> ms
    }
    m.threads = count_process_threads(pid);
    return m;
}

// Baseline: classic Netch-style thread-per-connection blocking TCP relay
// (1 accept thread + 2 blocking relay threads per accepted connection, 64 KiB stack/heap buffers).
int run_threaded_proxy_server(uint16_t upstream_port) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0 || listen(ls, SOMAXCONN_HINT(2048)) != 0) {
        return 2;
    }
    int slen = sizeof(sa);
    getsockname(ls, reinterpret_cast<sockaddr*>(&sa), &slen);
    uint16_t port = ntohs(sa.sin_port);

    std::printf("READY %u\n", static_cast<unsigned>(port));
    std::fflush(stdout);

    sockaddr_in usa{};
    usa.sin_family = AF_INET;
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    usa.sin_port = htons(upstream_port);

    std::atomic<bool> stop{false};
    std::thread stdin_watch([&]() {
        char line[64];
        while (std::fgets(line, sizeof(line), stdin)) {
            if (std::strncmp(line, "STOP", 4) == 0) break;
        }
        stop.store(true);
        closesocket(ls);
    });

    while (!stop.load()) {
        SOCKET c = accept(ls, nullptr, nullptr);
        if (c == INVALID_SOCKET) break;
        std::thread([c, usa]() {
            int nodelay = 1;
            setsockopt(c, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
            SOCKET u = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (u == INVALID_SOCKET || connect(u, reinterpret_cast<const sockaddr*>(&usa), sizeof(usa)) != 0) {
                if (u != INVALID_SOCKET) closesocket(u);
                closesocket(c);
                return;
            }
            setsockopt(u, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
            std::thread t_back([c, u]() {
                std::vector<char> buf(65536);
                for (;;) {
                    int n = recv(u, buf.data(), static_cast<int>(buf.size()), 0);
                    if (n <= 0) break;
                    int sent = 0;
                    while (sent < n) {
                        int r = send(c, buf.data() + sent, n - sent, 0);
                        if (r <= 0) { sent = -1; break; }
                        sent += r;
                    }
                    if (sent < 0) break;
                }
                shutdown(c, SD_SEND);
            });
            {
                std::vector<char> buf(65536);
                for (;;) {
                    int n = recv(c, buf.data(), static_cast<int>(buf.size()), 0);
                    if (n <= 0) break;
                    int sent = 0;
                    while (sent < n) {
                        int r = send(u, buf.data() + sent, n - sent, 0);
                        if (r <= 0) { sent = -1; break; }
                        sent += r;
                    }
                    if (sent < 0) break;
                }
                shutdown(u, SD_SEND);
            }
            t_back.join();
            closesocket(u);
            closesocket(c);
        }).detach();
    }

    stdin_watch.join();
    WSACleanup();
    return 0;
}

int run_iocp_proxy_server(uint16_t upstream_port, uint32_t workers) {
    ofg::IocpProxyEngine eng;
    ofg::IocpProxyConfig cfg{};
    cfg.listen_host = "127.0.0.1";
    cfg.tcp_listen_port = 0;
    cfg.upstream_host = "127.0.0.1";
    cfg.upstream_tcp_port = upstream_port;
    cfg.worker_threads = workers;
    cfg.accept_pool_size = 32;
    std::string err;
    if (!eng.start(cfg, &err)) {
        std::fprintf(stderr, "IOCP start failed: %s\n", err.c_str());
        return 1;
    }
    std::printf("READY %u\n", static_cast<unsigned>(eng.bound_tcp_port()));
    std::fflush(stdout);

    char line[64];
    while (std::fgets(line, sizeof(line), stdin)) {
        if (std::strncmp(line, "STOP", 4) == 0) break;
    }
    eng.stop();
    return 0;
}

// Fast native IOCP echo server (using our own IOCP style? No, keep echo server
// super lightweight using WSAPoll / dedicated thread pool so it never bottlenecks either proxy!)
class FastEchoServer {
public:
    bool start() {
        ls_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls_ == INVALID_SOCKET) return false;
        int one = 1;
        setsockopt(ls_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        if (bind(ls_, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0 || listen(ls_, SOMAXCONN_HINT(2048)) != 0) {
            return false;
        }
        int slen = sizeof(sa);
        getsockname(ls_, reinterpret_cast<sockaddr*>(&sa), &slen);
        port_ = ntohs(sa.sin_port);

        // Simple 4-thread IOCP echo server so upstream itself can sustain >2 GiB/s easily
        iocp_ = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 4);
        accept_thread_ = std::thread([this]() { accept_loop(); });
        for (int i = 0; i < 4; ++i) {
            workers_.emplace_back([this]() { worker_loop(); });
        }
        return true;
    }

    uint16_t port() const { return port_; }

    void stop() {
        stop_.store(true);
        if (ls_ != INVALID_SOCKET) {
            closesocket(ls_);
            ls_ = INVALID_SOCKET;
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        if (iocp_) {
            for (size_t i = 0; i < workers_.size(); ++i) PostQueuedCompletionStatus(iocp_, 0, 0, nullptr);
        }
        for (auto& t : workers_) if (t.joinable()) t.join();
        workers_.clear();
        if (iocp_) { CloseHandle(iocp_); iocp_ = nullptr; }
    }

private:
    struct EchoConn {
        OVERLAPPED ov{};
        SOCKET s = INVALID_SOCKET;
        bool sending = false;
        uint32_t off = 0;
        uint32_t total = 0;
        WSABUF wsa{};
        char buf[65536];
    };

    void post_recv(EchoConn* c) {
        std::memset(&c->ov, 0, sizeof(OVERLAPPED));
        c->sending = false;
        c->wsa.buf = c->buf;
        c->wsa.len = sizeof(c->buf);
        DWORD flags = 0;
        if (WSARecv(c->s, &c->wsa, 1, nullptr, &flags, &c->ov, nullptr) == SOCKET_ERROR &&
            WSAGetLastError() != WSA_IO_PENDING) {
            closesocket(c->s);
            delete c;
        }
    }

    void post_send(EchoConn* c, uint32_t off, uint32_t total) {
        std::memset(&c->ov, 0, sizeof(OVERLAPPED));
        c->sending = true;
        c->off = off;
        c->total = total;
        c->wsa.buf = c->buf + off;
        c->wsa.len = total - off;
        if (WSASend(c->s, &c->wsa, 1, nullptr, 0, &c->ov, nullptr) == SOCKET_ERROR &&
            WSAGetLastError() != WSA_IO_PENDING) {
            closesocket(c->s);
            delete c;
        }
    }

    void accept_loop() {
        while (!stop_.load()) {
            SOCKET s = accept(ls_, nullptr, nullptr);
            if (s == INVALID_SOCKET) break;
            int one = 1;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
            if (!CreateIoCompletionPort(reinterpret_cast<HANDLE>(s), iocp_, 1, 0)) {
                closesocket(s);
                continue;
            }
            auto* c = new EchoConn();
            c->s = s;
            post_recv(c);
        }
    }

    void worker_loop() {
        std::vector<OVERLAPPED_ENTRY> entries(64);
        while (true) {
            ULONG count = 0;
            if (!GetQueuedCompletionStatusEx(iocp_, entries.data(), 64, &count, INFINITE, FALSE)) break;
            for (ULONG i = 0; i < count; ++i) {
                if (entries[i].lpCompletionKey == 0) return;
                auto* c = reinterpret_cast<EchoConn*>(entries[i].lpOverlapped);
                bool ok = (static_cast<LONG>(entries[i].Internal) >= 0);
                DWORD bytes = entries[i].dwNumberOfBytesTransferred;
                if (!ok || bytes == 0) {
                    closesocket(c->s);
                    delete c;
                    continue;
                }
                if (!c->sending) {
                    post_send(c, 0, bytes);
                } else if (c->off + bytes < c->total) {
                    post_send(c, c->off + bytes, c->total);
                } else {
                    post_recv(c);
                }
            }
        }
    }

    SOCKET ls_ = INVALID_SOCKET;
    HANDLE iocp_ = nullptr;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread accept_thread_;
    std::vector<std::thread> workers_;
};

struct BenchResult {
    std::string name;
    int concurrency = 0;
    size_t bytes_per_conn = 0;
    int verified_conns = 0;
    double wall_ms = 0.0;
    double throughput_mibs = 0.0;
    double p50_ms = 0.0;
    double p95_ms = 0.0;
    double p99_ms = 0.0;
    double peak_private_mib = 0.0;
    double peak_ws_mib = 0.0;
    uint32_t peak_threads = 0;
    double cpu_ms = 0.0;
};

BenchResult run_isolated_proxy_bench(
    const std::string& self_exe,
    const std::string& mode_arg,
    const std::string& label,
    uint16_t echo_port,
    int concurrency,
    size_t payload_bytes) {
    BenchResult res{};
    res.name = label;
    res.concurrency = concurrency;
    res.bytes_per_conn = payload_bytes;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE in_r = nullptr, in_w = nullptr, out_r = nullptr, out_w = nullptr;
    CreatePipe(&in_r, &in_w, &sa, 0);
    CreatePipe(&out_r, &out_w, &sa, 0);
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    std::string cmd = "\"" + self_exe + "\" " + mode_arg + " " + std::to_string(echo_port);
    PROCESS_INFORMATION pi{};
    BOOL created = CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (!created) {
        CloseHandle(in_w);
        CloseHandle(out_r);
        return res;
    }

    // Read "READY <port>\n"
    std::string line;
    char ch = 0;
    DWORD nread = 0;
    while (ReadFile(out_r, &ch, 1, &nread, nullptr) && nread == 1) {
        if (ch == '\n') break;
        line.push_back(ch);
    }
    uint16_t proxy_port = 0;
    if (line.rfind("READY ", 0) == 0) {
        proxy_port = static_cast<uint16_t>(std::atoi(line.c_str() + 6));
    }

    // Sampler thread measures ONLY the isolated proxy child process!
    std::atomic<bool> sampling{true};
    double peak_priv = 0.0, peak_ws = 0.0;
    uint32_t peak_thr = 0;
    std::thread sampler([&]() {
        while (sampling.load(std::memory_order_relaxed)) {
            auto pm = sample_process_metrics(pi.hProcess, pi.dwProcessId);
            if (pm.private_mib > peak_priv) peak_priv = pm.private_mib;
            if (pm.working_set_mib > peak_ws) peak_ws = pm.working_set_mib;
            if (pm.threads > peak_thr) peak_thr = pm.threads;
            Sleep(5);
        }
    });

    // Build deterministic payload once
    std::vector<uint8_t> payload(payload_bytes);
    for (size_t i = 0; i < payload_bytes; ++i) payload[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);

    std::vector<double> lat_ms(static_cast<size_t>(concurrency), 0.0);
    std::atomic<int> ok_count{0};

    // Staggered barrier so all connections hit the proxy concurrently
    std::atomic<int> ready_clients{0};
    std::atomic<bool> go{false};

    auto t_start = std::chrono::steady_clock::now();
    std::vector<std::thread> clients;
    clients.reserve(static_cast<size_t>(concurrency));
    for (int i = 0; i < concurrency; ++i) {
        clients.emplace_back([&, i]() {
            ready_clients.fetch_add(1, std::memory_order_release);
            while (!go.load(std::memory_order_acquire)) SwitchToThread();

            auto c0 = std::chrono::steady_clock::now();
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) return;
            int one = 1;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst.sin_port = htons(proxy_port);
            if (connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) != 0) {
                closesocket(s);
                return;
            }
            // Send payload in a dedicated sender or interleaved chunks so socket buffer never deadlocks
            std::thread sender([s, &payload]() {
                size_t sent = 0;
                while (sent < payload.size()) {
                    int r = send(s, reinterpret_cast<const char*>(payload.data() + sent),
                                 static_cast<int>(std::min<size_t>(65536, payload.size() - sent)), 0);
                    if (r <= 0) break;
                    sent += static_cast<size_t>(r);
                }
                shutdown(s, SD_SEND);
            });
            std::vector<uint8_t> rx;
            rx.reserve(payload_bytes);
            char buf[32768];
            for (;;) {
                int r = recv(s, buf, sizeof(buf), 0);
                if (r <= 0) break;
                rx.insert(rx.end(), reinterpret_cast<uint8_t*>(buf), reinterpret_cast<uint8_t*>(buf) + r);
            }
            sender.join();
            closesocket(s);
            auto c1 = std::chrono::steady_clock::now();
            if (rx.size() == payload.size() && std::memcmp(rx.data(), payload.data(), payload.size()) == 0) {
                lat_ms[static_cast<size_t>(i)] =
                    std::chrono::duration<double, std::milli>(c1 - c0).count();
                ok_count.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    while (ready_clients.load(std::memory_order_acquire) < concurrency) Sleep(1);
    t_start = std::chrono::steady_clock::now();
    go.store(true, std::memory_order_release);
    for (auto& t : clients) t.join();
    auto t_end = std::chrono::steady_clock::now();

    sampling.store(false, std::memory_order_relaxed);
    sampler.join();

    auto final_pm = sample_process_metrics(pi.hProcess, pi.dwProcessId);
    if (final_pm.private_mib > peak_priv) peak_priv = final_pm.private_mib;
    if (final_pm.working_set_mib > peak_ws) peak_ws = final_pm.working_set_mib;
    if (final_pm.threads > peak_thr) peak_thr = final_pm.threads;

    DWORD written = 0;
    WriteFile(in_w, "STOP\n", 5, &written, nullptr);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(in_w);
    CloseHandle(out_r);

    res.verified_conns = ok_count.load();
    res.wall_ms = std::chrono::duration<double, std::milli>(t_end - t_start).count();
    double total_mib = (static_cast<double>(res.verified_conns) * static_cast<double>(payload_bytes) * 2.0) / (1024.0 * 1024.0);
    res.throughput_mibs = (res.wall_ms > 0.0) ? (total_mib / (res.wall_ms / 1000.0)) : 0.0;

    std::vector<double> valid_lats;
    for (double v : lat_ms) if (v > 0.0) valid_lats.push_back(v);
    if (!valid_lats.empty()) {
        std::sort(valid_lats.begin(), valid_lats.end());
        auto pct = [&](double p) {
            size_t idx = std::min(valid_lats.size() - 1, static_cast<size_t>(p * static_cast<double>(valid_lats.size() - 1)));
            return valid_lats[idx];
        };
        res.p50_ms = pct(0.50);
        res.p95_ms = pct(0.95);
        res.p99_ms = pct(0.99);
    }
    res.peak_private_mib = peak_priv;
    res.peak_ws_mib = peak_ws;
    res.peak_threads = peak_thr;
    res.cpu_ms = final_pm.cpu_ms;
    return res;
}

void run_proc_cache_benchmark() {
    std::printf("\n=== Benchmark 2: Process Path Syscall Optimization & PID-Reuse Correctness ===\n");
    DWORD self_pid = GetCurrentProcessId();
    HANDLE hself = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
    FILETIME fc{}, fe{}, fk{}, fu{};
    GetProcessTimes(hself, &fc, &fe, &fk, &fu);
    uint64_t self_ct = (static_cast<uint64_t>(fc.dwHighDateTime) << 32) | fc.dwLowDateTime;
    CloseHandle(hself);

    // 1. Correctness proof: PID reuse with different CreateTime MUST NEVER return stale path!
    ofg::ProcPathCache cache;
    const wchar_t* old_path = L"C:\\Example\\old_process.exe";
    const wchar_t* new_path = L"C:\\Example\\reused_pid_new_process.exe";
    cache.insert(4242, 1000001ULL, reinterpret_cast<const uint16_t*>(old_path), static_cast<uint32_t>(std::wcslen(old_path)));
    uint16_t out[260]{};
    bool hit_old = cache.lookup_exact(4242, 1000001ULL, out, 260);
    bool hit_stale_reuse = cache.lookup_exact(4242, 2000002ULL, out, 260);
    cache.insert(4242, 2000002ULL, reinterpret_cast<const uint16_t*>(new_path), static_cast<uint32_t>(std::wcslen(new_path)));
    bool hit_new = cache.lookup_exact(4242, 2000002ULL, out, 260);
    bool old_still_there = cache.lookup_exact(4242, 1000001ULL, out, 260);
    bool reuse_ok = hit_old && !hit_stale_reuse && hit_new && !old_still_there &&
                    (std::wcscmp(reinterpret_cast<const wchar_t*>(out), new_path) == 0);
    std::printf("[Correctness] PID-Reuse Anti-Aliasing Check: %s (reuse_mismatches=%llu)\n",
                reuse_ok ? "PASS" : "FAIL",
                static_cast<unsigned long long>(cache.stats().pid_reuse_mismatches));
    if (!reuse_ok) std::exit(10);

    // 2. Benchmark: 50,000 lookups
    constexpr int kIters = 50000;
    wchar_t wbuf[260]{};

    // Baseline: raw OpenProcess + QueryFullProcessImageNameW
    auto t0 = std::chrono::steady_clock::now();
    uint64_t sink = 0;
    for (int i = 0; i < kIters; ++i) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
        if (h) {
            DWORD len = 260;
            if (QueryFullProcessImageNameW(h, 0, wbuf, &len)) sink += len;
            CloseHandle(h);
        }
    }
    double raw_ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count() / kIters;

    // Optimized Path A: Userland-verified (PID, CreateTime) cache
    cache.clear();
    uint16_t ubuf[260]{};
    cache.query_live_pid(self_pid, ubuf, 260); // warm
    auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        if (cache.query_live_pid(self_pid, ubuf, 260)) sink += ubuf[0];
    }
    double verified_ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t1).count() / kIters;

    // Optimized Path B: Kernel-stamped (PID, CreateTime) zero-syscall lookup (WFP hot path)
    auto t2 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        if (cache.lookup_exact(self_pid, self_ct, ubuf, 260)) sink += ubuf[0];
    }
    double zero_sys_ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t2).count() / kIters;

    if (sink == 0) std::printf("unexpected sink=0\n");
    std::printf("%-42s | %10.1f ns/op | %8.1fx speedup\n", "Raw OpenProcess+QueryFullProcessImageNameW", raw_ns, 1.0);
    std::printf("%-42s | %10.1f ns/op | %8.1fx speedup\n", "Cached query_live_pid (PID+CreateTime)", verified_ns, raw_ns / verified_ns);
    std::printf("%-42s | %10.1f ns/op | %8.1fx speedup\n", "Kernel-stamped lookup_exact (0-syscall)", zero_sys_ns, raw_ns / zero_sys_ns);
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 3 && std::strcmp(argv[1], "--mode=iocp") == 0) {
        uint16_t up = static_cast<uint16_t>(std::atoi(argv[2]));
        uint32_t w = (argc >= 4) ? static_cast<uint32_t>(std::atoi(argv[3])) : 1u;
        return run_iocp_proxy_server(up, w);
    }
    if (argc >= 3 && std::strcmp(argv[1], "--mode=iocp4") == 0) {
        uint16_t up = static_cast<uint16_t>(std::atoi(argv[2]));
        return run_iocp_proxy_server(up, 4u);
    }
    if (argc >= 3 && std::strcmp(argv[1], "--mode=threaded") == 0) {
        uint16_t up = static_cast<uint16_t>(std::atoi(argv[2]));
        return run_threaded_proxy_server(up);
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    char self_path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, self_path, MAX_PATH);

    FastEchoServer echo;
    if (!echo.start()) {
        std::fprintf(stderr, "Failed to start echo server\n");
        return 2;
    }

    std::printf("=== Benchmark 1: OpenFlowGate Native 1-Thread IOCP vs Thread-Per-Connection (Netch-style) ===\n");
    std::printf("%-26s | %5s | %8s | %9s | %7s | %7s | %7s | %8s | %8s | %7s | %7s\n",
                "Engine", "Conns", "Wall(ms)", "MiB/s", "P50(ms)", "P95(ms)", "P99(ms)",
                "Priv(MiB)", "WS(MiB)", "Threads", "CPU(ms)");
    std::printf("----------------------------------------------------------------------------------------------------------------------------------\n");

    const std::vector<int> levels = {64, 256, 512};
    constexpr size_t kPayload = 128u * 1024u; // 128 KiB per conn (256 KiB bidirectional)
    int failures = 0;

    for (int n : levels) {
        auto r_thr = run_isolated_proxy_bench(self_path, "--mode=threaded", "Threaded (Netch-style)", echo.port(), n, kPayload);
        auto r_iocp1 = run_isolated_proxy_bench(self_path, "--mode=iocp", "OFG IOCP relay (1T)", echo.port(), n, kPayload);
        auto r_iocp4 = run_isolated_proxy_bench(self_path, "--mode=iocp4", "OFG IOCP relay (4T)", echo.port(), n, kPayload);

        for (const auto& r : {r_thr, r_iocp1, r_iocp4}) {
            std::printf("%-26s | %5d | %8.1f | %9.1f | %7.2f | %7.2f | %7.2f | %8.2f | %8.2f | %7u | %7.1f\n",
                        r.name.c_str(), r.verified_conns, r.wall_ms, r.throughput_mibs,
                        r.p50_ms, r.p95_ms, r.p99_ms,
                        r.peak_private_mib, r.peak_ws_mib, r.peak_threads, r.cpu_ms);
        }
        if (r_iocp1.verified_conns != n || r_iocp4.verified_conns != n) ++failures;
        std::printf("  -> 4T-IOCP vs Threaded @ %d: Throughput %.2fx | PrivRAM %.2fx lower | Threads %u->%u (%.1fx fewer) | CPU %.2fx less\n",
                    n,
                    r_thr.throughput_mibs > 0 ? r_iocp4.throughput_mibs / r_thr.throughput_mibs : 0.0,
                    r_iocp4.peak_private_mib > 0 ? r_thr.peak_private_mib / r_iocp4.peak_private_mib : 0.0,
                    r_thr.peak_threads, r_iocp4.peak_threads,
                    r_iocp4.peak_threads > 0 ? static_cast<double>(r_thr.peak_threads) / r_iocp4.peak_threads : 0.0,
                    r_iocp4.cpu_ms > 0 ? r_thr.cpu_ms / r_iocp4.cpu_ms : 0.0);
    }

    // Benchmark 1B: Real-world Keep-Alive Multiplexing (512 simultaneous open connections, 8 x 4KiB RPC bursts)
    std::printf("\n=== Benchmark 1B: 512 Simultaneous Keep-Alive Connections (8 x 4KiB RPC rounds each) ===\n");
    std::printf("%-26s | %5s | %8s | %9s | %7s | %8s | %8s | %7s | %7s\n",
                "Engine", "Conns", "Wall(ms)", "RPCs/sec", "P99(ms)", "Priv(MiB)", "WS(MiB)", "Threads", "CPU(ms)");
    std::printf("------------------------------------------------------------------------------------------------------------\n");
    auto run_keepalive_bench = [&](const std::string& mode_arg, const std::string& label) {
        constexpr int kKeep = 512;
        constexpr int kRounds = 8;
        constexpr size_t kMsg = 4096;

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE in_r = nullptr, in_w = nullptr, out_r = nullptr, out_w = nullptr;
        CreatePipe(&in_r, &in_w, &sa, 0);
        CreatePipe(&out_r, &out_w, &sa, 0);
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_r; si.hStdOutput = out_w; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        std::string cmd = "\"" + std::string(self_path) + "\" " + mode_arg + " " + std::to_string(echo.port());
        PROCESS_INFORMATION pi{};
        CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
        CloseHandle(in_r); CloseHandle(out_w);

        std::string line; char ch = 0; DWORD nread = 0;
        while (ReadFile(out_r, &ch, 1, &nread, nullptr) && nread == 1 && ch != '\n') line.push_back(ch);
        uint16_t port = static_cast<uint16_t>(std::atoi(line.c_str() + 6));

        std::vector<SOCKET> socks(kKeep, INVALID_SOCKET);
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(port);
        for (int i = 0; i < kKeep; ++i) {
            socks[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            int one = 1;
            setsockopt(socks[i], IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
            connect(socks[i], reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        }
        Sleep(100); // let all 512 connections settle simultaneously!
        auto settled_pm = sample_process_metrics(pi.hProcess, pi.dwProcessId);

        std::vector<uint8_t> msg(kMsg, 0x5Au);
        std::vector<double> rtt_ms;
        rtt_ms.reserve(kKeep * kRounds);
        auto t0 = std::chrono::steady_clock::now();
        int ok_rpcs = 0;
        // 8 client threads drive all 512 open sockets through 8 RPC rounds
        std::vector<std::thread> drivers;
        std::mutex lat_mu;
        for (int d = 0; d < 8; ++d) {
            drivers.emplace_back([&, d]() {
                std::vector<uint8_t> rx(kMsg);
                std::vector<double> local_lats;
                int local_ok = 0;
                for (int r = 0; r < kRounds; ++r) {
                    for (int idx = d; idx < kKeep; idx += 8) {
                        auto c0 = std::chrono::steady_clock::now();
                        send(socks[idx], reinterpret_cast<const char*>(msg.data()), static_cast<int>(kMsg), 0);
                        size_t got = 0;
                        while (got < kMsg) {
                            int n = recv(socks[idx], reinterpret_cast<char*>(rx.data() + got), static_cast<int>(kMsg - got), 0);
                            if (n <= 0) break;
                            got += static_cast<size_t>(n);
                        }
                        if (got == kMsg) {
                            ++local_ok;
                            local_lats.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - c0).count());
                        }
                    }
                }
                std::lock_guard<std::mutex> lk(lat_mu);
                ok_rpcs += local_ok;
                rtt_ms.insert(rtt_ms.end(), local_lats.begin(), local_lats.end());
            });
        }
        for (auto& t : drivers) t.join();
        double wall = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        auto active_pm = sample_process_metrics(pi.hProcess, pi.dwProcessId);
        double peak_priv = std::max(settled_pm.private_mib, active_pm.private_mib);
        double peak_ws = std::max(settled_pm.working_set_mib, active_pm.working_set_mib);
        uint32_t peak_thr = std::max(settled_pm.threads, active_pm.threads);

        for (SOCKET s : socks) closesocket(s);
        DWORD wr = 0; WriteFile(in_w, "STOP\n", 5, &wr, nullptr);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(in_w); CloseHandle(out_r);

        std::sort(rtt_ms.begin(), rtt_ms.end());
        double p99 = rtt_ms.empty() ? 0.0 : rtt_ms[static_cast<size_t>(0.99 * static_cast<double>(rtt_ms.size() - 1))];
        double rps = (wall > 0.0) ? (static_cast<double>(ok_rpcs) / (wall / 1000.0)) : 0.0;
        std::printf("%-26s | %5d | %8.1f | %9.0f | %7.2f | %8.2f | %8.2f | %7u | %7.1f\n",
                    label.c_str(), kKeep, wall, rps, p99, peak_priv, peak_ws, peak_thr, active_pm.cpu_ms);
        if (ok_rpcs != kKeep * kRounds) ++failures;
    };
    run_keepalive_bench("--mode=threaded", "Threaded (Netch-style)");
    run_keepalive_bench("--mode=iocp", "OFG IOCP relay (1T)");
    run_keepalive_bench("--mode=iocp4", "OFG IOCP relay (4T)");

    echo.stop();
    WSACleanup();

    run_proc_cache_benchmark();
    return failures == 0 ? 0 : 1;
}
