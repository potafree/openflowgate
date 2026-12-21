#include "core/iocp_proxy.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

namespace {

std::atomic<bool> g_stop{false};

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        g_stop.store(true);
        return TRUE;
    }
    return FALSE;
}

bool parse_host_port(const char* spec, std::string& host, uint16_t& port) {
    if (!spec) return false;
    std::string s(spec);
    auto pos = s.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= s.size()) return false;
    host = s.substr(0, pos);
    long p = std::strtol(s.substr(pos + 1).c_str(), nullptr, 10);
    if (p <= 0 || p > 65535) return false;
    port = static_cast<uint16_t>(p);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    bool mock_mode = false;
    bool self_check = false;
    bool prepend_ofg_header = false;
    uint16_t proxy_tcp_port = 0;
    uint16_t proxy_udp_port = 0;
    std::string upstream_host = "127.0.0.1";
    uint16_t upstream_tcp_port = 0;
    uint16_t upstream_udp_port = 0;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--mock") == 0) mock_mode = true;
        else if (std::strcmp(argv[i], "--self-check") == 0) self_check = true;
        else if (std::strcmp(argv[i], "--ofg-header") == 0) prepend_ofg_header = true;
        else if (std::strcmp(argv[i], "--proxy-tcp") == 0 && i + 1 < argc) {
            proxy_tcp_port = static_cast<uint16_t>(std::strtol(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--proxy-udp") == 0 && i + 1 < argc) {
            proxy_udp_port = static_cast<uint16_t>(std::strtol(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--upstream-tcp") == 0 && i + 1 < argc) {
            if (!parse_host_port(argv[++i], upstream_host, upstream_tcp_port)) {
                std::fprintf(stderr, "ofg-service: invalid --upstream-tcp\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--upstream-udp") == 0 && i + 1 < argc) {
            std::string uh;
            if (!parse_host_port(argv[++i], uh, upstream_udp_port)) {
                std::fprintf(stderr, "ofg-service: invalid --upstream-udp\n");
                return 2;
            }
        } else if (std::strcmp(argv[i], "--version") == 0) {
            std::printf("ofg-service/%d.%d.%d abi/0x%08X\n",
                        OFG_VERSION_MAJOR, OFG_VERSION_MINOR, OFG_VERSION_PATCH, OFG_ABI_VERSION);
            return 0;
        }
    }

    uint64_t caps = 0;
    uint32_t abi = 0;
    if (ofg_get_capabilities(&caps, &abi) != OFG_OK || abi != OFG_ABI_VERSION) {
        std::fprintf(stderr, "ofg-service: ABI capability check failed\n");
        return 2;
    }

    if (self_check) {
        ofg_session_opts_t opts{};
        opts.abi_version = OFG_ABI_VERSION;
        opts.flags = OFG_SESSION_FLAG_MOCK | OFG_SESSION_FLAG_SYNC_VERDICT | OFG_SESSION_FLAG_UDP_DATAGRAM;
        opts.heartbeat_timeout_ms = 90;
        opts.verdict_timeout_ms = 50;
        opts.service_name = "ofg_wfp";

        ofg_handle_t h = nullptr;
        ofg_status_t st = ofg_session_open(&opts, nullptr, nullptr, &h);
        if (st != OFG_OK || !h) {
            std::fprintf(stderr, "ofg-service: mock session open failed (%d)\n", static_cast<int>(st));
            return 3;
        }
        ofg_session_close(h);

        ofg::IocpProxyEngine iocp_probe;
        ofg::IocpProxyConfig pcfg{};
        pcfg.listen_host = "127.0.0.1";
        pcfg.tcp_listen_port = 0;
        pcfg.upstream_host = "127.0.0.1";
        pcfg.upstream_tcp_port = 17890;
        pcfg.worker_threads = 1;
        std::string err;
        if (!iocp_probe.start(pcfg, &err)) {
            std::fprintf(stderr, "ofg-service: IOCP proxy self-check failed: %s\n", err.c_str());
            return 4;
        }
        uint16_t port = iocp_probe.bound_tcp_port();
        iocp_probe.stop();

        std::printf("[PASS] ofg-service --self-check (caps=0x%llX, abi=0x%08X, iocp_port=%u)\n",
                    static_cast<unsigned long long>(caps), abi, static_cast<unsigned>(port));
        return 0;
    }

    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    ofg::IocpProxyEngine proxy;
    if (upstream_tcp_port != 0) {
        ofg::IocpProxyConfig pcfg{};
        pcfg.listen_host = "127.0.0.1";
        pcfg.tcp_listen_port = proxy_tcp_port;
        pcfg.udp_listen_port = proxy_udp_port;
        pcfg.enable_udp = (upstream_udp_port != 0);
        pcfg.upstream_host = upstream_host;
        pcfg.upstream_tcp_port = upstream_tcp_port;
        pcfg.upstream_udp_port = upstream_udp_port;
        pcfg.worker_threads = 1;
        pcfg.prepend_ofg_header = prepend_ofg_header;
        std::string err;
        if (!proxy.start(pcfg, &err)) {
            std::fprintf(stderr, "ofg-service: IOCP proxy start failed: %s\n", err.c_str());
            return 5;
        }
        std::printf("ofg-service: IOCP relay active tcp=127.0.0.1:%u udp=127.0.0.1:%u -> %s:%u (workers=1)\n",
                    static_cast<unsigned>(proxy.bound_tcp_port()),
                    static_cast<unsigned>(proxy.bound_udp_port()),
                    upstream_host.c_str(), static_cast<unsigned>(upstream_tcp_port));
    }

    ofg_session_opts_t opts{};
    opts.abi_version = OFG_ABI_VERSION;
    opts.flags = OFG_SESSION_FLAG_SYNC_VERDICT | OFG_SESSION_FLAG_UDP_DATAGRAM;
    if (mock_mode) opts.flags |= OFG_SESSION_FLAG_MOCK;
    opts.heartbeat_timeout_ms = 90;
    opts.verdict_timeout_ms = 50;
    opts.service_name = "ofg_wfp";

    ofg_handle_t h = nullptr;
    ofg_status_t st = ofg_session_open(&opts, nullptr, nullptr, &h);
    if (st != OFG_OK || !h) {
        proxy.stop();
        std::fprintf(stderr, "ofg-service: failed to open session (status=%d)\n", static_cast<int>(st));
        return 1;
    }

    std::printf("ofg-service: active (mode=%s, abi=0x%08X)\n", mock_mode ? "mock" : "kernel-wfp", abi);
    while (!g_stop.load()) {
        Sleep(100);
    }

    ofg_session_close(h);
    proxy.stop();
    std::printf("ofg-service: stopped cleanly\n");
    return 0;
}
