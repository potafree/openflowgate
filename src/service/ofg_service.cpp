#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <windows.h>

#include <atomic>
#include <cstdio>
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

} // namespace

int main(int argc, char** argv) {
    bool mock_mode = false;
    bool self_check = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--mock") == 0) mock_mode = true;
        else if (std::strcmp(argv[i], "--self-check") == 0) self_check = true;
        else if (std::strcmp(argv[i], "--version") == 0) {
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
        std::printf("[PASS] ofg-service --self-check (caps=0x%llX, abi=0x%08X)\n",
                    static_cast<unsigned long long>(caps), abi);
        return 0;
    }

    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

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
        std::fprintf(stderr, "ofg-service: failed to open session (status=%d)\n", static_cast<int>(st));
        return 1;
    }

    std::printf("ofg-service: active (mode=%s, abi=0x%08X)\n", mock_mode ? "mock" : "kernel-wfp", abi);
    while (!g_stop.load()) {
        Sleep(100);
    }

    ofg_session_close(h);
    std::printf("ofg-service: stopped cleanly\n");
    return 0;
}
