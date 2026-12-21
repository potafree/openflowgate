#pragma once

#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace ofg {

// Real Windows \\.\OpenFlowGate DeviceIoControl transport:
// - Verifies IOCTL_OFG_GET_VERSION == OFG_ABI_VERSION
// - Runs a dedicated 30ms high-priority Heartbeat thread (<100ms Fail-Open contract)
// - Pumps batched Inverted Call events via IOCTL_OFG_DEQUEUE_EVENTS (64 KiB overlapped)
class Win32KernelTransport {
public:
    Win32KernelTransport() = default;
    ~Win32KernelTransport();

    Win32KernelTransport(const Win32KernelTransport&) = delete;
    Win32KernelTransport& operator=(const Win32KernelTransport&) = delete;

    ofg_status_t open(const OFG_SESSION_CONFIG& cfg, const ofg_callbacks_t& cbs, void* user_data);
    void close();

    ofg_status_t submit_verdict(uint64_t classify_id, const ofg_verdict_t& verdict);
    ofg_status_t query_process_path(uint32_t pid, uint16_t* out_utf16, uint32_t buf_chars);
    ofg_status_t get_stats(OFG_KERNEL_STATS* out_stats);

private:
    void* device_handle_ = nullptr;
    ofg_callbacks_t cbs_{};
    void* user_data_ = nullptr;

    std::atomic<bool> stop_{false};
    std::thread heartbeat_thread_;
    std::thread event_pump_thread_;

    void heartbeat_loop();
    void event_pump_loop();
    void dispatch_event_record(const OFG_EVENT_RECORD& rec);
};

} // namespace ofg
