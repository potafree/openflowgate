#pragma once

#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <atomic>
#include <cstdint>
#include <thread>
#include <vector>

namespace ofg {

// Pure native Windows IOCP kernel transport (CreateIoCompletionPort + GetQueuedCompletionStatusEx):
// - 1 single worker thread handles BOTH batched Inverted Call events AND 30ms heartbeat
// - 16 pre-allocated 64 KiB Overlapped IOCTL_OFG_DEQUEUE_EVENTS slots (zero per-event heap alloc)
// - Instant <0.1ms shutdown via PostQueuedCompletionStatus + CancelIoEx
class Win32KernelTransport {
public:
    static constexpr size_t kRingSlots = 16;
    static constexpr size_t kSlotBytes = 64u * 1024u;

    Win32KernelTransport() = default;
    ~Win32KernelTransport();

    Win32KernelTransport(const Win32KernelTransport&) = delete;
    Win32KernelTransport& operator=(const Win32KernelTransport&) = delete;

    ofg_status_t open(const OFG_SESSION_CONFIG& cfg, const ofg_callbacks_t& cbs, void* user_data);
    void close();

    ofg_status_t submit_verdict(uint64_t classify_id, const ofg_verdict_t& verdict);
    ofg_status_t set_kernel_ruleset(uint32_t default_action, uint32_t flags, const std::vector<OFG_KERNEL_RULE>& rules);
    ofg_status_t seed_processes(const std::vector<OFG_SEED_PROC_ITEM>& items);
    ofg_status_t query_process_path(uint32_t pid, uint16_t* out_utf16, uint32_t buf_chars);
    ofg_status_t get_stats(OFG_KERNEL_STATS* out_stats);

private:
    struct IocpSlot;

    void* device_handle_ = nullptr;
    void* iocp_handle_ = nullptr;
    ofg_callbacks_t cbs_{};
    void* user_data_ = nullptr;

    std::atomic<bool> stop_{false};
    std::thread iocp_thread_;
    std::vector<IocpSlot*> slots_;

    bool repost_slot(IocpSlot* slot);
    void iocp_loop();
    void dispatch_batch(const uint8_t* data, uint32_t bytes);
    void dispatch_event_record(const OFG_EVENT_RECORD& rec);
};

} // namespace ofg
