// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

// Kernel session flag: an empty target SID is accepted only when the caller explicitly opts in to
// intercepting every user. The kernel header defines the authoritative value; this fallback only
// keeps userland building against an older copy of ofg_ioctl.h.
#ifndef OFG_MODE_FLAG_ALLOW_ALL_USERS
#define OFG_MODE_FLAG_ALLOW_ALL_USERS (1U << 3)
#endif

// Older copies of ofg_ioctl.h do not define the shared IOCTL request/response structures.
// OFG_KERNEL_STATS_V1_SIZE marks the header revision that does; otherwise provide identical layouts.
#ifndef OFG_KERNEL_STATS_V1_SIZE
extern "C" {
typedef struct _OFG_VERDICT_IOCTL {
    uint64_t classify_id;
    uint32_t action;
    uint32_t target_proxy_pid;
    uint8_t  redirect_addr[28];
    uint32_t reserved;
} OFG_VERDICT_IOCTL;
typedef struct _OFG_QUERY_PROC_REQ {
    uint32_t pid;
    uint32_t reserved;
} OFG_QUERY_PROC_REQ;
typedef struct _OFG_QUERY_PROC_RESP {
    uint32_t found;
    uint32_t path_chars;
    uint16_t nt_path[260];
} OFG_QUERY_PROC_RESP;
}
#endif

namespace ofg {

// Copies the TokenUser SID of an access token (a Win32 HANDLE passed as void*) into `out_sid`.
// Returns false (and sets out_len = 0) if the SID cannot be obtained or does not fit.
bool query_token_user_sid(void* token, uint8_t out_sid[OFG_MAX_USER_SID_BYTES], uint32_t& out_len);

// Same, for the token of the current process.
bool query_current_process_user_sid(uint8_t out_sid[OFG_MAX_USER_SID_BYTES], uint32_t& out_len);

// Native Windows IOCP kernel transport (CreateIoCompletionPort + GetQueuedCompletionStatusEx):
// - one IOCP worker thread dispatches batched events from 16 pre-posted
//   IOCTL_OFG_DEQUEUE_EVENTS requests (64 KiB each, no per-event heap allocation)
// - an independent heartbeat thread driven by std::chrono::steady_clock sends
//   IOCTL_OFG_HEARTBEAT and polls the kernel session state
// - if a repost fails, a heartbeat fails, or the kernel session leaves ACTIVE
//   (Fail-Open / standby), the transport flags itself as lost so the owner can
//   reopen it and push the session state again (see reopen())
class Win32KernelTransport {
public:
    static constexpr size_t kRingSlots = 16;
    static constexpr size_t kSlotBytes = 64u * 1024u;
    static constexpr uint32_t kDefaultHeartbeatTimeoutMs = 1000;

    Win32KernelTransport() = default;
    ~Win32KernelTransport();

    Win32KernelTransport(const Win32KernelTransport&) = delete;
    Win32KernelTransport& operator=(const Win32KernelTransport&) = delete;

    ofg_status_t open(const OFG_SESSION_CONFIG& cfg, const ofg_callbacks_t& cbs, void* user_data);
    void close();

    // Closes and reopens the device with the configuration given to the last open().
    // The caller must re-seed processes and re-push the ruleset afterwards.
    ofg_status_t reopen();

    // True once the transport observed a failed repost/heartbeat or a non-ACTIVE kernel session.
    bool session_lost() const { return lost_.load(std::memory_order_acquire); }
    // Last session_state observed by the heartbeat thread (OFG_SESSION_STATE), or 0xFFFFFFFF if unknown.
    uint32_t last_kernel_state() const { return last_state_.load(std::memory_order_acquire); }
    bool is_open() const { return device_handle_ != nullptr; }

    // Test hook: suspends heartbeat IOCTLs (state polling continues) to exercise Fail-Open recovery.
    void set_heartbeat_paused_for_test(bool paused) { hb_paused_.store(paused, std::memory_order_release); }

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
    OFG_SESSION_CONFIG cfg_{};
    uint32_t heartbeat_interval_ms_ = 250;

    std::atomic<bool> stop_{false};
    std::atomic<bool> lost_{false};
    std::atomic<bool> hb_paused_{false};
    std::atomic<uint32_t> last_state_{0xFFFFFFFFu};
    std::thread iocp_thread_;
    std::thread heartbeat_thread_;
    std::mutex hb_mu_;
    std::condition_variable hb_cv_;
    std::vector<IocpSlot*> slots_;

    bool repost_slot(IocpSlot* slot);
    void iocp_loop();
    void heartbeat_loop();
    void drain_and_free_slots();
    void dispatch_batch(const uint8_t* data, uint32_t bytes);
    void dispatch_event_record(const OFG_EVENT_RECORD& rec);
};

} // namespace ofg
