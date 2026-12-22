// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/win32_transport.h"

#if defined(_WIN32)
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>

namespace ofg {

struct Win32KernelTransport::IocpSlot {
    OVERLAPPED ov{};
    std::vector<uint8_t> buf;
    std::atomic<bool> in_flight{false};

    IocpSlot() : buf(Win32KernelTransport::kSlotBytes) {}
};

namespace {

constexpr ULONG_PTR kCompKeyDevice   = 1;
constexpr ULONG_PTR kCompKeyShutdown = 2;

// For rare control IOCTLs (GET_VERSION / SESSION_START / SUBMIT_VERDICT) on an IOCP-bound handle:
// Setting low bit (1) of OVERLAPPED.hEvent instructs Windows NOT to queue a spurious packet to the IOCP!
bool sync_control_ioctl(HANDLE h, DWORD code, const void* in_buf, DWORD in_len,
                        void* out_buf, DWORD out_len, DWORD* out_returned = nullptr) {
    OVERLAPPED ov{};
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return false;
    ov.hEvent = reinterpret_cast<HANDLE>(reinterpret_cast<ULONG_PTR>(ev) | 1ULL);

    DWORD returned = 0;
    BOOL ok = DeviceIoControl(
        h,
        code,
        const_cast<void*>(in_buf),
        in_len,
        out_buf,
        out_len,
        &returned,
        &ov);
    if (!ok) {
        if (GetLastError() == ERROR_IO_PENDING) {
            ok = GetOverlappedResult(h, &ov, &returned, TRUE);
        }
    }
    CloseHandle(ev);
    if (out_returned) *out_returned = returned;
    return ok != FALSE;
}

} // namespace

bool query_token_user_sid(void* token, uint8_t out_sid[OFG_MAX_USER_SID_BYTES], uint32_t& out_len) {
    out_len = 0;
    if (!token) return false;
    DWORD needed = 0;
    GetTokenInformation(static_cast<HANDLE>(token), TokenUser, nullptr, 0, &needed);
    if (needed == 0) return false;
    std::vector<uint8_t> buf(needed);
    if (!GetTokenInformation(static_cast<HANDLE>(token), TokenUser, buf.data(), needed, &needed)) return false;
    auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
    if (!tu->User.Sid || !IsValidSid(tu->User.Sid)) return false;
    DWORD len = GetLengthSid(tu->User.Sid);
    if (len == 0 || len > OFG_MAX_USER_SID_BYTES) return false;
    std::memcpy(out_sid, tu->User.Sid, len);
    out_len = len;
    return true;
}

bool query_current_process_user_sid(uint8_t out_sid[OFG_MAX_USER_SID_BYTES], uint32_t& out_len) {
    out_len = 0;
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    bool ok = query_token_user_sid(tok, out_sid, out_len);
    CloseHandle(tok);
    return ok;
}

Win32KernelTransport::~Win32KernelTransport() {
    close();
}

ofg_status_t Win32KernelTransport::open(const OFG_SESSION_CONFIG& cfg_in, const ofg_callbacks_t& cbs, void* user_data) {
    close();

    OFG_SESSION_CONFIG cfg = cfg_in;
    if (cfg.heartbeat_timeout_ms == 0) cfg.heartbeat_timeout_ms = kDefaultHeartbeatTimeoutMs;
    // Fail closed: never start a session that would silently intercept every user.
    if (cfg.target_user_sid_len == 0 && (cfg.mode_flags & OFG_MODE_FLAG_ALLOW_ALL_USERS) == 0) {
        return OFG_ERR_INVALID_ARG;
    }

    HANDLE h = CreateFileW(
        OFG_WIN32_DEVICE_PATH_W,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) return OFG_ERR_PERMISSION_DENIED;
        return OFG_ERR_DRIVER_UNAVAILABLE;
    }

    // Bind the device handle to a single native I/O completion port (1 concurrent thread).
    HANDLE iocp = CreateIoCompletionPort(h, nullptr, kCompKeyDevice, 1);
    if (!iocp) {
        CloseHandle(h);
        return OFG_ERR_IO;
    }

    uint32_t drv_ver = 0;
    DWORD got = 0;
    if (!sync_control_ioctl(h, IOCTL_OFG_GET_VERSION, nullptr, 0, &drv_ver, sizeof(drv_ver), &got) ||
        got < sizeof(drv_ver) || drv_ver != OFG_ABI_VERSION) {
        CloseHandle(iocp);
        CloseHandle(h);
        return OFG_ERR_VERSION_MISMATCH;
    }

    if (!sync_control_ioctl(h, IOCTL_OFG_SESSION_START, &cfg, sizeof(cfg), nullptr, 0)) {
        CloseHandle(iocp);
        CloseHandle(h);
        return OFG_ERR_IO;
    }

    device_handle_ = h;
    iocp_handle_ = iocp;
    cbs_ = cbs;
    user_data_ = user_data;
    cfg_ = cfg;
    heartbeat_interval_ms_ = std::clamp<uint32_t>(cfg.heartbeat_timeout_ms / 4u, 10u, 500u);
    lost_.store(false);
    last_state_.store(OFG_STATE_ACTIVE);
    stop_.store(false);

    // Pre-allocate the 16 x 64 KiB inverted-call buffers and post them.
    slots_.reserve(kRingSlots);
    for (size_t i = 0; i < kRingSlots; ++i) {
        auto* slot = new IocpSlot();
        slots_.push_back(slot);
        if (!repost_slot(slot)) lost_.store(true);
    }

    iocp_thread_ = std::thread([this]() { iocp_loop(); });
    heartbeat_thread_ = std::thread([this]() { heartbeat_loop(); });
    return OFG_OK;
}

ofg_status_t Win32KernelTransport::reopen() {
    OFG_SESSION_CONFIG cfg = cfg_;
    ofg_callbacks_t cbs = cbs_;
    void* ud = user_data_;
    return open(cfg, cbs, ud);
}

void Win32KernelTransport::close() {
    stop_.store(true);
    {
        std::lock_guard<std::mutex> lk(hb_mu_);
    }
    hb_cv_.notify_all();
    if (heartbeat_thread_.joinable()) {
        heartbeat_thread_.join();
    }

    HANDLE h = static_cast<HANDLE>(device_handle_);
    HANDLE iocp = static_cast<HANDLE>(iocp_handle_);
    if (h) {
        sync_control_ioctl(h, IOCTL_OFG_SESSION_STOP, nullptr, 0, nullptr, 0);
        CancelIoEx(h, nullptr);
    }
    if (iocp) {
        PostQueuedCompletionStatus(iocp, 0, kCompKeyShutdown, nullptr);
    }
    if (iocp_thread_.joinable()) {
        iocp_thread_.join();
    }
    drain_and_free_slots();
    if (iocp) {
        CloseHandle(iocp);
        iocp_handle_ = nullptr;
    }
    if (h) {
        CloseHandle(h);
        device_handle_ = nullptr;
    }
}

// Waits until every cancelled DEQUEUE request has completed before releasing its OVERLAPPED
// and buffer. A slot whose completion never arrives is intentionally leaked rather than freed
// while the kernel could still write into it.
void Win32KernelTransport::drain_and_free_slots() {
    HANDLE iocp = static_cast<HANDLE>(iocp_handle_);
    auto any_in_flight = [this]() {
        for (auto* s : slots_) {
            if (s->in_flight.load(std::memory_order_acquire)) return true;
        }
        return false;
    };
    if (iocp) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        OVERLAPPED_ENTRY entries[kRingSlots]{};
        while (any_in_flight() && std::chrono::steady_clock::now() < deadline) {
            ULONG removed = 0;
            if (GetQueuedCompletionStatusEx(iocp, entries, static_cast<ULONG>(kRingSlots), &removed, 50, FALSE)) {
                for (ULONG i = 0; i < removed; ++i) {
                    if (entries[i].lpOverlapped != nullptr) {
                        reinterpret_cast<IocpSlot*>(entries[i].lpOverlapped)->in_flight.store(false, std::memory_order_release);
                    }
                }
            }
        }
    }
    for (auto* s : slots_) {
        if (!s->in_flight.load(std::memory_order_acquire)) delete s;
        // else: leaked on purpose (completion never observed)
    }
    slots_.clear();
}

bool Win32KernelTransport::repost_slot(IocpSlot* slot) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h || !slot || stop_.load()) return false;

    std::memset(&slot->ov, 0, sizeof(slot->ov));
    slot->in_flight.store(true, std::memory_order_release);
    DWORD ignored = 0;
    BOOL ok = DeviceIoControl(
        h,
        IOCTL_OFG_DEQUEUE_EVENTS,
        nullptr,
        0,
        slot->buf.data(),
        static_cast<DWORD>(slot->buf.size()),
        &ignored,
        &slot->ov);
    if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
            slot->in_flight.store(false, std::memory_order_release);
            return false;
        }
    }
    // Even when DeviceIoControl returns TRUE synchronously, Windows queues the completion
    // packet to the IOCP (FILE_SKIP_COMPLETION_PORT_ON_SUCCESS is not set).
    return true;
}

void Win32KernelTransport::iocp_loop() {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    if (cbs_.on_thread_start) cbs_.on_thread_start(user_data_);

    HANDLE iocp = static_cast<HANDLE>(iocp_handle_);
    OVERLAPPED_ENTRY entries[kRingSlots + 1]{};

    while (!stop_.load() && iocp) {
        ULONG removed = 0;
        BOOL ok = GetQueuedCompletionStatusEx(
            iocp,
            entries,
            static_cast<ULONG>(kRingSlots + 1),
            &removed,
            500,
            FALSE);
        if (!ok) continue;

        bool shutdown = false;
        for (ULONG i = 0; i < removed; ++i) {
            if (entries[i].lpCompletionKey == kCompKeyShutdown) {
                shutdown = true;
                continue;
            }
            if (entries[i].lpOverlapped == nullptr) continue;

            // Always account for the completion, even during shutdown, so close() can free the slot.
            auto* slot = reinterpret_cast<IocpSlot*>(entries[i].lpOverlapped);
            slot->in_flight.store(false, std::memory_order_release);
            if (shutdown || stop_.load()) continue;

            const bool io_ok = static_cast<LONG>(entries[i].Internal) >= 0;
            if (!io_ok) {
                // The kernel rejected or purged the request (for example after a Fail-Open).
                // Do not repost into a hot loop; flag the session so the owner can recover.
                lost_.store(true, std::memory_order_release);
                continue;
            }
            if (entries[i].dwNumberOfBytesTransferred >= sizeof(OFG_EVENT_BATCH_HDR)) {
                dispatch_batch(slot->buf.data(), entries[i].dwNumberOfBytesTransferred);
            }
            if (!stop_.load() && !repost_slot(slot)) {
                lost_.store(true, std::memory_order_release);
            }
        }
        if (shutdown) break;
    }

    if (cbs_.on_thread_end) cbs_.on_thread_end(user_data_);
}

// Dedicated heartbeat thread on a monotonic clock, independent of callback latency.
void Win32KernelTransport::heartbeat_loop() {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    HANDLE h = static_cast<HANDLE>(device_handle_);
    const auto interval = std::chrono::milliseconds(heartbeat_interval_ms_);

    std::unique_lock<std::mutex> lk(hb_mu_);
    while (!stop_.load()) {
        if (hb_cv_.wait_for(lk, interval, [this]() { return stop_.load(); })) break;
        lk.unlock();

        if (!hb_paused_.load(std::memory_order_acquire) &&
            !sync_control_ioctl(h, IOCTL_OFG_HEARTBEAT, nullptr, 0, nullptr, 0)) {
            lost_.store(true, std::memory_order_release);
        }
        OFG_KERNEL_STATS st{};
        DWORD got = 0;
        if (sync_control_ioctl(h, IOCTL_OFG_GET_STATS, nullptr, 0, &st, sizeof(st), &got) && got >= sizeof(st)) {
            last_state_.store(st.session_state, std::memory_order_release);
            if (st.session_state != OFG_STATE_ACTIVE) lost_.store(true, std::memory_order_release);
        } else {
            lost_.store(true, std::memory_order_release);
        }

        lk.lock();
    }
}

void Win32KernelTransport::dispatch_batch(const uint8_t* data, uint32_t bytes) {
    const auto* hdr = reinterpret_cast<const OFG_EVENT_BATCH_HDR*>(data);
    size_t off = sizeof(OFG_EVENT_BATCH_HDR);
    for (uint32_t i = 0; i < hdr->event_count && off + sizeof(OFG_EVENT_RECORD) <= bytes; ++i) {
        const auto* rec = reinterpret_cast<const OFG_EVENT_RECORD*>(data + off);
        dispatch_event_record(*rec);
        size_t step = rec->record_bytes >= sizeof(OFG_EVENT_RECORD) ? rec->record_bytes : sizeof(OFG_EVENT_RECORD);
        off += step;
    }
}

ofg_status_t Win32KernelTransport::submit_verdict(uint64_t classify_id, const ofg_verdict_t& verdict) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h) return OFG_ERR_NOT_INITIALIZED;

    OFG_VERDICT_IOCTL payload{};
    payload.classify_id = classify_id;
    payload.action = verdict.action;
    payload.target_proxy_pid = verdict.target_proxy_pid;
    std::memcpy(payload.redirect_addr, verdict.redirect_addr, 28);

    if (!sync_control_ioctl(h, IOCTL_OFG_SUBMIT_VERDICT, &payload, sizeof(payload), nullptr, 0)) {
        return OFG_ERR_ENDPOINT_NOT_FOUND;
    }
    return OFG_OK;
}

ofg_status_t Win32KernelTransport::set_kernel_ruleset(
    uint32_t default_action, uint32_t flags, const std::vector<OFG_KERNEL_RULE>& rules) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h) return OFG_ERR_NOT_INITIALIZED;
    if (rules.size() > 256u) return OFG_ERR_INVALID_ARG;

    std::vector<uint8_t> buf(sizeof(OFG_RULESET_HEADER) + rules.size() * sizeof(OFG_KERNEL_RULE));
    auto* hdr = reinterpret_cast<OFG_RULESET_HEADER*>(buf.data());
    hdr->default_action = default_action;
    hdr->rule_count = static_cast<uint32_t>(rules.size());
    hdr->flags = flags;
    hdr->reserved = 0;
    if (!rules.empty()) {
        std::memcpy(buf.data() + sizeof(OFG_RULESET_HEADER), rules.data(), rules.size() * sizeof(OFG_KERNEL_RULE));
    }
    if (!sync_control_ioctl(h, IOCTL_OFG_SET_RULESET, buf.data(), static_cast<DWORD>(buf.size()), nullptr, 0)) {
        return OFG_ERR_IO;
    }
    return OFG_OK;
}

ofg_status_t Win32KernelTransport::seed_processes(const std::vector<OFG_SEED_PROC_ITEM>& items) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h) return OFG_ERR_NOT_INITIALIZED;
    if (items.empty()) return OFG_OK;

    const size_t max_batch = 512u;
    for (size_t off = 0; off < items.size(); off += max_batch) {
        size_t n = std::min(max_batch, items.size() - off);
        std::vector<uint8_t> buf(sizeof(OFG_SEED_PROCS_HEADER) + n * sizeof(OFG_SEED_PROC_ITEM));
        auto* hdr = reinterpret_cast<OFG_SEED_PROCS_HEADER*>(buf.data());
        hdr->count = static_cast<uint32_t>(n);
        hdr->reserved = 0;
        std::memcpy(buf.data() + sizeof(OFG_SEED_PROCS_HEADER), &items[off], n * sizeof(OFG_SEED_PROC_ITEM));
        if (!sync_control_ioctl(h, IOCTL_OFG_SEED_PROCESSES, buf.data(), static_cast<DWORD>(buf.size()), nullptr, 0)) {
            return OFG_ERR_IO;
        }
    }
    return OFG_OK;
}

ofg_status_t Win32KernelTransport::query_process_path(uint32_t pid, uint16_t* out_utf16, uint32_t buf_chars) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h) return OFG_ERR_NOT_INITIALIZED;
    if (!out_utf16 || buf_chars == 0) return OFG_ERR_INVALID_ARG;

    OFG_QUERY_PROC_REQ req{pid, 0};
    OFG_QUERY_PROC_RESP resp{};
    DWORD got = 0;
    if (!sync_control_ioctl(h, IOCTL_OFG_QUERY_PROC_PATH, &req, sizeof(req), &resp, sizeof(resp), &got) ||
        got < sizeof(resp) || !resp.found) {
        return OFG_ERR_ENDPOINT_NOT_FOUND;
    }
    uint32_t n = std::min<uint32_t>(resp.path_chars, buf_chars - 1);
    std::memcpy(out_utf16, resp.nt_path, n * sizeof(uint16_t));
    out_utf16[n] = 0;
    return OFG_OK;
}

ofg_status_t Win32KernelTransport::get_stats(OFG_KERNEL_STATS* out_stats) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h) return OFG_ERR_NOT_INITIALIZED;
    if (!out_stats) return OFG_ERR_INVALID_ARG;
    DWORD got = 0;
    if (!sync_control_ioctl(h, IOCTL_OFG_GET_STATS, nullptr, 0, out_stats, sizeof(*out_stats), &got) ||
        got < sizeof(*out_stats)) {
        return OFG_ERR_IO;
    }
    return OFG_OK;
}

void Win32KernelTransport::dispatch_event_record(const OFG_EVENT_RECORD& rec) {
    ofg_conn_info_t info{};
    info.endpoint_id = rec.endpoint_id;
    info.classify_id = rec.classify_id;
    info.process_id = rec.pid;
    info.ip_family = rec.ip_family;
    info.protocol = rec.protocol;
    info.direction = rec.direction;
    std::memcpy(info.local_addr, rec.local_addr, 28);
    std::memcpy(info.remote_addr, rec.remote_addr, 28);

    switch (rec.event_type) {
        case OFG_EV_TCP_CONNECT_REQ:
            if (cbs_.on_tcp_connect_request) cbs_.on_tcp_connect_request(user_data_, &info);
            break;
        case OFG_EV_TCP_CONNECTED:
            if (cbs_.on_tcp_connected) cbs_.on_tcp_connected(user_data_, &info);
            break;
        case OFG_EV_TCP_CLOSED:
            if (cbs_.on_tcp_closed) cbs_.on_tcp_closed(user_data_, &info);
            break;
        case OFG_EV_UDP_CREATED:
            if (cbs_.on_udp_created) cbs_.on_udp_created(user_data_, &info);
            break;
        case OFG_EV_UDP_CLOSED:
            if (cbs_.on_udp_closed) cbs_.on_udp_closed(user_data_, &info);
            break;
        default:
            break;
    }
}

} // namespace ofg
#endif
