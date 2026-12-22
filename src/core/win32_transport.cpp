#include "core/win32_transport.h"

#if defined(_WIN32)
#include <windows.h>

#include <algorithm>
#include <cstring>

namespace ofg {

struct Win32KernelTransport::IocpSlot {
    OVERLAPPED ov{};
    std::vector<uint8_t> buf;
    bool in_flight = false;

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

Win32KernelTransport::~Win32KernelTransport() {
    close();
}

ofg_status_t Win32KernelTransport::open(const OFG_SESSION_CONFIG& cfg, const ofg_callbacks_t& cbs, void* user_data) {
    close();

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

    // Bind device handle to a single native Windows I/O Completion Port (1 concurrent thread)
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
    stop_.store(false);

    // Pre-allocate 16 x 64 KiB zero-alloc IOCP Inverted Call buffers
    slots_.reserve(kRingSlots);
    for (size_t i = 0; i < kRingSlots; ++i) {
        auto* slot = new IocpSlot();
        slots_.push_back(slot);
        repost_slot(slot);
    }

    // Single high-priority IOCP thread handles BOTH event batches and 30ms heartbeat
    iocp_thread_ = std::thread([this]() { iocp_loop(); });
    return OFG_OK;
}

void Win32KernelTransport::close() {
    stop_.store(true);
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
    for (auto* s : slots_) {
        delete s;
    }
    slots_.clear();
    if (iocp) {
        CloseHandle(iocp);
        iocp_handle_ = nullptr;
    }
    if (h) {
        CloseHandle(h);
        device_handle_ = nullptr;
    }
}

bool Win32KernelTransport::repost_slot(IocpSlot* slot) {
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (!h || !slot || stop_.load()) return false;

    std::memset(&slot->ov, 0, sizeof(slot->ov));
    slot->in_flight = true;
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
            slot->in_flight = false;
            return false;
        }
    }
    // Note: even when DeviceIoControl returns TRUE synchronously, Windows queues
    // the completion packet to the IOCP (unless FILE_SKIP_COMPLETION_PORT_ON_SUCCESS is set).
    return true;
}

void Win32KernelTransport::iocp_loop() {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    if (cbs_.on_thread_start) cbs_.on_thread_start(user_data_);

    HANDLE h = static_cast<HANDLE>(device_handle_);
    HANDLE iocp = static_cast<HANDLE>(iocp_handle_);
    OVERLAPPED_ENTRY entries[kRingSlots]{};
    ULONGLONG last_hb = GetTickCount64();

    while (!stop_.load() && iocp) {
        ULONG removed = 0;
        BOOL ok = GetQueuedCompletionStatusEx(
            iocp,
            entries,
            static_cast<ULONG>(kRingSlots),
            &removed,
            25, /* 25ms max wait -> drives 30ms heartbeat without a second thread! */
            FALSE);

        if (ok) {
            for (ULONG i = 0; i < removed; ++i) {
                if (entries[i].lpCompletionKey == kCompKeyShutdown) {
                    stop_.store(true);
                    break;
                }
                if (entries[i].lpOverlapped != nullptr) {
                    auto* slot = reinterpret_cast<IocpSlot*>(entries[i].lpOverlapped);
                    slot->in_flight = false;
                    if (!stop_.load() && entries[i].dwNumberOfBytesTransferred >= sizeof(OFG_EVENT_BATCH_HDR)) {
                        dispatch_batch(slot->buf.data(), entries[i].dwNumberOfBytesTransferred);
                        last_hb = GetTickCount64();
                    }
                    if (!stop_.load()) {
                        repost_slot(slot);
                    }
                }
            }
        }

        if (!stop_.load() && h) {
            ULONGLONG now = GetTickCount64();
            if (now - last_hb >= 30) {
                sync_control_ioctl(h, IOCTL_OFG_HEARTBEAT, nullptr, 0, nullptr, 0);
                last_hb = now;
            }
        }
    }

    if (cbs_.on_thread_end) cbs_.on_thread_end(user_data_);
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

    struct {
        uint64_t classify_id;
        uint32_t action;
        uint32_t target_proxy_pid;
        uint8_t  redirect_addr[28];
        uint32_t reserved;
    } payload{};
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

    struct { uint32_t pid; uint32_t reserved; } req{pid, 0};
    struct { uint32_t found; uint32_t path_chars; uint16_t nt_path[260]; } resp{};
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
