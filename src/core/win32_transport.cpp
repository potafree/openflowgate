#include "core/win32_transport.h"

#if defined(_WIN32)
#include <windows.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace ofg {

namespace {

bool sync_ioctl(HANDLE h, DWORD code, const void* in_buf, DWORD in_len, void* out_buf, DWORD out_len, DWORD* out_returned = nullptr) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;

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
    CloseHandle(ov.hEvent);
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

    uint32_t drv_ver = 0;
    DWORD got = 0;
    if (!sync_ioctl(h, IOCTL_OFG_GET_VERSION, nullptr, 0, &drv_ver, sizeof(drv_ver), &got) ||
        got < sizeof(drv_ver) || drv_ver != OFG_ABI_VERSION) {
        CloseHandle(h);
        return OFG_ERR_VERSION_MISMATCH;
    }

    if (!sync_ioctl(h, IOCTL_OFG_SESSION_START, &cfg, sizeof(cfg), nullptr, 0)) {
        CloseHandle(h);
        return OFG_ERR_IO;
    }

    device_handle_ = h;
    cbs_ = cbs;
    user_data_ = user_data;
    stop_.store(false);

    heartbeat_thread_ = std::thread([this]() { heartbeat_loop(); });
    event_pump_thread_ = std::thread([this]() { event_pump_loop(); });
    return OFG_OK;
}

void Win32KernelTransport::close() {
    stop_.store(true);
    HANDLE h = static_cast<HANDLE>(device_handle_);
    if (h) {
        sync_ioctl(h, IOCTL_OFG_SESSION_STOP, nullptr, 0, nullptr, 0);
        CancelIoEx(h, nullptr);
    }
    if (heartbeat_thread_.joinable()) heartbeat_thread_.join();
    if (event_pump_thread_.joinable()) event_pump_thread_.join();
    if (h) {
        CloseHandle(h);
        device_handle_ = nullptr;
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

    if (!sync_ioctl(h, IOCTL_OFG_SUBMIT_VERDICT, &payload, sizeof(payload), nullptr, 0)) {
        return OFG_ERR_ENDPOINT_NOT_FOUND;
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
    if (!sync_ioctl(h, IOCTL_OFG_QUERY_PROC_PATH, &req, sizeof(req), &resp, sizeof(resp), &got) ||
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
    if (!sync_ioctl(h, IOCTL_OFG_GET_STATS, nullptr, 0, out_stats, sizeof(*out_stats), &got) ||
        got < sizeof(*out_stats)) {
        return OFG_ERR_IO;
    }
    return OFG_OK;
}

void Win32KernelTransport::heartbeat_loop() {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    HANDLE h = static_cast<HANDLE>(device_handle_);
    while (!stop_.load()) {
        if (h) sync_ioctl(h, IOCTL_OFG_HEARTBEAT, nullptr, 0, nullptr, 0);
        Sleep(30);
    }
}

void Win32KernelTransport::event_pump_loop() {
    if (cbs_.on_thread_start) cbs_.on_thread_start(user_data_);

    HANDLE h = static_cast<HANDLE>(device_handle_);
    std::vector<uint8_t> batch_buf(64u * 1024u);
    while (!stop_.load() && h) {
        DWORD got = 0;
        if (!sync_ioctl(h, IOCTL_OFG_DEQUEUE_EVENTS, nullptr, 0,
                        batch_buf.data(), static_cast<DWORD>(batch_buf.size()), &got)) {
            if (stop_.load()) break;
            Sleep(10);
            continue;
        }
        if (got < sizeof(OFG_EVENT_BATCH_HDR)) continue;
        const auto* hdr = reinterpret_cast<const OFG_EVENT_BATCH_HDR*>(batch_buf.data());
        size_t off = sizeof(OFG_EVENT_BATCH_HDR);
        for (uint32_t i = 0; i < hdr->event_count && off + sizeof(OFG_EVENT_RECORD) <= got; ++i) {
            const auto* rec = reinterpret_cast<const OFG_EVENT_RECORD*>(batch_buf.data() + off);
            dispatch_event_record(*rec);
            size_t step = rec->record_bytes >= sizeof(OFG_EVENT_RECORD) ? rec->record_bytes : sizeof(OFG_EVENT_RECORD);
            off += step;
        }
    }

    if (cbs_.on_thread_end) cbs_.on_thread_end(user_data_);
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
