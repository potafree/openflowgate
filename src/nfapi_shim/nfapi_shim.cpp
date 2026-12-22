// SPDX-License-Identifier: GPL-3.0-or-later
#include "nfapi_compat/nfapi.h"
#include "openflowgate/ofg_api.h"
#if defined(OFG_NFAPI_TESTING)
#include "nfapi_shim/nfapi_test_hooks.h"
#endif

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace {

std::mutex g_mu;
ofg_handle_t g_handle = nullptr;
NF_EventHandler g_handler{};
NF_IPEventHandler g_ip_handler{};
uint32_t g_worker_threads = 1;
uint32_t g_options_flags = 0;

// Tracks endpoints explicitly disabled during a synchronous tcpConnectRequest callback
thread_local uint64_t tl_active_tcp_endpoint = 0;
thread_local bool tl_tcp_disabled_in_callback = false;

NF_STATUS map_status(ofg_status_t st) {
    switch (st) {
        case OFG_OK: return NF_STATUS_SUCCESS;
        case OFG_ERR_ENDPOINT_NOT_FOUND: return NF_STATUS_INVALID_ENDPOINT_ID;
        case OFG_ERR_NOT_INITIALIZED: return NF_STATUS_NOT_INITIALIZED;
        case OFG_ERR_IO: return NF_STATUS_IO_ERROR;
        default: return NF_STATUS_FAIL;
    }
}

const char* route_service_name(const char* requested) {
    // Route the legacy "netfilter2" driver name to the isolated "ofg_wfp" service so this
    // shim never touches a third-party netfilter2 driver that may be installed on the machine.
    if (!requested || !requested[0] || std::strcmp(requested, "netfilter2") == 0) {
        return "ofg_wfp";
    }
    return requested;
}

ofg_rule_t convert_rule(const NF_RULE& r) {
    ofg_rule_t out{};
    out.protocol = r.protocol;
    out.process_id = r.processId;
    out.direction = r.direction;
    out.ip_family = r.ip_family;
    out.local_port_be = r.localPort;
    out.remote_port_be = r.remotePort;
    std::memcpy(out.local_ip, r.localIpAddress, 16);
    std::memcpy(out.local_mask, r.localIpAddressMask, 16);
    std::memcpy(out.remote_ip, r.remoteIpAddress, 16);
    std::memcpy(out.remote_mask, r.remoteIpAddressMask, 16);
    out.action_flags = r.filteringFlag;
    return out;
}

NF_EventHandler snapshot_handler() {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_handler;
}

void OFG_CC shim_on_thread_start(void*) {
    NF_EventHandler cb = snapshot_handler();
    if (cb.threadStart) cb.threadStart();
}

void OFG_CC shim_on_thread_end(void*) {
    NF_EventHandler cb = snapshot_handler();
    if (cb.threadEnd) cb.threadEnd();
}

void OFG_CC shim_on_tcp_connect_request(void*, const ofg_conn_info_t* info) {
    if (!info) return;
    ofg_handle_t h = nullptr;
    NF_EventHandler cb{};
    {
        std::lock_guard<std::mutex> lk(g_mu);
        h = g_handle;
        cb = g_handler;
    }
    if (!h) return;

    NF_TCP_CONN_INFO nf_info{};
    nf_info.filteringFlag = info->action_flags;
    nf_info.processId = info->process_id;
    nf_info.direction = info->direction;
    nf_info.ip_family = info->ip_family;
    std::memcpy(nf_info.localAddress, info->local_addr, NF_MAX_ADDRESS_LENGTH);
    std::memcpy(nf_info.remoteAddress, info->remote_addr, NF_MAX_ADDRESS_LENGTH);

    uint8_t orig_remote[NF_MAX_ADDRESS_LENGTH];
    std::memcpy(orig_remote, nf_info.remoteAddress, NF_MAX_ADDRESS_LENGTH);

    tl_active_tcp_endpoint = info->endpoint_id;
    tl_tcp_disabled_in_callback = false;
    if (cb.tcpConnectRequest) {
        cb.tcpConnectRequest(info->endpoint_id, &nf_info);
    }
    bool disabled = tl_tcp_disabled_in_callback;
    tl_active_tcp_endpoint = 0;
    tl_tcp_disabled_in_callback = false;

    ofg_verdict_t verdict{};
    if (disabled) {
        verdict.action = OFG_VERDICT_PERMIT;
    } else if ((nf_info.filteringFlag & NF_BLOCK) != 0) {
        verdict.action = OFG_VERDICT_BLOCK;
    } else if (std::memcmp(nf_info.remoteAddress, orig_remote, NF_MAX_ADDRESS_LENGTH) != 0) {
        verdict.action = OFG_VERDICT_REDIRECT;
#if defined(_WIN32)
        verdict.target_proxy_pid = static_cast<uint32_t>(GetCurrentProcessId());
#endif
        std::memcpy(verdict.redirect_addr, nf_info.remoteAddress, NF_MAX_ADDRESS_LENGTH);
    } else {
        verdict.action = OFG_VERDICT_PERMIT;
    }
    ofg_verdict_submit(h, info->classify_id, &verdict);
}

void OFG_CC shim_on_tcp_connected(void*, const ofg_conn_info_t* info) {
    if (!info) return;
    NF_EventHandler cb = snapshot_handler();
    if (!cb.tcpConnected) return;
    NF_TCP_CONN_INFO nf_info{};
    nf_info.filteringFlag = info->action_flags;
    nf_info.processId = info->process_id;
    nf_info.direction = info->direction;
    nf_info.ip_family = info->ip_family;
    std::memcpy(nf_info.localAddress, info->local_addr, NF_MAX_ADDRESS_LENGTH);
    std::memcpy(nf_info.remoteAddress, info->remote_addr, NF_MAX_ADDRESS_LENGTH);
    cb.tcpConnected(info->endpoint_id, &nf_info);
}

void OFG_CC shim_on_tcp_closed(void*, const ofg_conn_info_t* info) {
    if (!info) return;
    NF_EventHandler cb = snapshot_handler();
    if (!cb.tcpClosed) return;
    NF_TCP_CONN_INFO nf_info{};
    nf_info.filteringFlag = info->action_flags;
    nf_info.processId = info->process_id;
    nf_info.direction = info->direction;
    nf_info.ip_family = info->ip_family;
    std::memcpy(nf_info.localAddress, info->local_addr, NF_MAX_ADDRESS_LENGTH);
    std::memcpy(nf_info.remoteAddress, info->remote_addr, NF_MAX_ADDRESS_LENGTH);
    cb.tcpClosed(info->endpoint_id, &nf_info);
}

void OFG_CC shim_on_udp_created(void*, const ofg_conn_info_t* info) {
    if (!info) return;
    NF_EventHandler cb = snapshot_handler();
    if (!cb.udpCreated) return;
    NF_UDP_CONN_INFO nf_info{};
    nf_info.processId = info->process_id;
    nf_info.ip_family = info->ip_family;
    std::memcpy(nf_info.localAddress, info->local_addr, NF_MAX_ADDRESS_LENGTH);
    cb.udpCreated(info->endpoint_id, &nf_info);
}

void OFG_CC shim_on_udp_closed(void*, const ofg_conn_info_t* info) {
    if (!info) return;
    NF_EventHandler cb = snapshot_handler();
    if (!cb.udpClosed) return;
    NF_UDP_CONN_INFO nf_info{};
    nf_info.processId = info->process_id;
    nf_info.ip_family = info->ip_family;
    std::memcpy(nf_info.localAddress, info->local_addr, NF_MAX_ADDRESS_LENGTH);
    cb.udpClosed(info->endpoint_id, &nf_info);
}

void OFG_CC shim_on_udp_send(void*, uint64_t endpoint_id, const uint8_t* remote_addr, size_t, const uint8_t* data, size_t len) {
    NF_EventHandler cb = snapshot_handler();
    if (!cb.udpSend) return;
    NF_UDP_OPTIONS opts{};
    cb.udpSend(endpoint_id, remote_addr, reinterpret_cast<const char*>(data), static_cast<int>(len), &opts);
}

void OFG_CC shim_on_udp_receive(void*, uint64_t endpoint_id, const uint8_t* remote_addr, size_t, const uint8_t* data, size_t len) {
    NF_EventHandler cb = snapshot_handler();
    if (!cb.udpReceive) return;
    NF_UDP_OPTIONS opts{};
    cb.udpReceive(endpoint_id, remote_addr, reinterpret_cast<const char*>(data), static_cast<int>(len), &opts);
}

bool env_mock_enabled() {
#if defined(_WIN32)
    wchar_t buf[16]{};
    DWORD n = GetEnvironmentVariableW(L"OFG_MOCK_DRIVER", buf, 16);
    return n > 0 && buf[0] == L'1';
#else
    return true;
#endif
}

} // namespace

extern "C" {

NF_STATUS NFAPI_CC nf_init(const char* driverName, PNF_EventHandler pHandler) {
    if (!pHandler) return NF_STATUS_FAIL;
    // Close any previous session BEFORE taking g_mu: closing joins the event thread, and that
    // thread takes g_mu inside shim_on_tcp_connect_request.
    ofg_handle_t old = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        old = g_handle;
        g_handle = nullptr;
    }
    if (old) ofg_session_close(old);

    uint32_t workers = 1;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_handler = *pHandler;
        workers = g_worker_threads;
    }

    ofg_session_opts_t opts{};
    opts.abi_version = OFG_ABI_VERSION;
    opts.flags = OFG_SESSION_FLAG_SYNC_VERDICT | OFG_SESSION_FLAG_UDP_DATAGRAM;
    if (env_mock_enabled()) opts.flags |= OFG_SESSION_FLAG_MOCK;
    opts.heartbeat_timeout_ms = 1000;
    opts.verdict_timeout_ms = 50;
    opts.worker_threads = workers;
    opts.service_name = route_service_name(driverName);

    ofg_callbacks_t cbs{};
    cbs.on_thread_start = shim_on_thread_start;
    cbs.on_thread_end = shim_on_thread_end;
    cbs.on_tcp_connect_request = shim_on_tcp_connect_request;
    cbs.on_tcp_connected = shim_on_tcp_connected;
    cbs.on_tcp_closed = shim_on_tcp_closed;
    cbs.on_udp_created = shim_on_udp_created;
    cbs.on_udp_closed = shim_on_udp_closed;
    cbs.on_udp_send = shim_on_udp_send;
    cbs.on_udp_receive = shim_on_udp_receive;

    ofg_handle_t new_handle = nullptr;
    ofg_status_t st = ofg_session_open(&opts, &cbs, nullptr, &new_handle);
    if (st != OFG_OK) return map_status(st);

    ofg_handle_t superseded = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        superseded = g_handle;
        g_handle = new_handle;
    }
    if (superseded) ofg_session_close(superseded);
    return NF_STATUS_SUCCESS;
}

void NFAPI_CC nf_free(void) {
    // Release g_mu before closing so the event thread (which takes g_mu) can finish and be joined.
    ofg_handle_t old = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        old = g_handle;
        g_handle = nullptr;
    }
    if (old) ofg_session_close(old);

    std::lock_guard<std::mutex> lk(g_mu);
    std::memset(&g_handler, 0, sizeof(g_handler));
}

NF_STATUS NFAPI_CC nf_registerDriver(const char* driverName) {
    return map_status(ofg_driver_install(route_service_name(driverName), nullptr));
}

NF_STATUS NFAPI_CC nf_registerDriverEx(const char* driverName, const char* driverPath) {
    return map_status(ofg_driver_install(route_service_name(driverName), driverPath));
}

NF_STATUS NFAPI_CC nf_unRegisterDriver(const char* driverName) {
    return map_status(ofg_driver_uninstall(route_service_name(driverName)));
}

void NFAPI_CC nf_setOptions(uint32_t nThreads, uint32_t flags) {
    std::lock_guard<std::mutex> lk(g_mu);
    g_worker_threads = std::max<uint32_t>(1U, nThreads);
    g_options_flags = flags;
}

void NFAPI_CC nf_adjustProcessPriviledges(void) {
#if defined(_WIN32)
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return;
    }
    TOKEN_PRIVILEGES tp{};
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(token);
#endif
}

NF_STATUS NFAPI_CC nf_addRule(PNF_RULE pRule, int toHead) {
    if (!pRule) return NF_STATUS_FAIL;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    ofg_rule_t r = convert_rule(*pRule);
    return map_status(ofg_rules_append(g_handle, &r, toHead));
}

NF_STATUS NFAPI_CC nf_setRules(PNF_RULE pRules, int count) {
    if (count < 0 || (!pRules && count > 0)) return NF_STATUS_FAIL;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    std::vector<ofg_rule_t> conv;
    conv.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) conv.push_back(convert_rule(pRules[i]));
    return map_status(ofg_rules_replace(g_handle, conv.empty() ? nullptr : conv.data(), conv.size()));
}

NF_STATUS NFAPI_CC nf_deleteRules(void) {
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    return map_status(ofg_rules_clear(g_handle));
}

int NFAPI_CC nf_getProcessNameFromKernel(uint32_t processId, wchar_t* buf, uint32_t len) {
    if (!buf || len == 0) return 0;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return 0;
    std::vector<uint16_t> tmp(len, 0);
    if (ofg_process_query_path_w(g_handle, processId, tmp.data(), len) != OFG_OK) {
        return 0;
    }
    for (uint32_t i = 0; i < len; ++i) {
        buf[i] = static_cast<wchar_t>(tmp[i]);
        if (tmp[i] == 0) break;
    }
    buf[len - 1] = L'\0';
    return 1;
}

int NFAPI_CC nf_getProcessNameW(uint32_t processId, wchar_t* buf, uint32_t len) {
    if (!buf || len == 0) return 0;
#if defined(_WIN32)
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (proc) {
        DWORD sz = len;
        BOOL ok = QueryFullProcessImageNameW(proc, 0, buf, &sz);
        CloseHandle(proc);
        if (ok) return 1;
    }
#endif
    return nf_getProcessNameFromKernel(processId, buf, len);
}

int NFAPI_CC nf_getProcessNameA(uint32_t processId, char* buf, uint32_t len) {
    if (!buf || len == 0) return 0;
    wchar_t wbuf[512]{};
    if (!nf_getProcessNameW(processId, wbuf, 512)) return 0;
#if defined(_WIN32)
    int n = WideCharToMultiByte(CP_ACP, 0, wbuf, -1, buf, static_cast<int>(len), nullptr, nullptr);
    return n > 0 ? 1 : 0;
#else
    buf[0] = '\0';
    return 0;
#endif
}

NF_STATUS NFAPI_CC nf_tcpDisableFiltering(ENDPOINT_ID id) {
    if (tl_active_tcp_endpoint == id) {
        tl_tcp_disabled_in_callback = true;
        return NF_STATUS_SUCCESS;
    }
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    return map_status(ofg_endpoint_disable_filtering(g_handle, id, 6));
}

NF_STATUS NFAPI_CC nf_udpPostSend(ENDPOINT_ID id, const unsigned char* remoteAddress, const char* buf, int len, PNF_UDP_OPTIONS) {
    if (!remoteAddress || len < 0) return NF_STATUS_FAIL;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    return map_status(ofg_udp_inject_send(
        g_handle, id, remoteAddress, NF_MAX_ADDRESS_LENGTH,
        reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(len)));
}

NF_STATUS NFAPI_CC nf_udpPostReceive(ENDPOINT_ID id, const unsigned char* remoteAddress, const char* buf, int len, PNF_UDP_OPTIONS) {
    if (!remoteAddress || len < 0) return NF_STATUS_FAIL;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    return map_status(ofg_udp_inject_recv(
        g_handle, id, remoteAddress, NF_MAX_ADDRESS_LENGTH,
        reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(len)));
}

NF_STATUS NFAPI_CC nf_udpDisableFiltering(ENDPOINT_ID id) {
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    return map_status(ofg_endpoint_disable_filtering(g_handle, id, 17));
}

NF_STATUS NFAPI_CC nf_getUDPConnInfo(ENDPOINT_ID id, PNF_UDP_CONN_INFO pConnInfo) {
    if (!pConnInfo) return NF_STATUS_FAIL;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    ofg_conn_info_t info{};
    ofg_status_t st = ofg_endpoint_get_info(g_handle, id, 17, &info);
    if (st != OFG_OK) return map_status(st);
    pConnInfo->processId = info.process_id;
    pConnInfo->ip_family = info.ip_family;
    std::memcpy(pConnInfo->localAddress, info.local_addr, NF_MAX_ADDRESS_LENGTH);
    return NF_STATUS_SUCCESS;
}

NF_STATUS NFAPI_CC nf_getTCPConnInfo(ENDPOINT_ID id, PNF_TCP_CONN_INFO pConnInfo) {
    if (!pConnInfo) return NF_STATUS_FAIL;
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_handle) return NF_STATUS_NOT_INITIALIZED;
    ofg_conn_info_t info{};
    ofg_status_t st = ofg_endpoint_get_info(g_handle, id, 6, &info);
    if (st != OFG_OK) return map_status(st);
    pConnInfo->filteringFlag = info.action_flags;
    pConnInfo->processId = info.process_id;
    pConnInfo->direction = info.direction;
    pConnInfo->ip_family = info.ip_family;
    std::memcpy(pConnInfo->localAddress, info.local_addr, NF_MAX_ADDRESS_LENGTH);
    std::memcpy(pConnInfo->remoteAddress, info.remote_addr, NF_MAX_ADDRESS_LENGTH);
    return NF_STATUS_SUCCESS;
}

uint32_t NFAPI_CC nf_getDriverType(void) {
    return static_cast<uint32_t>(DT_WFP);
}

NF_STATUS NFAPI_CC nf_tcpPostSend(ENDPOINT_ID, const char*, int) { return NF_STATUS_SUCCESS; }
NF_STATUS NFAPI_CC nf_tcpPostReceive(ENDPOINT_ID, const char*, int) { return NF_STATUS_SUCCESS; }
NF_STATUS NFAPI_CC nf_tcpClose(ENDPOINT_ID) { return NF_STATUS_SUCCESS; }

void NFAPI_CC nf_setIPEventHandler(PNF_IPEventHandler pHandler) {
    std::lock_guard<std::mutex> lk(g_mu);
    if (pHandler) g_ip_handler = *pHandler;
    else std::memset(&g_ip_handler, 0, sizeof(g_ip_handler));
}

NF_STATUS NFAPI_CC nf_ipPostSend(const char*, int, PNF_IP_PACKET_OPTIONS) { return NF_STATUS_SUCCESS; }
NF_STATUS NFAPI_CC nf_ipPostReceive(const char*, int, PNF_IP_PACKET_OPTIONS) { return NF_STATUS_SUCCESS; }

#if defined(OFG_NFAPI_TESTING)
} // extern "C"

// Test-only dispatch bridges. They exist only in the statically linked test build of this file
// (OFG_NFAPI_TESTING) and are never exported from nfapi.dll.
namespace ofg_nfapi_testing {

void dispatch_tcp_connect(const ofg_conn_info_t* info) {
    shim_on_tcp_connect_request(nullptr, info);
}

void dispatch_udp(uint32_t ev_type, const ofg_conn_info_t* info,
                  const uint8_t* remote_addr, const uint8_t* data, size_t len) {
    if (ev_type == 4) shim_on_udp_created(nullptr, info);
    else if (ev_type == 5) shim_on_udp_closed(nullptr, info);
    else if (ev_type == 6 && info) shim_on_udp_send(nullptr, info->endpoint_id, remote_addr, 28, data, len);
    else if (ev_type == 7 && info) shim_on_udp_receive(nullptr, info->endpoint_id, remote_addr, 28, data, len);
}

} // namespace ofg_nfapi_testing

extern "C" {
#endif

} // extern "C"
