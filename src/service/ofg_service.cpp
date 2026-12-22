// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/iocp_proxy.h"
#include "core/win32_transport.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<bool> g_stop{false};
SERVICE_STATUS_HANDLE g_svc_status_handle = nullptr;
SERVICE_STATUS g_svc_status{};
std::string g_svc_pipe_name = R"(\\.\pipe\openflowgate-v1)";

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        g_stop.store(true);
        return TRUE;
    }
    return FALSE;
}

bool parse_host_port(const std::string& s, std::string& host, uint16_t& port) {
    auto pos = s.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= s.size()) return false;
    host = s.substr(0, pos);
    long p = std::strtol(s.substr(pos + 1).c_str(), nullptr, 10);
    if (p <= 0 || p > 65535) return false;
    port = static_cast<uint16_t>(p);
    return true;
}

bool hex_to_bytes(const std::string& hex, uint8_t* out, size_t expected_len) {
    if (hex.size() != expected_len * 2) return false;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < expected_len; ++i) {
        int hi = val(hex[i * 2]);
        int lo = val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// Minimal dependency-free JSON extractors for single-line NDJSON control commands.
// The control pipe is local and ACL-restricted; these helpers are not a general JSON parser.
std::string json_get_string(const std::string& json, const char* key) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return {};
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return {};
    pos = json.find('"', pos + 1);
    if (pos == std::string::npos) return {};
    ++pos;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') break;
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            if (esc == '"' || esc == '\\' || esc == '/') out.push_back(esc);
            else if (esc == 'n') out.push_back('\n');
            else if (esc == 'r') out.push_back('\r');
            else if (esc == 't') out.push_back('\t');
            else out.push_back(esc);
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool json_get_bool(const std::string& json, const char* key, bool fallback) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return fallback;
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return fallback;
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (json.compare(pos, 4, "true") == 0) return true;
    if (json.compare(pos, 5, "false") == 0) return false;
    return fallback;
}

std::vector<std::string> json_get_string_array(const std::string& json, const char* key) {
    std::vector<std::string> res;
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return res;
    pos = json.find('[', pos + pat.size());
    if (pos == std::string::npos) return res;
    ++pos;
    while (pos < json.size()) {
        while (pos < json.size() && (std::isspace(static_cast<unsigned char>(json[pos])) || json[pos] == ',')) ++pos;
        if (pos >= json.size() || json[pos] == ']') break;
        if (json[pos] != '"') break;
        ++pos;
        std::string item;
        while (pos < json.size()) {
            char c = json[pos++];
            if (c == '"') break;
            if (c == '\\' && pos < json.size()) {
                item.push_back(json[pos++]);
            } else {
                item.push_back(c);
            }
        }
        if (!item.empty()) res.push_back(std::move(item));
    }
    return res;
}

uint64_t query_process_create_time(DWORD pid) {
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return 0;
    FILETIME ct{}, et{}, kt{}, ut{};
    uint64_t out = 0;
    if (GetProcessTimes(hp, &ct, &et, &kt, &ut)) {
        out = (static_cast<uint64_t>(ct.dwHighDateTime) << 32) | ct.dwLowDateTime;
    }
    CloseHandle(hp);
    return out;
}

// Binary user SID of an existing process token. Used only to compare ownership of a
// loopback listener / exempted process with the already-authenticated pipe caller; it is
// never used to establish the caller's identity.
bool query_process_user_sid(DWORD pid, uint8_t out_sid[OFG_MAX_USER_SID_BYTES], uint32_t& out_len) {
    out_len = 0;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return false;
    HANDLE htok = nullptr;
    bool ok = false;
    if (OpenProcessToken(hp, TOKEN_QUERY, &htok)) {
        ok = ofg::query_token_user_sid(htok, out_sid, out_len);
        CloseHandle(htok);
    }
    CloseHandle(hp);
    return ok;
}

// Identity of a pipe client, taken from the kernel-maintained impersonation token.
struct ClientIdentity {
    bool valid = false;
    bool is_admin = false;
    uint8_t sid[OFG_MAX_USER_SID_BYTES]{};
    uint32_t sid_len = 0;
    DWORD pid = 0; // informational only (exemption / liveness), never used for authorization

    bool same_user(const uint8_t* other, uint32_t other_len) const {
        return valid && other_len == sid_len && other_len > 0 && std::memcmp(sid, other, sid_len) == 0;
    }
};

// Must be called after the client has written at least once (ImpersonateNamedPipeClient requirement).
// Fail-closed: any failure yields valid == false.
ClientIdentity identify_pipe_client(HANDLE pipe) {
    ClientIdentity id;
    ULONG pid = 0;
    if (GetNamedPipeClientProcessId(pipe, &pid)) id.pid = pid;

    if (!ImpersonateNamedPipeClient(pipe)) return id;

    HANDLE tok = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) {
        if (ofg::query_token_user_sid(tok, id.sid, id.sid_len)) {
            id.valid = true;
            SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
            PSID admins = nullptr;
            if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                         0, 0, 0, 0, 0, 0, &admins)) {
                BOOL member = FALSE;
                // NULL token: evaluated against the impersonated thread token.
                if (CheckTokenMembership(nullptr, admins, &member)) id.is_admin = (member != FALSE);
                FreeSid(admins);
            }
        }
        CloseHandle(tok);
    }

    if (!RevertToSelf()) {
        // Continuing while impersonating an arbitrary client would be unsafe.
        std::fprintf(stderr, "ofg-service: RevertToSelf failed (%lu); aborting\n", GetLastError());
        std::abort();
    }
    return id;
}

// Collects the owner PIDs of every IPv4 TCP listener bound to `port` on loopback / any address.
bool find_listener_owners(uint16_t port, std::vector<DWORD>& pids) {
    pids.clear();
    std::vector<uint8_t> buf(16 * 1024);
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD size = static_cast<DWORD>(buf.size());
        DWORD rc = GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (rc == ERROR_INSUFFICIENT_BUFFER) {
            buf.resize(size + 4096);
            continue;
        }
        if (rc != NO_ERROR) return false;
        auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            const uint16_t lport = ntohs(static_cast<u_short>(row.dwLocalPort));
            if (lport != port) continue;
            if (row.dwLocalAddr == htonl(INADDR_LOOPBACK) || row.dwLocalAddr == 0) {
                pids.push_back(row.dwOwningPid);
            }
        }
        return true;
    }
    return false;
}

std::vector<OFG_SEED_PROC_ITEM> enumerate_running_processes() {
    std::vector<OFG_SEED_PROC_ITEM> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4) continue;
            OFG_SEED_PROC_ITEM item{};
            item.pid = pe.th32ProcessID;
            item.parent_pid = pe.th32ParentProcessID;
            item.create_time_100ns = query_process_create_time(pe.th32ProcessID);
            size_t len = std::min<size_t>(wcslen(pe.szExeFile), 63);
            for (size_t i = 0; i < len; ++i) {
                item.basename[i] = static_cast<uint16_t>(pe.szExeFile[i]);
            }
            item.basename[len] = 0;
            out.push_back(item);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

void fill_rule_basename_ci(const std::string& raw, uint16_t dst[64]) {
    std::memset(dst, 0, 64 * sizeof(uint16_t));
    size_t slash = raw.find_last_of("\\/");
    std::string base = (slash == std::string::npos) ? raw : raw.substr(slash + 1);
    if (base.empty()) return;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, base.c_str(), static_cast<int>(base.size()), nullptr, 0);
    if (wlen <= 0) return;
    std::wstring ws(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, base.c_str(), static_cast<int>(base.size()), ws.data(), wlen);
    size_t n = std::min<size_t>(ws.size(), 63);
    for (size_t i = 0; i < n; ++i) {
        wchar_t c = ws[i];
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32);
        dst[i] = static_cast<uint16_t>(c);
    }
    dst[n] = 0;
}

const char* kernel_state_name(uint32_t st) {
    switch (st) {
        case OFG_STATE_ACTIVE:    return "ready";
        case OFG_STATE_FAIL_OPEN: return "fail-open";
        case OFG_STATE_STANDBY:   return "standby";
        default:                  return "unknown";
    }
}

struct ControlState {
    std::mutex mu;
    ofg::IocpProxyEngine proxy;
    ofg::Win32KernelTransport transport;
    bool active = false;
    HANDLE watched_client = nullptr;
    std::atomic<uint64_t> udp_events{0};

    // Session owner (binary SID of the pipe client that configured the session).
    uint8_t owner_sid[OFG_MAX_USER_SID_BYTES]{};
    uint32_t owner_sid_len = 0;

    // State needed to rebuild the kernel session after a Fail-Open / driver restart.
    uint32_t saved_default_action = OFG_KRULE_PERMIT;
    uint32_t saved_ruleset_flags = 0;
    std::vector<OFG_KERNEL_RULE> saved_rules;
    std::chrono::steady_clock::time_point last_recovery_attempt{};
    uint64_t recoveries = 0;

    void stop_locked() {
        transport.close();
        proxy.stop();
        active = false;
        owner_sid_len = 0;
        std::memset(owner_sid, 0, sizeof(owner_sid));
        saved_rules.clear();
        if (watched_client) {
            CloseHandle(watched_client);
            watched_client = nullptr;
        }
    }

    bool caller_may_manage(const ClientIdentity& id) const {
        if (!active) return true;
        if (id.is_admin) return true;
        return id.same_user(owner_sid, owner_sid_len);
    }

    // Reopens the kernel session and re-pushes seed + ruleset. Caller holds mu.
    bool recover_locked() {
        ofg_status_t st = transport.reopen();
        if (st != OFG_OK) return false;
        transport.seed_processes(enumerate_running_processes());
        if (transport.set_kernel_ruleset(saved_default_action, saved_ruleset_flags, saved_rules) != OFG_OK) {
            transport.close();
            return false;
        }
        ++recoveries;
        return true;
    }

    // Runs periodically from a dedicated thread: owner liveness and kernel session health.
    void maintenance() {
        std::lock_guard<std::mutex> lk(mu);
        if (!active) return;
        if (watched_client && WaitForSingleObject(watched_client, 0) == WAIT_OBJECT_0) {
            std::fprintf(stderr, "ofg-service: owner process exited; tearing down WFP session\n");
            stop_locked();
            return;
        }
        if (transport.session_lost()) {
            const auto now = std::chrono::steady_clock::now();
            if (now - last_recovery_attempt < std::chrono::milliseconds(500)) return;
            last_recovery_attempt = now;
            std::fprintf(stderr, "ofg-service: kernel session lost (state=%u); attempting recovery\n",
                         transport.last_kernel_state());
            if (!recover_locked()) {
                std::fprintf(stderr, "ofg-service: recovery failed; will retry\n");
            }
        }
    }

    std::string handle_command(const std::string& line, const ClientIdentity& id) {
        std::string cmd = json_get_string(line, "cmd");
        std::lock_guard<std::mutex> lk(mu);

        if (cmd == "status") {
            auto pstats = proxy.stats();
            OFG_KERNEL_STATS kst{};
            bool k_ok = active && (transport.get_stats(&kst) == OFG_OK);
            const char* drv = "standby";
            if (active) drv = k_ok ? kernel_state_name(kst.session_state) : "unavailable";
            char buf[640];
            std::snprintf(buf, sizeof(buf),
                "{\"ok\":true,\"wfpDriver\":\"%s\",\"active\":%s,\"proxyPort\":%u,"
                "\"tcpSessions\":%llu,\"tcpBytes\":%llu,\"udpEvents\":%llu,\"kernelPoolBytes\":%llu,"
                "\"recoveries\":%llu}\n",
                drv,
                active ? "true" : "false",
                static_cast<unsigned>(proxy.bound_tcp_port()),
                static_cast<unsigned long long>(pstats.total_tcp_sessions),
                static_cast<unsigned long long>(pstats.total_tcp_bytes),
                static_cast<unsigned long long>(udp_events.load()),
                static_cast<unsigned long long>(k_ok ? kst.total_pool_bytes : 0),
                static_cast<unsigned long long>(recoveries));
            return buf;
        }

        if (cmd != "stop" && cmd != "configure") {
            return "{\"ok\":false,\"error\":\"unknown-command\"}\n";
        }

        // Fail closed: a caller whose identity could not be established may not change the session.
        if (!id.valid) {
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"identity-unavailable\"}\n";
        }
        if (!caller_may_manage(id)) {
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"not-session-owner\"}\n";
        }

        if (cmd == "stop") {
            stop_locked();
            return "{\"ok\":true,\"wfpDriver\":\"stopped\"}\n";
        }

        // cmd == "configure"
        std::string redir = json_get_string(line, "wfpRedir");
        std::string tok_hex = json_get_string(line, "authTokenHex");
        std::string semantics = json_get_string(line, "semantics");
        bool follow_children = json_get_bool(line, "followChildren", true);
        auto apps = json_get_string_array(line, "apps");

        std::string uhost;
        uint16_t uport = 0;
        if (!parse_host_port(redir, uhost, uport) || uhost != "127.0.0.1") {
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"invalid-wfpredir\"}\n";
        }
        uint8_t tok[32]{};
        if (!hex_to_bytes(tok_hex, tok, 32)) {
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"invalid-auth-token\"}\n";
        }

        // The redirect target must be a loopback listener owned by the caller's own user, so one
        // user cannot steer another user's (or SYSTEM's) redirected traffic to a port they control.
        std::vector<DWORD> listener_pids;
        if (!find_listener_owners(uport, listener_pids) || listener_pids.empty()) {
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"redir-listener-not-found\"}\n";
        }
        for (DWORD lp : listener_pids) {
            uint8_t lsid[OFG_MAX_USER_SID_BYTES]{};
            uint32_t llen = 0;
            if (!query_process_user_sid(lp, lsid, llen) || !id.same_user(lsid, llen)) {
                return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"redir-listener-foreign-owner\"}\n";
            }
        }

        stop_locked();

        // 1. Start the IOCP relay with OFGR v2 authentication.
        ofg::IocpProxyConfig pcfg{};
        pcfg.listen_host = "127.0.0.1";
        pcfg.tcp_listen_port = 0;
        pcfg.upstream_host = "127.0.0.1";
        pcfg.upstream_tcp_port = uport;
        pcfg.worker_threads = 1;
        pcfg.prepend_ofg_header = true;
        pcfg.has_auth_token = true;
        std::memcpy(pcfg.auth_token, tok, 32);

        std::string perr;
        if (!proxy.start(pcfg, &perr)) {
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"iocp-start-failed\"}\n";
        }

        // 2. Kernel session config: restricted to the caller's user SID, never "all users".
        OFG_SESSION_CONFIG scfg{};
        scfg.abi_version = OFG_ABI_VERSION;
        scfg.mode_flags = (1U << 0) | (1U << 2); /* TCP + UDP datagram metadata */
        scfg.target_proxy_pid = GetCurrentProcessId();
        scfg.heartbeat_timeout_ms = ofg::Win32KernelTransport::kDefaultHeartbeatTimeoutMs;
        scfg.verdict_timeout_ms = 50;
        scfg.local_tcp_v4_port = proxy.bound_tcp_port();
        scfg.exempt_pid_count = 0;
        std::memcpy(scfg.target_user_sid, id.sid, id.sid_len);
        scfg.target_user_sid_len = id.sid_len;

        auto add_exempt = [&](DWORD pid) {
            if (pid == 0 || scfg.exempt_pid_count >= 16) return;
            for (uint32_t i = 0; i < scfg.exempt_pid_count; ++i) {
                if (scfg.exempt_pids[i].pid == pid) return;
            }
            scfg.exempt_pids[scfg.exempt_pid_count].pid = pid;
            scfg.exempt_pids[scfg.exempt_pid_count].create_time_100ns = query_process_create_time(pid);
            scfg.exempt_pid_count++;
        };
        add_exempt(GetCurrentProcessId());
        // The relay target process must not be redirected into itself under blacklist semantics.
        for (DWORD lp : listener_pids) add_exempt(lp);

        // The pipe client's PID is used only for exemption and liveness, and only if its token
        // belongs to the authenticated caller (guards against PID reuse after the client exits).
        if (id.pid != 0 && id.pid != GetCurrentProcessId()) {
            uint8_t csid[OFG_MAX_USER_SID_BYTES]{};
            uint32_t clen = 0;
            if (query_process_user_sid(id.pid, csid, clen) && id.same_user(csid, clen)) {
                add_exempt(id.pid);
                watched_client = OpenProcess(SYNCHRONIZE, FALSE, id.pid);
            }
        }

        ofg_callbacks_t cbs{};
        cbs.on_udp_created = [](void* ud, const ofg_conn_info_t*) {
            reinterpret_cast<ControlState*>(ud)->udp_events.fetch_add(1, std::memory_order_relaxed);
        };

        ofg_status_t st = transport.open(scfg, cbs, this);
        if (st != OFG_OK) {
            stop_locked();
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"driver-open-failed\"}\n";
        }

        // 3. Seed currently running processes so already-open apps match immediately.
        auto procs = enumerate_running_processes();
        transport.seed_processes(procs);

        // 4. Push the kernel fast-path ruleset.
        bool is_blacklist = (semantics == "blacklist");
        uint32_t default_action = is_blacklist ? OFG_KRULE_REDIRECT_FAST : OFG_KRULE_PERMIT;
        uint32_t rule_action = is_blacklist ? OFG_KRULE_PERMIT : OFG_KRULE_REDIRECT_FAST;

        std::vector<OFG_KERNEL_RULE> rules;
        rules.reserve(std::min<size_t>(apps.size(), 256));
        for (const auto& app : apps) {
            if (rules.size() >= 256) break;
            OFG_KERNEL_RULE r{};
            r.action = static_cast<uint16_t>(rule_action);
            r.protocol = 0; /* TCP + UDP */
            r.match_kind = OFG_KMATCH_BASENAME_CI;
            fill_rule_basename_ci(app, r.basename_ci);
            if (r.basename_ci[0] != 0) rules.push_back(r);
        }

        const uint32_t rs_flags = follow_children ? 1U : 0U;
        if (transport.set_kernel_ruleset(default_action, rs_flags, rules) != OFG_OK) {
            stop_locked();
            return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"ruleset-failed\"}\n";
        }

        std::memcpy(owner_sid, id.sid, id.sid_len);
        owner_sid_len = id.sid_len;
        saved_default_action = default_action;
        saved_ruleset_flags = rs_flags;
        saved_rules = rules;
        last_recovery_attempt = std::chrono::steady_clock::now();
        active = true;

        char buf[256];
        std::snprintf(buf, sizeof(buf),
            "{\"ok\":true,\"wfpDriver\":\"ready\",\"proxyPort\":%u,\"seededProcs\":%zu,\"ruleCount\":%zu}\n",
            static_cast<unsigned>(proxy.bound_tcp_port()), procs.size(), rules.size());
        return buf;
    }
};

// Reads one newline-terminated request in chunks under a single total deadline.
bool read_request_line(HANDLE pipe, std::string& req, DWORD total_timeout_ms) {
    const ULONGLONG deadline = GetTickCount64() + total_timeout_ms;
    char chunk[4096];
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return false;
    bool ok_line = false;
    while (req.size() < 64 * 1024) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) break;

        OVERLAPPED rov{};
        rov.hEvent = ev;
        ResetEvent(ev);
        DWORD got = 0;
        BOOL rok = ReadFile(pipe, chunk, sizeof(chunk), &got, &rov);
        if (!rok) {
            if (GetLastError() != ERROR_IO_PENDING) break;
            DWORD wait = static_cast<DWORD>(deadline - now);
            if (WaitForSingleObject(ev, wait) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &rov);
                GetOverlappedResult(pipe, &rov, &got, TRUE); // wait for the cancelled I/O to finish
                break;
            }
            if (!GetOverlappedResult(pipe, &rov, &got, FALSE)) break;
        }
        if (got == 0) break;
        for (DWORD i = 0; i < got; ++i) {
            if (chunk[i] == '\n') {
                ok_line = true;
                break;
            }
            req.push_back(chunk[i]);
            if (req.size() >= 64 * 1024) break;
        }
        if (ok_line) break;
    }
    CloseHandle(ev);
    return ok_line || !req.empty();
}

void write_response(HANDLE pipe, const std::string& resp) {
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return;
    OVERLAPPED wov{};
    wov.hEvent = ev;
    DWORD written = 0;
    BOOL wok = WriteFile(pipe, resp.data(), static_cast<DWORD>(resp.size()), &written, &wov);
    if (!wok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ev, 2000) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &wov);
        }
        GetOverlappedResult(pipe, &wov, &written, TRUE);
    }
    CloseHandle(ev);
    FlushFileBuffers(pipe);
}

int run_control_pipe_server(const std::string& pipe_name) {
    std::wstring wpipe(pipe_name.begin(), pipe_name.end());

    // SYSTEM and Administrators: full control. Interactive users: read/write. No remote clients,
    // no other logon types (services, network, batch). Per-command authorization is enforced
    // separately against the session owner.
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)", SDDL_REVISION_1, &sd, nullptr)) {
        std::fprintf(stderr, "ofg-service: SDDL init failed (%lu)\n", GetLastError());
        return 6;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    // A single pipe instance is created once with FILE_FLAG_FIRST_PIPE_INSTANCE and reused for every
    // client (Disconnect + Connect), so there is never a window in which another process could
    // register the pipe name and receive a client's auth token.
    HANDLE pipe = CreateNamedPipeW(
        wpipe.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        64 * 1024,
        64 * 1024,
        1000,
        &sa);
    if (pipe == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr,
                     "ofg-service: cannot create first pipe instance %s (%lu); another process may own the name\n",
                     pipe_name.c_str(), GetLastError());
        LocalFree(sd);
        return 8;
    }

    ControlState state;
    std::atomic<bool> maint_stop{false};
    std::thread maint([&]() {
        while (!maint_stop.load() && !g_stop.load()) {
            state.maintenance();
            for (int i = 0; i < 5 && !maint_stop.load() && !g_stop.load(); ++i) Sleep(50);
        }
    });

    std::printf("ofg-service: control pipe listening on %s\n", pipe_name.c_str());
    std::fflush(stdout);

    HANDLE conn_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    while (!g_stop.load() && conn_ev) {
        OVERLAPPED ov{};
        ov.hEvent = conn_ev;
        ResetEvent(conn_ev);
        BOOL conn = ConnectNamedPipe(pipe, &ov);
        if (!conn) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                while (!g_stop.load()) {
                    if (WaitForSingleObject(conn_ev, 200) == WAIT_OBJECT_0) {
                        DWORD ignored = 0;
                        conn = GetOverlappedResult(pipe, &ov, &ignored, FALSE);
                        break;
                    }
                }
                if (!conn) {
                    CancelIoEx(pipe, &ov);
                    DWORD ignored = 0;
                    GetOverlappedResult(pipe, &ov, &ignored, TRUE);
                }
            } else if (err == ERROR_PIPE_CONNECTED) {
                conn = TRUE;
            } else {
                Sleep(50); // avoid spinning on a persistent error
            }
        }

        if (conn && !g_stop.load()) {
            std::string req;
            if (read_request_line(pipe, req, 3000) && !req.empty()) {
                ClientIdentity id = identify_pipe_client(pipe);
                std::string resp = state.handle_command(req, id);
                write_response(pipe, resp);
            }
        }
        DisconnectNamedPipe(pipe);
    }
    if (conn_ev) CloseHandle(conn_ev);

    maint_stop.store(true);
    if (maint.joinable()) maint.join();
    {
        std::lock_guard<std::mutex> lk(state.mu);
        state.stop_locked();
    }
    CloseHandle(pipe);
    LocalFree(sd);
    std::printf("ofg-service: control pipe stopped cleanly\n");
    return 0;
}

VOID WINAPI scm_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_svc_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_svc_status_handle, &g_svc_status);
        g_stop.store(true);
    }
}

VOID WINAPI scm_service_main(DWORD, LPWSTR*) {
    g_svc_status_handle = RegisterServiceCtrlHandlerW(L"OpenFlowGateSvc", scm_ctrl_handler);
    if (!g_svc_status_handle) return;
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svc_status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_svc_status_handle, &g_svc_status);

    run_control_pipe_server(g_svc_pipe_name);

    g_svc_status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

} // namespace

int main(int argc, char** argv) {
    bool mock_mode = false;
    bool self_check = false;
    bool prepend_ofg_header = false;
    bool scm_service = false;
    bool control_pipe_mode = false;
    std::string control_pipe = R"(\\.\pipe\openflowgate-v1)";
    uint16_t proxy_tcp_port = 0;
    uint16_t proxy_udp_port = 0;
    std::string upstream_host = "127.0.0.1";
    uint16_t upstream_tcp_port = 0;
    uint16_t upstream_udp_port = 0;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--mock") == 0) mock_mode = true;
        else if (std::strcmp(argv[i], "--self-check") == 0) self_check = true;
        else if (std::strcmp(argv[i], "--ofg-header") == 0) prepend_ofg_header = true;
        else if (std::strcmp(argv[i], "--service") == 0) scm_service = true;
        else if (std::strcmp(argv[i], "--control-pipe") == 0) {
            control_pipe_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                control_pipe = argv[++i];
            }
        } else if (std::strcmp(argv[i], "--proxy-tcp") == 0 && i + 1 < argc) {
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
        opts.heartbeat_timeout_ms = 1000;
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

    if (scm_service) {
        g_svc_pipe_name = control_pipe;
        SERVICE_TABLE_ENTRYW table[] = {
            { const_cast<LPWSTR>(L"OpenFlowGateSvc"), scm_service_main },
            { nullptr, nullptr }
        };
        if (!StartServiceCtrlDispatcherW(table)) {
            std::fprintf(stderr, "ofg-service: StartServiceCtrlDispatcherW failed (%lu)\n", GetLastError());
            return 7;
        }
        return 0;
    }

    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    if (control_pipe_mode || (upstream_tcp_port == 0 && !mock_mode)) {
        return run_control_pipe_server(control_pipe);
    }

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
    opts.heartbeat_timeout_ms = 1000;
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
