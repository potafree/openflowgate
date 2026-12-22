#include "core/iocp_proxy.h"
#include "core/win32_transport.h"
#include "openflowgate/ofg_api.h"
#include "windows/ofg_ioctl.h"

#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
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

// Minimal dependency-free JSON extractors for single-line NDJSON control commands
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

// Extract the authoritative binary user SID directly from the connecting pipe client's kernel token
bool query_process_user_sid(DWORD pid, uint8_t out_sid[OFG_MAX_USER_SID_BYTES], uint32_t& out_len) {
    out_len = 0;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return false;
    HANDLE htok = nullptr;
    if (!OpenProcessToken(hp, TOKEN_QUERY, &htok)) {
        CloseHandle(hp);
        return false;
    }
    DWORD needed = 0;
    GetTokenInformation(htok, TokenUser, nullptr, 0, &needed);
    std::vector<uint8_t> buf(needed);
    bool ok = false;
    if (needed > 0 && GetTokenInformation(htok, TokenUser, buf.data(), needed, &needed)) {
        auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
        if (tu->User.Sid && IsValidSid(tu->User.Sid)) {
            DWORD len = GetLengthSid(tu->User.Sid);
            if (len > 0 && len <= OFG_MAX_USER_SID_BYTES) {
                std::memcpy(out_sid, tu->User.Sid, len);
                out_len = len;
                ok = true;
            }
        }
    }
    CloseHandle(htok);
    CloseHandle(hp);
    return ok;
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

struct ControlState {
    std::mutex mu;
    ofg::IocpProxyEngine proxy;
    ofg::Win32KernelTransport transport;
    bool active = false;
    HANDLE watched_client = nullptr;
    std::atomic<uint64_t> udp_events{0};

    void stop_locked() {
        transport.close();
        proxy.stop();
        active = false;
        if (watched_client) {
            CloseHandle(watched_client);
            watched_client = nullptr;
        }
    }

    void check_client_alive() {
        std::lock_guard<std::mutex> lk(mu);
        if (active && watched_client && WaitForSingleObject(watched_client, 0) == WAIT_OBJECT_0) {
            std::fprintf(stderr, "ofg-service: owner process exited; tearing down WFP session\n");
            stop_locked();
        }
    }

    std::string handle_command(const std::string& line, DWORD client_pid) {
        std::string cmd = json_get_string(line, "cmd");
        std::lock_guard<std::mutex> lk(mu);

        if (cmd == "status") {
            auto pstats = proxy.stats();
            OFG_KERNEL_STATS kst{};
            bool k_ok = active && (transport.get_stats(&kst) == OFG_OK);
            char buf[512];
            std::snprintf(buf, sizeof(buf),
                "{\"ok\":true,\"wfpDriver\":\"%s\",\"active\":%s,\"proxyPort\":%u,"
                "\"tcpSessions\":%llu,\"tcpBytes\":%llu,\"udpEvents\":%llu,\"kernelPoolBytes\":%llu}\n",
                (active && k_ok) ? "ready" : "standby",
                active ? "true" : "false",
                static_cast<unsigned>(proxy.bound_tcp_port()),
                static_cast<unsigned long long>(pstats.total_tcp_sessions),
                static_cast<unsigned long long>(pstats.total_tcp_bytes),
                static_cast<unsigned long long>(udp_events.load()),
                static_cast<unsigned long long>(k_ok ? kst.total_pool_bytes : 0));
            return buf;
        }

        if (cmd == "stop") {
            stop_locked();
            return "{\"ok\":true,\"wfpDriver\":\"stopped\"}\n";
        }

        if (cmd == "configure") {
            stop_locked();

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

            // 1. Start ZeroBuf-IOCP relay with OFGR v2 authentication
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

            // 2. Build kernel session config with P0-SEC-02 caller SID isolation & exempt PIDs
            OFG_SESSION_CONFIG scfg{};
            scfg.abi_version = OFG_ABI_VERSION;
            scfg.mode_flags = (1U << 0) | (1U << 2); /* TCP + UDP datagram */
            scfg.target_proxy_pid = GetCurrentProcessId();
            scfg.heartbeat_timeout_ms = 90;
            scfg.verdict_timeout_ms = 50;
            scfg.local_tcp_v4_port = proxy.bound_tcp_port();
            scfg.exempt_pid_count = 0;

            scfg.exempt_pids[scfg.exempt_pid_count].pid = GetCurrentProcessId();
            scfg.exempt_pids[scfg.exempt_pid_count].create_time_100ns = query_process_create_time(GetCurrentProcessId());
            scfg.exempt_pid_count++;

            if (client_pid != 0 && client_pid != GetCurrentProcessId()) {
                scfg.exempt_pids[scfg.exempt_pid_count].pid = client_pid;
                scfg.exempt_pids[scfg.exempt_pid_count].create_time_100ns = query_process_create_time(client_pid);
                scfg.exempt_pid_count++;
                query_process_user_sid(client_pid, scfg.target_user_sid, scfg.target_user_sid_len);
                watched_client = OpenProcess(SYNCHRONIZE, FALSE, client_pid);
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

            // 3. Seed currently running processes so already-open apps match immediately
            auto procs = enumerate_running_processes();
            transport.seed_processes(procs);

            // 4. Push kernel fast-path ruleset (0 userland RTT on TCP connect!)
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

            if (transport.set_kernel_ruleset(default_action, follow_children ? 1U : 0U, rules) != OFG_OK) {
                stop_locked();
                return "{\"ok\":false,\"wfpDriver\":\"unavailable\",\"error\":\"ruleset-failed\"}\n";
            }

            active = true;
            char buf[256];
            std::snprintf(buf, sizeof(buf),
                "{\"ok\":true,\"wfpDriver\":\"ready\",\"proxyPort\":%u,\"seededProcs\":%zu,\"ruleCount\":%zu}\n",
                static_cast<unsigned>(proxy.bound_tcp_port()), procs.size(), rules.size());
            return buf;
        }

        return "{\"ok\":false,\"error\":\"unknown-command\"}\n";
    }
};

int run_control_pipe_server(const std::string& pipe_name) {
    std::wstring wpipe(pipe_name.begin(), pipe_name.end());

    // Local SYSTEM + Administrators full control; Authenticated Users read/write (no remote clients!)
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)", SDDL_REVISION_1, &sd, nullptr)) {
        std::fprintf(stderr, "ofg-service: SDDL init failed (%lu)\n", GetLastError());
        return 6;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    ControlState state;
    std::printf("ofg-service: control pipe listening on %s\n", pipe_name.c_str());
    std::fflush(stdout);

    while (!g_stop.load()) {
        HANDLE pipe = CreateNamedPipeW(
            wpipe.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            4,
            64 * 1024,
            64 * 1024,
            1000,
            &sa);
        if (pipe == INVALID_HANDLE_VALUE) {
            Sleep(100);
            continue;
        }

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL conn = ConnectNamedPipe(pipe, &ov);
        if (!conn) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                while (!g_stop.load()) {
                    DWORD w = WaitForSingleObject(ov.hEvent, 200);
                    if (w == WAIT_OBJECT_0) {
                        conn = TRUE;
                        break;
                    }
                    state.check_client_alive();
                }
                if (!conn) {
                    CancelIoEx(pipe, &ov);
                }
            } else if (err == ERROR_PIPE_CONNECTED) {
                conn = TRUE;
            }
        }
        CloseHandle(ov.hEvent);

        if (conn && !g_stop.load()) {
            ULONG client_pid = 0;
            GetNamedPipeClientProcessId(pipe, &client_pid);

            std::string req;
            char ch = 0;
            DWORD got = 0;
            while (req.size() < 64 * 1024) {
                OVERLAPPED rov{};
                rov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                BOOL rok = ReadFile(pipe, &ch, 1, &got, &rov);
                if (!rok && GetLastError() == ERROR_IO_PENDING) {
                    if (WaitForSingleObject(rov.hEvent, 3000) == WAIT_OBJECT_0) {
                        rok = GetOverlappedResult(pipe, &rov, &got, FALSE);
                    } else {
                        CancelIoEx(pipe, &rov);
                        rok = FALSE;
                    }
                }
                CloseHandle(rov.hEvent);
                if (!rok || got == 0) break;
                if (ch == '\n') break;
                req.push_back(ch);
            }

            if (!req.empty()) {
                std::string resp = state.handle_command(req, client_pid);
                OVERLAPPED wov{};
                wov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                DWORD written = 0;
                BOOL wok = WriteFile(pipe, resp.data(), static_cast<DWORD>(resp.size()), &written, &wov);
                if (!wok && GetLastError() == ERROR_IO_PENDING) {
                    WaitForSingleObject(wov.hEvent, 2000);
                }
                CloseHandle(wov.hEvent);
                FlushFileBuffers(pipe);
            }
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }

    {
        std::lock_guard<std::mutex> lk(state.mu);
        state.stop_locked();
    }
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
