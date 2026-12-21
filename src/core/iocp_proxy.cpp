#include "core/iocp_proxy.h"

#ifdef _WIN32

#include "windows/ofg_ioctl.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT
#define SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT _WSAIOW(IOC_VENDOR, 221)
#endif

namespace ofg {

namespace {

constexpr size_t kSlabBytes = 16u * 1024u;
constexpr size_t kUdpBufBytes = 64u * 1024u;
constexpr size_t kAcceptAddrBytes = sizeof(sockaddr_storage) + 16u;
constexpr ULONG_PTR kWakeKey = 0xDEADBEEF00000001ULL;
constexpr ULONG_PTR kTcpListenKey = 0x1001ULL;
constexpr ULONG_PTR kTcpSessionKey = 0x1002ULL;
constexpr ULONG_PTR kUdpClientKey = 0x2001ULL;
constexpr ULONG_PTR kUdpUpstreamKey = 0x2002ULL;

void write_u16_le(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void write_u32_le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

bool parse_ipv4_endpoint(const std::string& host, uint16_t port, sockaddr_in& out) {
    std::memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_port = htons(port);
    return InetPtonA(AF_INET, host.c_str(), &out.sin_addr) == 1;
}

std::string utf16_to_utf8(const uint16_t* src, size_t max_chars) {
    size_t len = 0;
    while (len < max_chars && src[len] != 0) ++len;
    if (len == 0) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, reinterpret_cast<const wchar_t*>(src),
                                     static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, reinterpret_cast<const wchar_t*>(src),
                        static_cast<int>(len), out.data(), needed, nullptr, nullptr);
    return out;
}

bool query_wfp_redirect_context(SOCKET s, RedirectMetadata& out) {
    OFG_REDIRECT_CONTEXT ctx{};
    DWORD returned = 0;
    int rc = WSAIoctl(s, SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
                      nullptr, 0, &ctx, sizeof(ctx), &returned, nullptr, nullptr);
    if (rc != 0 || returned < sizeof(ctx) || ctx.magic != OFG_REDIRECT_CTX_MAGIC) {
        return false;
    }
    out.ip_family = ctx.ip_family;
    out.orig_port = ctx.orig_dst_port;
    std::memcpy(out.orig_ip, ctx.orig_dst_ip, sizeof(out.orig_ip));
    out.pid = ctx.pid;
    out.process_path_utf8 = utf16_to_utf8(ctx.proc_basename, 64);
    return true;
}

// Reusable 16 KiB slab pool so active TCP streams allocate zero heap per chunk.
class SlabPool {
public:
    explicit SlabPool(size_t max_cached = 256, size_t prewarm = 32) : max_cached_(max_cached) {
        free_.reserve(max_cached);
        for (size_t i = 0; i < prewarm && i < max_cached; ++i) {
            free_.push_back(new uint8_t[kSlabBytes]);
        }
    }
    ~SlabPool() {
        std::lock_guard<std::mutex> lk(mu_);
        for (uint8_t* p : free_) delete[] p;
        free_.clear();
    }

    uint8_t* acquire(std::atomic<uint64_t>& hits, std::atomic<uint64_t>& misses) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!free_.empty()) {
                uint8_t* p = free_.back();
                free_.pop_back();
                hits.fetch_add(1, std::memory_order_relaxed);
                return p;
            }
        }
        misses.fetch_add(1, std::memory_order_relaxed);
        return new uint8_t[kSlabBytes];
    }

    void release(uint8_t* p) {
        if (!p) return;
        std::lock_guard<std::mutex> lk(mu_);
        if (free_.size() < max_cached_) {
            free_.push_back(p);
            return;
        }
        delete[] p;
    }

private:
    size_t max_cached_;
    std::mutex mu_;
    std::vector<uint8_t*> free_;
};

enum class OpKind : uint8_t {
    Accept,
    Connect,
    SendHeader,
    RecvClient,
    SendUpstream,
    RecvUpstream,
    SendClient,
    UdpRecvClient,
    UdpRecvUpstream,
};

struct TcpSession;

struct IoOp {
    OVERLAPPED ov{};
    OpKind kind = OpKind::Accept;
    TcpSession* session = nullptr;
    WSABUF wsa{};
    uint32_t offset = 0;
    uint32_t total = 0;
};

struct AcceptSlot {
    IoOp op{};
    SOCKET accept_sock = INVALID_SOCKET;
    alignas(8) uint8_t addr_buf[kAcceptAddrBytes * 2]{};
    std::atomic<bool> in_flight{false};
};

struct UdpSlot {
    IoOp op{};
    sockaddr_in peer{};
    INT peer_len = sizeof(sockaddr_in);
    DWORD flags = 0;
    alignas(8) uint8_t buf[kUdpBufBytes]{};
    std::atomic<bool> in_flight{false};
};

struct TcpSession {
    SOCKET client_sock = INVALID_SOCKET;
    SOCKET upstream_sock = INVALID_SOCKET;

    IoOp connect_op{};
    IoOp header_op{};
    IoOp c2u_op{};
    IoOp u2c_op{};

    uint8_t* c2u_buf = nullptr;
    uint8_t* u2c_buf = nullptr;
    uint8_t header_buf[kOfgWireFixedBytes + kOfgWireMaxPathBytes]{};
    size_t header_len = 0;

    std::atomic<int32_t> pending_ops{0};
    std::atomic<bool> closing{false};
    std::atomic<bool> c2u_eof{false};
    std::atomic<bool> u2c_eof{false};
};

} // namespace

struct IocpProxyEngine::Impl {
    IocpProxyConfig cfg{};
    sockaddr_in upstream_tcp_addr{};
    sockaddr_in upstream_udp_addr{};

    bool wsa_init = false;
    HANDLE iocp = nullptr;
    SOCKET listen_sock = INVALID_SOCKET;
    SOCKET udp_client_sock = INVALID_SOCKET;
    SOCKET udp_upstream_sock = INVALID_SOCKET;

    uint16_t bound_tcp_port = 0;
    uint16_t bound_udp_port = 0;

    LPFN_ACCEPTEX fn_acceptex = nullptr;
    LPFN_CONNECTEX fn_connectex = nullptr;

    std::atomic<bool> running{false};
    std::atomic<bool> stopping{false};

    std::vector<std::unique_ptr<AcceptSlot>> accept_slots;
    std::vector<std::unique_ptr<UdpSlot>> udp_client_slots;
    std::vector<std::unique_ptr<UdpSlot>> udp_upstream_slots;
    std::vector<std::thread> workers;

    SlabPool slab_pool{256};

    std::mutex sessions_mu;
    std::unordered_set<TcpSession*> live_sessions;

    // Last UDP client peer (loopback relay mapping) guarded by small mutex.
    std::mutex udp_mu;
    sockaddr_in last_udp_client{};
    bool has_udp_client = false;

    std::atomic<uint64_t> active_tcp{0};
    std::atomic<uint64_t> total_tcp{0};
    std::atomic<uint64_t> total_tcp_bytes{0};
    std::atomic<uint64_t> total_udp_pkts{0};
    std::atomic<uint64_t> total_udp_bytes{0};
    std::atomic<uint64_t> pool_hits{0};
    std::atomic<uint64_t> pool_misses{0};

    bool load_wsa_extensions(SOCKET s) {
        DWORD bytes = 0;
        GUID guid_accept = WSAID_ACCEPTEX;
        if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
                     &guid_accept, sizeof(guid_accept),
                     &fn_acceptex, sizeof(fn_acceptex),
                     &bytes, nullptr, nullptr) != 0 || !fn_acceptex) {
            return false;
        }
        GUID guid_connect = WSAID_CONNECTEX;
        if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
                     &guid_connect, sizeof(guid_connect),
                     &fn_connectex, sizeof(fn_connectex),
                     &bytes, nullptr, nullptr) != 0 || !fn_connectex) {
            return false;
        }
        return true;
    }

    void close_session_sockets(TcpSession* s) {
        if (s->closing.exchange(true, std::memory_order_acq_rel)) return;
        if (s->client_sock != INVALID_SOCKET) {
            CancelIoEx(reinterpret_cast<HANDLE>(s->client_sock), nullptr);
            closesocket(s->client_sock);
            s->client_sock = INVALID_SOCKET;
        }
        if (s->upstream_sock != INVALID_SOCKET) {
            CancelIoEx(reinterpret_cast<HANDLE>(s->upstream_sock), nullptr);
            closesocket(s->upstream_sock);
            s->upstream_sock = INVALID_SOCKET;
        }
    }

    void release_op_ref(TcpSession* s) {
        if (s->pending_ops.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            {
                std::lock_guard<std::mutex> lk(sessions_mu);
                live_sessions.erase(s);
            }
            if (s->client_sock != INVALID_SOCKET) closesocket(s->client_sock);
            if (s->upstream_sock != INVALID_SOCKET) closesocket(s->upstream_sock);
            slab_pool.release(s->c2u_buf);
            slab_pool.release(s->u2c_buf);
            active_tcp.fetch_sub(1, std::memory_order_relaxed);
            delete s;
        }
    }

    bool post_accept(AcceptSlot* slot) {
        if (stopping.load(std::memory_order_acquire) || listen_sock == INVALID_SOCKET) {
            slot->in_flight.store(false, std::memory_order_release);
            return false;
        }
        SOCKET as = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        if (as == INVALID_SOCKET) {
            slot->in_flight.store(false, std::memory_order_release);
            return false;
        }
        slot->accept_sock = as;
        std::memset(&slot->op.ov, 0, sizeof(OVERLAPPED));
        slot->op.kind = OpKind::Accept;
        slot->op.session = nullptr;
        slot->in_flight.store(true, std::memory_order_release);

        DWORD received = 0;
        BOOL ok = fn_acceptex(listen_sock, as, slot->addr_buf, 0,
                              static_cast<DWORD>(kAcceptAddrBytes),
                              static_cast<DWORD>(kAcceptAddrBytes),
                              &received, &slot->op.ov);
        if (!ok) {
            int err = WSAGetLastError();
            if (err != ERROR_IO_PENDING) {
                closesocket(as);
                slot->accept_sock = INVALID_SOCKET;
                slot->in_flight.store(false, std::memory_order_release);
                return false;
            }
        }
        return true;
    }

    void post_recv_client(TcpSession* s) {
        if (s->closing.load(std::memory_order_acquire)) return;
        std::memset(&s->c2u_op.ov, 0, sizeof(OVERLAPPED));
        s->c2u_op.kind = OpKind::RecvClient;
        s->c2u_op.session = s;
        s->c2u_op.wsa.buf = reinterpret_cast<char*>(s->c2u_buf);
        s->c2u_op.wsa.len = static_cast<ULONG>(kSlabBytes);
        s->pending_ops.fetch_add(1, std::memory_order_acq_rel);
        DWORD flags = 0;
        int rc = WSARecv(s->client_sock, &s->c2u_op.wsa, 1, nullptr, &flags, &s->c2u_op.ov, nullptr);
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            close_session_sockets(s);
            release_op_ref(s);
        }
    }

    void post_send_upstream(TcpSession* s, uint32_t offset, uint32_t total) {
        if (s->closing.load(std::memory_order_acquire)) return;
        std::memset(&s->c2u_op.ov, 0, sizeof(OVERLAPPED));
        s->c2u_op.kind = OpKind::SendUpstream;
        s->c2u_op.session = s;
        s->c2u_op.offset = offset;
        s->c2u_op.total = total;
        s->c2u_op.wsa.buf = reinterpret_cast<char*>(s->c2u_buf + offset);
        s->c2u_op.wsa.len = total - offset;
        s->pending_ops.fetch_add(1, std::memory_order_acq_rel);
        int rc = WSASend(s->upstream_sock, &s->c2u_op.wsa, 1, nullptr, 0, &s->c2u_op.ov, nullptr);
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            close_session_sockets(s);
            release_op_ref(s);
        }
    }

    void post_recv_upstream(TcpSession* s) {
        if (s->closing.load(std::memory_order_acquire)) return;
        std::memset(&s->u2c_op.ov, 0, sizeof(OVERLAPPED));
        s->u2c_op.kind = OpKind::RecvUpstream;
        s->u2c_op.session = s;
        s->u2c_op.wsa.buf = reinterpret_cast<char*>(s->u2c_buf);
        s->u2c_op.wsa.len = static_cast<ULONG>(kSlabBytes);
        s->pending_ops.fetch_add(1, std::memory_order_acq_rel);
        DWORD flags = 0;
        int rc = WSARecv(s->upstream_sock, &s->u2c_op.wsa, 1, nullptr, &flags, &s->u2c_op.ov, nullptr);
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            close_session_sockets(s);
            release_op_ref(s);
        }
    }

    void post_send_client(TcpSession* s, uint32_t offset, uint32_t total) {
        if (s->closing.load(std::memory_order_acquire)) return;
        std::memset(&s->u2c_op.ov, 0, sizeof(OVERLAPPED));
        s->u2c_op.kind = OpKind::SendClient;
        s->u2c_op.session = s;
        s->u2c_op.offset = offset;
        s->u2c_op.total = total;
        s->u2c_op.wsa.buf = reinterpret_cast<char*>(s->u2c_buf + offset);
        s->u2c_op.wsa.len = total - offset;
        s->pending_ops.fetch_add(1, std::memory_order_acq_rel);
        int rc = WSASend(s->client_sock, &s->u2c_op.wsa, 1, nullptr, 0, &s->u2c_op.ov, nullptr);
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            close_session_sockets(s);
            release_op_ref(s);
        }
    }

    void post_send_header(TcpSession* s, uint32_t offset) {
        if (s->closing.load(std::memory_order_acquire)) return;
        std::memset(&s->header_op.ov, 0, sizeof(OVERLAPPED));
        s->header_op.kind = OpKind::SendHeader;
        s->header_op.session = s;
        s->header_op.offset = offset;
        s->header_op.total = static_cast<uint32_t>(s->header_len);
        s->header_op.wsa.buf = reinterpret_cast<char*>(s->header_buf + offset);
        s->header_op.wsa.len = static_cast<ULONG>(s->header_len - offset);
        s->pending_ops.fetch_add(1, std::memory_order_acq_rel);
        int rc = WSASend(s->upstream_sock, &s->header_op.wsa, 1, nullptr, 0, &s->header_op.ov, nullptr);
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            close_session_sockets(s);
            release_op_ref(s);
        }
    }

    void handle_accept(AcceptSlot* slot, bool ok) {
        SOCKET accepted = slot->accept_sock;
        slot->accept_sock = INVALID_SOCKET;
        slot->in_flight.store(false, std::memory_order_release);

        if (!stopping.load(std::memory_order_acquire)) {
            post_accept(slot);
        }

        if (!ok || stopping.load(std::memory_order_acquire) || accepted == INVALID_SOCKET) {
            if (accepted != INVALID_SOCKET) closesocket(accepted);
            return;
        }

        setsockopt(accepted, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                   reinterpret_cast<const char*>(&listen_sock), sizeof(listen_sock));
        int one = 1;
        setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));

        if (!CreateIoCompletionPort(reinterpret_cast<HANDLE>(accepted), iocp, kTcpSessionKey, 0)) {
            closesocket(accepted);
            return;
        }

        SOCKET upstream = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        if (upstream == INVALID_SOCKET) {
            closesocket(accepted);
            return;
        }
        sockaddr_in bind_any{};
        bind_any.sin_family = AF_INET;
        bind_any.sin_addr.s_addr = htonl(INADDR_ANY);
        bind_any.sin_port = 0;
        if (bind(upstream, reinterpret_cast<const sockaddr*>(&bind_any), sizeof(bind_any)) != 0 ||
            !CreateIoCompletionPort(reinterpret_cast<HANDLE>(upstream), iocp, kTcpSessionKey, 0)) {
            closesocket(upstream);
            closesocket(accepted);
            return;
        }

        auto* sess = new TcpSession();
        sess->client_sock = accepted;
        sess->upstream_sock = upstream;
        sess->c2u_buf = slab_pool.acquire(pool_hits, pool_misses);
        sess->u2c_buf = slab_pool.acquire(pool_hits, pool_misses);

        if (cfg.prepend_ofg_header) {
            RedirectMetadata meta{};
            bool got = false;
            if (cfg.metadata_resolver) {
                got = cfg.metadata_resolver(static_cast<uintptr_t>(accepted), meta);
            } else {
                got = query_wfp_redirect_context(accepted, meta);
            }
            if (got) {
                sess->header_len = IocpProxyEngine::encode_ofg_wire_header(meta, sess->header_buf, sizeof(sess->header_buf));
            }
        }

        {
            std::lock_guard<std::mutex> lk(sessions_mu);
            live_sessions.insert(sess);
        }
        active_tcp.fetch_add(1, std::memory_order_relaxed);
        total_tcp.fetch_add(1, std::memory_order_relaxed);

        std::memset(&sess->connect_op.ov, 0, sizeof(OVERLAPPED));
        sess->connect_op.kind = OpKind::Connect;
        sess->connect_op.session = sess;
        sess->pending_ops.store(1, std::memory_order_release);

        DWORD sent = 0;
        BOOL cok = fn_connectex(upstream, reinterpret_cast<const sockaddr*>(&upstream_tcp_addr),
                                sizeof(upstream_tcp_addr), nullptr, 0, &sent, &sess->connect_op.ov);
        if (!cok && WSAGetLastError() != ERROR_IO_PENDING) {
            close_session_sockets(sess);
            release_op_ref(sess);
        }
    }

    void handle_tcp_op(IoOp* op, DWORD bytes, bool ok) {
        TcpSession* s = op->session;
        if (!s) return;

        switch (op->kind) {
        case OpKind::Connect: {
            if (!ok || s->closing.load(std::memory_order_acquire)) {
                close_session_sockets(s);
                break;
            }
            setsockopt(s->upstream_sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);
            int one = 1;
            setsockopt(s->upstream_sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
            if (s->header_len > 0) {
                post_send_header(s, 0);
            } else {
                post_recv_client(s);
                post_recv_upstream(s);
            }
            break;
        }
        case OpKind::SendHeader: {
            if (!ok || bytes == 0 || s->closing.load(std::memory_order_acquire)) {
                close_session_sockets(s);
                break;
            }
            uint32_t next = op->offset + bytes;
            if (next < op->total) {
                post_send_header(s, next);
            } else {
                post_recv_client(s);
                post_recv_upstream(s);
            }
            break;
        }
        case OpKind::RecvClient: {
            if (!ok || bytes == 0) {
                s->c2u_eof.store(true, std::memory_order_release);
                if (!s->closing.load(std::memory_order_acquire) && s->upstream_sock != INVALID_SOCKET) {
                    shutdown(s->upstream_sock, SD_SEND);
                }
                if (s->u2c_eof.load(std::memory_order_acquire) || !ok) {
                    close_session_sockets(s);
                }
                break;
            }
            total_tcp_bytes.fetch_add(bytes, std::memory_order_relaxed);
            post_send_upstream(s, 0, bytes);
            break;
        }
        case OpKind::SendUpstream: {
            if (!ok || bytes == 0) {
                close_session_sockets(s);
                break;
            }
            uint32_t next = op->offset + bytes;
            if (next < op->total) {
                post_send_upstream(s, next, op->total);
            } else {
                post_recv_client(s);
            }
            break;
        }
        case OpKind::RecvUpstream: {
            if (!ok || bytes == 0) {
                s->u2c_eof.store(true, std::memory_order_release);
                if (!s->closing.load(std::memory_order_acquire) && s->client_sock != INVALID_SOCKET) {
                    shutdown(s->client_sock, SD_SEND);
                }
                if (s->c2u_eof.load(std::memory_order_acquire) || !ok) {
                    close_session_sockets(s);
                }
                break;
            }
            total_tcp_bytes.fetch_add(bytes, std::memory_order_relaxed);
            post_send_client(s, 0, bytes);
            break;
        }
        case OpKind::SendClient: {
            if (!ok || bytes == 0) {
                close_session_sockets(s);
                break;
            }
            uint32_t next = op->offset + bytes;
            if (next < op->total) {
                post_send_client(s, next, op->total);
            } else {
                post_recv_upstream(s);
            }
            break;
        }
        default:
            break;
        }

        release_op_ref(s);
    }

    bool post_udp_recv(SOCKET s, UdpSlot* slot, OpKind kind) {
        if (stopping.load(std::memory_order_acquire) || s == INVALID_SOCKET) {
            slot->in_flight.store(false, std::memory_order_release);
            return false;
        }
        std::memset(&slot->op.ov, 0, sizeof(OVERLAPPED));
        slot->op.kind = kind;
        slot->op.session = nullptr;
        slot->op.wsa.buf = reinterpret_cast<char*>(slot->buf);
        slot->op.wsa.len = static_cast<ULONG>(kUdpBufBytes);
        slot->peer_len = sizeof(sockaddr_in);
        slot->flags = 0;
        slot->in_flight.store(true, std::memory_order_release);
        int rc = WSARecvFrom(s, &slot->op.wsa, 1, nullptr, &slot->flags,
                             reinterpret_cast<sockaddr*>(&slot->peer), &slot->peer_len,
                             &slot->op.ov, nullptr);
        if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            slot->in_flight.store(false, std::memory_order_release);
            return false;
        }
        return true;
    }

    void handle_udp_op(UdpSlot* slot, DWORD bytes, bool ok) {
        slot->in_flight.store(false, std::memory_order_release);
        if (ok && bytes > 0 && !stopping.load(std::memory_order_acquire)) {
            total_udp_pkts.fetch_add(1, std::memory_order_relaxed);
            total_udp_bytes.fetch_add(bytes, std::memory_order_relaxed);
            if (slot->op.kind == OpKind::UdpRecvClient) {
                {
                    std::lock_guard<std::mutex> lk(udp_mu);
                    last_udp_client = slot->peer;
                    has_udp_client = true;
                }
                sendto(udp_upstream_sock, reinterpret_cast<const char*>(slot->buf),
                       static_cast<int>(bytes), 0,
                       reinterpret_cast<const sockaddr*>(&upstream_udp_addr),
                       sizeof(upstream_udp_addr));
            } else if (slot->op.kind == OpKind::UdpRecvUpstream) {
                sockaddr_in dst{};
                bool have = false;
                {
                    std::lock_guard<std::mutex> lk(udp_mu);
                    if (has_udp_client) {
                        dst = last_udp_client;
                        have = true;
                    }
                }
                if (have) {
                    sendto(udp_client_sock, reinterpret_cast<const char*>(slot->buf),
                           static_cast<int>(bytes), 0,
                           reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
                }
            }
        }
        if (!stopping.load(std::memory_order_acquire)) {
            SOCKET s = (slot->op.kind == OpKind::UdpRecvClient) ? udp_client_sock : udp_upstream_sock;
            post_udp_recv(s, slot, slot->op.kind);
        }
    }

    void worker_loop() {
        std::array<OVERLAPPED_ENTRY, 32> entries{};
        while (true) {
            ULONG count = 0;
            BOOL ok = GetQueuedCompletionStatusEx(
                iocp, entries.data(), static_cast<ULONG>(entries.size()), &count, 50, FALSE);
            if (!ok) {
                DWORD err = GetLastError();
                if (err == WAIT_TIMEOUT) {
                    if (stopping.load(std::memory_order_acquire) &&
                        active_tcp.load(std::memory_order_acquire) == 0) {
                        bool any_accept = false;
                        for (auto& a : accept_slots) if (a->in_flight.load()) any_accept = true;
                        for (auto& u : udp_client_slots) if (u->in_flight.load()) any_accept = true;
                        for (auto& u : udp_upstream_slots) if (u->in_flight.load()) any_accept = true;
                        if (!any_accept) break;
                    }
                    continue;
                }
                break;
            }
            for (ULONG i = 0; i < count; ++i) {
                const auto& e = entries[i];
                if (e.lpCompletionKey == kWakeKey) {
                    if (stopping.load(std::memory_order_acquire) &&
                        active_tcp.load(std::memory_order_acquire) == 0) {
                        bool any_flight = false;
                        for (auto& a : accept_slots) if (a->in_flight.load()) any_flight = true;
                        for (auto& u : udp_client_slots) if (u->in_flight.load()) any_flight = true;
                        for (auto& u : udp_upstream_slots) if (u->in_flight.load()) any_flight = true;
                        if (!any_flight) return;
                    }
                    continue;
                }
                if (!e.lpOverlapped) continue;
                bool io_ok = (static_cast<LONG>(e.Internal) >= 0);
                auto* op = reinterpret_cast<IoOp*>(e.lpOverlapped);
                if (e.lpCompletionKey == kTcpListenKey) {
                    handle_accept(reinterpret_cast<AcceptSlot*>(op), io_ok);
                } else if (e.lpCompletionKey == kTcpSessionKey) {
                    handle_tcp_op(op, e.dwNumberOfBytesTransferred, io_ok);
                } else if (e.lpCompletionKey == kUdpClientKey || e.lpCompletionKey == kUdpUpstreamKey) {
                    handle_udp_op(reinterpret_cast<UdpSlot*>(op), e.dwNumberOfBytesTransferred, io_ok);
                }
            }
        }
    }
};

IocpProxyEngine::IocpProxyEngine() : impl_(std::make_unique<Impl>()) {}
IocpProxyEngine::~IocpProxyEngine() { stop(); }

size_t IocpProxyEngine::encode_ofg_wire_header(const RedirectMetadata& meta, uint8_t* out_buf, size_t cap) {
    if (!out_buf) return 0;
    size_t path_len = std::min<size_t>(meta.process_path_utf8.size(), kOfgWireMaxPathBytes);
    size_t total = kOfgWireFixedBytes + path_len;
    if (cap < total) return 0;

    write_u32_le(out_buf + 0, kOfgWireMagic);
    write_u16_le(out_buf + 4, kOfgWireVersion);
    write_u16_le(out_buf + 6, meta.ip_family);
    write_u16_le(out_buf + 8, meta.orig_port);
    write_u16_le(out_buf + 10, static_cast<uint16_t>(path_len));
    write_u32_le(out_buf + 12, meta.pid);
    std::memcpy(out_buf + 16, meta.orig_ip, 16);
    if (path_len > 0) {
        std::memcpy(out_buf + 32, meta.process_path_utf8.data(), path_len);
    }
    return total;
}

bool IocpProxyEngine::start(const IocpProxyConfig& cfg, std::string* err_out) {
    stop();
    impl_->cfg = cfg;
    impl_->cfg.worker_threads = std::clamp<uint32_t>(cfg.worker_threads == 0 ? 1u : cfg.worker_threads, 1u, 4u);
    impl_->cfg.accept_pool_size = std::clamp<uint32_t>(cfg.accept_pool_size == 0 ? 16u : cfg.accept_pool_size, 4u, 64u);

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        if (err_out) *err_out = "WSAStartup failed";
        return false;
    }
    impl_->wsa_init = true;

    if (!parse_ipv4_endpoint(cfg.upstream_host, cfg.upstream_tcp_port, impl_->upstream_tcp_addr)) {
        if (err_out) *err_out = "invalid upstream_host";
        stop();
        return false;
    }

    impl_->iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, impl_->cfg.worker_threads);
    if (!impl_->iocp) {
        if (err_out) *err_out = "CreateIoCompletionPort failed";
        stop();
        return false;
    }

    impl_->listen_sock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (impl_->listen_sock == INVALID_SOCKET) {
        if (err_out) *err_out = "listen WSASocket failed";
        stop();
        return false;
    }
    int one = 1;
    setsockopt(impl_->listen_sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));

    sockaddr_in bind_addr{};
    if (!parse_ipv4_endpoint(cfg.listen_host, cfg.tcp_listen_port, bind_addr) ||
        bind(impl_->listen_sock, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0 ||
        listen(impl_->listen_sock, SOMAXCONN) != 0) {
        if (err_out) *err_out = "TCP bind/listen failed";
        stop();
        return false;
    }
    sockaddr_in actual{};
    int actual_len = sizeof(actual);
    if (getsockname(impl_->listen_sock, reinterpret_cast<sockaddr*>(&actual), &actual_len) == 0) {
        impl_->bound_tcp_port = ntohs(actual.sin_port);
    }

    if (!impl_->load_wsa_extensions(impl_->listen_sock) ||
        !CreateIoCompletionPort(reinterpret_cast<HANDLE>(impl_->listen_sock), impl_->iocp, kTcpListenKey, 0)) {
        if (err_out) *err_out = "IOCP listen association failed";
        stop();
        return false;
    }

    impl_->stopping.store(false, std::memory_order_release);
    impl_->accept_slots.clear();
    impl_->accept_slots.reserve(impl_->cfg.accept_pool_size);
    for (uint32_t i = 0; i < impl_->cfg.accept_pool_size; ++i) {
        auto slot = std::make_unique<AcceptSlot>();
        if (!impl_->post_accept(slot.get())) {
            if (err_out) *err_out = "initial AcceptEx failed";
            stop();
            return false;
        }
        impl_->accept_slots.push_back(std::move(slot));
    }

    if (cfg.enable_udp && cfg.upstream_udp_port != 0) {
        if (!parse_ipv4_endpoint(cfg.upstream_host, cfg.upstream_udp_port, impl_->upstream_udp_addr)) {
            if (err_out) *err_out = "invalid UDP upstream";
            stop();
            return false;
        }
        impl_->udp_client_sock = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        impl_->udp_upstream_sock = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        sockaddr_in ubind{};
        sockaddr_in uany{};
        uany.sin_family = AF_INET;
        uany.sin_addr.s_addr = htonl(INADDR_ANY);
        uany.sin_port = 0;
        if (impl_->udp_client_sock == INVALID_SOCKET || impl_->udp_upstream_sock == INVALID_SOCKET ||
            !parse_ipv4_endpoint(cfg.listen_host, cfg.udp_listen_port, ubind) ||
            bind(impl_->udp_client_sock, reinterpret_cast<const sockaddr*>(&ubind), sizeof(ubind)) != 0 ||
            bind(impl_->udp_upstream_sock, reinterpret_cast<const sockaddr*>(&uany), sizeof(uany)) != 0 ||
            !CreateIoCompletionPort(reinterpret_cast<HANDLE>(impl_->udp_client_sock), impl_->iocp, kUdpClientKey, 0) ||
            !CreateIoCompletionPort(reinterpret_cast<HANDLE>(impl_->udp_upstream_sock), impl_->iocp, kUdpUpstreamKey, 0)) {
            if (err_out) *err_out = "UDP IOCP setup failed";
            stop();
            return false;
        }
        sockaddr_in uactual{};
        int ulen = sizeof(uactual);
        if (getsockname(impl_->udp_client_sock, reinterpret_cast<sockaddr*>(&uactual), &ulen) == 0) {
            impl_->bound_udp_port = ntohs(uactual.sin_port);
        }
        for (int i = 0; i < 4; ++i) {
            auto cs = std::make_unique<UdpSlot>();
            impl_->post_udp_recv(impl_->udp_client_sock, cs.get(), OpKind::UdpRecvClient);
            impl_->udp_client_slots.push_back(std::move(cs));

            auto us = std::make_unique<UdpSlot>();
            impl_->post_udp_recv(impl_->udp_upstream_sock, us.get(), OpKind::UdpRecvUpstream);
            impl_->udp_upstream_slots.push_back(std::move(us));
        }
    }

    impl_->running.store(true, std::memory_order_release);
    impl_->workers.reserve(impl_->cfg.worker_threads);
    for (uint32_t i = 0; i < impl_->cfg.worker_threads; ++i) {
        impl_->workers.emplace_back([this]() { impl_->worker_loop(); });
    }
    return true;
}

void IocpProxyEngine::stop() {
    if (!impl_) return;
    impl_->stopping.store(true, std::memory_order_release);

    if (impl_->listen_sock != INVALID_SOCKET) {
        CancelIoEx(reinterpret_cast<HANDLE>(impl_->listen_sock), nullptr);
        closesocket(impl_->listen_sock);
        impl_->listen_sock = INVALID_SOCKET;
    }
    if (impl_->udp_client_sock != INVALID_SOCKET) {
        CancelIoEx(reinterpret_cast<HANDLE>(impl_->udp_client_sock), nullptr);
        closesocket(impl_->udp_client_sock);
        impl_->udp_client_sock = INVALID_SOCKET;
    }
    if (impl_->udp_upstream_sock != INVALID_SOCKET) {
        CancelIoEx(reinterpret_cast<HANDLE>(impl_->udp_upstream_sock), nullptr);
        closesocket(impl_->udp_upstream_sock);
        impl_->udp_upstream_sock = INVALID_SOCKET;
    }
    {
        std::lock_guard<std::mutex> lk(impl_->sessions_mu);
        for (TcpSession* s : impl_->live_sessions) {
            impl_->close_session_sockets(s);
        }
    }
    if (impl_->iocp) {
        for (size_t i = 0; i < impl_->workers.size(); ++i) {
            PostQueuedCompletionStatus(impl_->iocp, 0, kWakeKey, nullptr);
        }
    }
    for (auto& t : impl_->workers) {
        if (t.joinable()) t.join();
    }
    impl_->workers.clear();
    impl_->accept_slots.clear();
    impl_->udp_client_slots.clear();
    impl_->udp_upstream_slots.clear();

    if (impl_->iocp) {
        CloseHandle(impl_->iocp);
        impl_->iocp = nullptr;
    }
    if (impl_->wsa_init) {
        WSACleanup();
        impl_->wsa_init = false;
    }
    impl_->bound_tcp_port = 0;
    impl_->bound_udp_port = 0;
    impl_->running.store(false, std::memory_order_release);
}

bool IocpProxyEngine::is_running() const { return impl_ && impl_->running.load(std::memory_order_acquire); }
uint16_t IocpProxyEngine::bound_tcp_port() const { return impl_ ? impl_->bound_tcp_port : 0; }
uint16_t IocpProxyEngine::bound_udp_port() const { return impl_ ? impl_->bound_udp_port : 0; }

IocpProxyStats IocpProxyEngine::stats() const {
    IocpProxyStats s{};
    if (!impl_) return s;
    s.worker_threads = static_cast<uint32_t>(impl_->workers.size());
    s.active_tcp_sessions = impl_->active_tcp.load(std::memory_order_relaxed);
    s.total_tcp_sessions = impl_->total_tcp.load(std::memory_order_relaxed);
    s.total_tcp_bytes = impl_->total_tcp_bytes.load(std::memory_order_relaxed);
    s.total_udp_packets = impl_->total_udp_pkts.load(std::memory_order_relaxed);
    s.total_udp_bytes = impl_->total_udp_bytes.load(std::memory_order_relaxed);
    s.pool_alloc_hits = impl_->pool_hits.load(std::memory_order_relaxed);
    s.pool_alloc_misses = impl_->pool_misses.load(std::memory_order_relaxed);
    return s;
}

} // namespace ofg

#else

namespace ofg {
struct IocpProxyEngine::Impl {};
IocpProxyEngine::IocpProxyEngine() = default;
IocpProxyEngine::~IocpProxyEngine() = default;
bool IocpProxyEngine::start(const IocpProxyConfig&, std::string* err_out) {
    if (err_out) *err_out = "IOCP proxy is Windows-only";
    return false;
}
void IocpProxyEngine::stop() {}
bool IocpProxyEngine::is_running() const { return false; }
uint16_t IocpProxyEngine::bound_tcp_port() const { return 0; }
uint16_t IocpProxyEngine::bound_udp_port() const { return 0; }
IocpProxyStats IocpProxyEngine::stats() const { return {}; }
size_t IocpProxyEngine::encode_ofg_wire_header(const RedirectMetadata&, uint8_t*, size_t) { return 0; }
} // namespace ofg

#endif
