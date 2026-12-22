/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include "openflowgate/ofg_version.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ofg_engine_s* ofg_handle_t;

typedef enum ofg_status_e {
    OFG_OK                     = 0,
    OFG_ERR_INVALID_ARG        = -1,
    OFG_ERR_NOT_INITIALIZED    = -2,
    OFG_ERR_DRIVER_UNAVAILABLE = -3,
    OFG_ERR_PERMISSION_DENIED  = -4,
    OFG_ERR_ENDPOINT_NOT_FOUND = -5,
    OFG_ERR_VERSION_MISMATCH   = -6,
    OFG_ERR_IO                 = -7,
    OFG_ERR_NOT_SUPPORTED      = -8
} ofg_status_t;

/* Capability bitmask returned by ofg_get_capabilities. Only features that are
 * implemented against the real kernel session are reported. */
#define OFG_CAP_MATCH_PROC_PATH    (1ULL << 0)
#define OFG_CAP_MATCH_PACKAGE_ID   (1ULL << 1)
#define OFG_CAP_MATCH_UID_GID      (1ULL << 2)
#define OFG_CAP_CHILD_INHERIT      (1ULL << 3)
#define OFG_CAP_TCP_FAST_REDIRECT  (1ULL << 4)
#define OFG_CAP_TCP_SYNC_VERDICT   (1ULL << 5)
#define OFG_CAP_UDP_UNCONNECTED    (1ULL << 6)

#define OFG_DIR_OUTBOUND           1U
#define OFG_DIR_INBOUND            2U
#define OFG_DIR_BOTH               3U

#define OFG_ACTION_PERMIT          0U
#define OFG_ACTION_BLOCK           1U
#define OFG_ACTION_FILTER          2U
#define OFG_ACTION_INDICATE_CONN   16U
#define OFG_ACTION_REDIRECT        1024U

#define OFG_VERDICT_PERMIT         0U
#define OFG_VERDICT_BLOCK          1U
#define OFG_VERDICT_REDIRECT       2U

#define OFG_SESSION_FLAG_MOCK      (1U << 31)
#define OFG_SESSION_FLAG_SYNC_VERDICT (1U << 1)
#define OFG_SESSION_FLAG_FAST_REDIRECT (1U << 0)
#define OFG_SESSION_FLAG_UDP_DATAGRAM  (1U << 2)
/* Intercept every user instead of only the calling user. Off by default (fail closed). */
#define OFG_SESSION_FLAG_ALL_USERS     (1U << 3)

typedef struct ofg_session_opts_s {
    uint32_t abi_version;
    uint32_t flags;
    uint32_t target_proxy_pid;
    uint32_t heartbeat_timeout_ms;
    uint32_t verdict_timeout_ms;
    uint32_t worker_threads;
    uint16_t local_tcp_v4_port;
    uint16_t local_tcp_v6_port;
    const char* service_name;
} ofg_session_opts_t;

typedef struct ofg_rule_s {
    int32_t  protocol;
    uint32_t process_id;
    uint8_t  direction;
    uint8_t  reserved0;
    uint16_t ip_family;
    uint16_t local_port_be;
    uint16_t remote_port_be;
    uint8_t  local_ip[16];
    uint8_t  local_mask[16];
    uint8_t  remote_ip[16];
    uint8_t  remote_mask[16];
    uint32_t action_flags;
    uint32_t reserved1;
} ofg_rule_t;

typedef struct ofg_conn_info_s {
    uint64_t endpoint_id;
    uint64_t classify_id;
    uint32_t process_id;
    uint32_t action_flags;
    uint16_t ip_family;
    uint8_t  protocol;
    uint8_t  direction;
    uint32_t reserved;
    uint8_t  local_addr[28];
    uint8_t  remote_addr[28];
} ofg_conn_info_t;

typedef struct ofg_verdict_s {
    uint32_t action; /* OFG_VERDICT_PERMIT / BLOCK / REDIRECT */
    uint32_t target_proxy_pid;
    uint8_t  redirect_addr[28];
    uint32_t reserved;
} ofg_verdict_t;

typedef struct ofg_callbacks_s {
    void (OFG_CC *on_thread_start)(void* user_data);
    void (OFG_CC *on_thread_end)(void* user_data);
    void (OFG_CC *on_tcp_connect_request)(void* user_data, const ofg_conn_info_t* info);
    void (OFG_CC *on_tcp_connected)(void* user_data, const ofg_conn_info_t* info);
    void (OFG_CC *on_tcp_closed)(void* user_data, const ofg_conn_info_t* info);
    void (OFG_CC *on_udp_created)(void* user_data, const ofg_conn_info_t* info);
    void (OFG_CC *on_udp_closed)(void* user_data, const ofg_conn_info_t* info);
    void (OFG_CC *on_udp_send)(void* user_data, uint64_t endpoint_id, const uint8_t* remote_addr, size_t addr_len, const uint8_t* data, size_t len);
    void (OFG_CC *on_udp_receive)(void* user_data, uint64_t endpoint_id, const uint8_t* remote_addr, size_t addr_len, const uint8_t* data, size_t len);
} ofg_callbacks_t;

OFG_API ofg_status_t OFG_CC ofg_get_capabilities(uint64_t* out_caps, uint32_t* out_abi_version);
OFG_API ofg_status_t OFG_CC ofg_driver_install(const char* service_name, const char* driver_sys_path);
OFG_API ofg_status_t OFG_CC ofg_driver_uninstall(const char* service_name);

OFG_API ofg_status_t OFG_CC ofg_session_open(const ofg_session_opts_t* opts,
                                             const ofg_callbacks_t* cbs,
                                             void* user_data,
                                             ofg_handle_t* out_h);
OFG_API ofg_status_t OFG_CC ofg_session_close(ofg_handle_t h);

OFG_API ofg_status_t OFG_CC ofg_rules_replace(ofg_handle_t h, const ofg_rule_t* rules, size_t count);
OFG_API ofg_status_t OFG_CC ofg_rules_append(ofg_handle_t h, const ofg_rule_t* rule, int32_t to_head);
OFG_API ofg_status_t OFG_CC ofg_rules_clear(ofg_handle_t h);

OFG_API ofg_status_t OFG_CC ofg_verdict_submit(ofg_handle_t h, uint64_t classify_id, const ofg_verdict_t* verdict);
OFG_API ofg_status_t OFG_CC ofg_endpoint_disable_filtering(ofg_handle_t h, uint64_t endpoint_id, uint8_t protocol);
OFG_API ofg_status_t OFG_CC ofg_endpoint_get_info(ofg_handle_t h, uint64_t endpoint_id, uint8_t protocol, ofg_conn_info_t* out_info);

OFG_API ofg_status_t OFG_CC ofg_udp_inject_send(ofg_handle_t h,
                                                uint64_t endpoint_id,
                                                const uint8_t* remote_sockaddr,
                                                size_t addr_len,
                                                const uint8_t* data,
                                                size_t len);
OFG_API ofg_status_t OFG_CC ofg_udp_inject_recv(ofg_handle_t h,
                                                uint64_t endpoint_id,
                                                const uint8_t* remote_sockaddr,
                                                size_t addr_len,
                                                const uint8_t* data,
                                                size_t len);

OFG_API ofg_status_t OFG_CC ofg_process_query_path_w(ofg_handle_t h,
                                                     uint32_t pid,
                                                     uint16_t* out_utf16_buf,
                                                     uint32_t buf_chars);

#ifdef __cplusplus
}
#endif
