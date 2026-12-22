/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * OpenFlowGate user/kernel IOCTL ABI shared by ofg_wfp.sys and userland.
 * Every struct in this file is part of the wire ABI; sizes are pinned by
 * static assertions at the end of the file.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OFG_DEVICE_NAME_W            L"\\Device\\OpenFlowGate"
#define OFG_DOS_DEVICE_NAME_W        L"\\DosDevices\\OpenFlowGate"
#define OFG_WIN32_DEVICE_PATH_W      L"\\\\.\\OpenFlowGate"
#define OFG_POOL_TAG                 0x4F664F67U /* 'gOfO' */
#define OFG_REDIRECT_CTX_MAGIC       0x5247464FU /* 'OFGR' */
#define OFG_SUBLAYER_WEIGHT          0x7800U

#define OFG_HEARTBEAT_MIN_MS         50U
#define OFG_HEARTBEAT_DEFAULT_MS     1000U
#define OFG_HEARTBEAT_MAX_MS         5000U
#define OFG_VERDICT_TIMEOUT_DEFAULT_MS 50U
#define OFG_POOL_CAP_PROC_BYTES      (2U * 1024U * 1024U)
#define OFG_POOL_CAP_FLOW_BYTES      (6U * 1024U * 1024U)
#define OFG_POOL_CAP_PEND_BYTES      (8U * 1024U * 1024U)
#define OFG_POOL_CAP_TOTAL_BYTES     (16U * 1024U * 1024U)

#ifndef CTL_CODE
#  define OFG_CTL_CODE(t, f, m, a)   (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))
#  define OFG_DEV_NETWORK            0x00000012U
#  define OFG_METHOD_BUFFERED        0U
#  define OFG_METHOD_IN_DIRECT       1U
#  define OFG_METHOD_OUT_DIRECT      2U
#  define OFG_FILE_ANY_ACCESS        0U
#else
#  define OFG_CTL_CODE(t, f, m, a)   CTL_CODE((t), (f), (m), (a))
#  define OFG_DEV_NETWORK            FILE_DEVICE_NETWORK
#  define OFG_METHOD_BUFFERED        METHOD_BUFFERED
#  define OFG_METHOD_IN_DIRECT       METHOD_IN_DIRECT
#  define OFG_METHOD_OUT_DIRECT      METHOD_OUT_DIRECT
#  define OFG_FILE_ANY_ACCESS        FILE_ANY_ACCESS
#endif

#define IOCTL_OFG_GET_VERSION        OFG_CTL_CODE(OFG_DEV_NETWORK, 0x801U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_SESSION_START      OFG_CTL_CODE(OFG_DEV_NETWORK, 0x802U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_SESSION_STOP       OFG_CTL_CODE(OFG_DEV_NETWORK, 0x803U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_HEARTBEAT          OFG_CTL_CODE(OFG_DEV_NETWORK, 0x804U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_SET_RULESET        OFG_CTL_CODE(OFG_DEV_NETWORK, 0x805U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_SEED_PROCESSES     OFG_CTL_CODE(OFG_DEV_NETWORK, 0x806U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_QUERY_PROC_PATH    OFG_CTL_CODE(OFG_DEV_NETWORK, 0x807U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_GET_STATS          OFG_CTL_CODE(OFG_DEV_NETWORK, 0x808U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_DEQUEUE_EVENTS     OFG_CTL_CODE(OFG_DEV_NETWORK, 0x810U, OFG_METHOD_OUT_DIRECT, OFG_FILE_ANY_ACCESS)
#define IOCTL_OFG_SUBMIT_VERDICT     OFG_CTL_CODE(OFG_DEV_NETWORK, 0x811U, OFG_METHOD_BUFFERED,   OFG_FILE_ANY_ACCESS)
/* Function codes 0x812 and 0x813 (former UDP injection IOCTLs) are retired and must not be reused. */

/* OFG_SESSION_CONFIG.mode_flags */
#define OFG_MODE_FLAG_FAST_REDIRECT    (1U << 0)
#define OFG_MODE_FLAG_SYNC_VERDICT     (1U << 1)
#define OFG_MODE_FLAG_UDP_DATAGRAM     (1U << 2)
/* Required to start a session with target_user_sid_len == 0 (intercept every user).
 * Without it the driver fails closed with STATUS_ACCESS_DENIED. */
#define OFG_MODE_FLAG_ALLOW_ALL_USERS  (1U << 3)

typedef enum _OFG_SESSION_STATE {
    OFG_STATE_STANDBY   = 0,
    OFG_STATE_ACTIVE    = 1,
    OFG_STATE_FAIL_OPEN = 2
} OFG_SESSION_STATE;

typedef enum _OFG_EVENT_TYPE {
    OFG_EV_TCP_CONNECT_REQ   = 1,
    OFG_EV_TCP_CONNECTED     = 2,
    OFG_EV_TCP_CLOSED        = 3,
    OFG_EV_UDP_CREATED       = 4,
    OFG_EV_UDP_CLOSED        = 5,
    OFG_EV_UDP_DATAGRAM_SEND = 6,
    OFG_EV_UDP_DATAGRAM_RECV = 7
} OFG_EVENT_TYPE;

#pragma pack(push, 8)

#define OFG_MAX_USER_SID_BYTES       68U

typedef enum _OFG_KERNEL_RULE_ACTION {
    OFG_KRULE_PERMIT        = 0,
    OFG_KRULE_BLOCK         = 1,
    OFG_KRULE_REDIRECT_FAST = 2,
    OFG_KRULE_SYNC_VERDICT  = 3
} OFG_KERNEL_RULE_ACTION;

typedef enum _OFG_KERNEL_MATCH_KIND {
    OFG_KMATCH_ANY         = 0,
    OFG_KMATCH_PID         = 1,
    OFG_KMATCH_BASENAME_CI = 2
} OFG_KERNEL_MATCH_KIND;

typedef struct _OFG_EXEMPT_PID {
    uint32_t pid;
    uint32_t reserved;
    uint64_t create_time_100ns;
} OFG_EXEMPT_PID;

typedef struct _OFG_SESSION_CONFIG {
    uint32_t       abi_version;
    uint32_t       mode_flags;
    uint32_t       target_proxy_pid;
    uint32_t       heartbeat_timeout_ms;
    uint32_t       verdict_timeout_ms;
    uint16_t       local_tcp_v4_port;
    uint16_t       local_tcp_v6_port;
    uint32_t       exempt_pid_count;
    uint32_t       target_user_sid_len; /* >0: restrict to this binary SID; 0: all users, only with OFG_MODE_FLAG_ALLOW_ALL_USERS */
    OFG_EXEMPT_PID exempt_pids[16];
    uint8_t        target_user_sid[OFG_MAX_USER_SID_BYTES];
    uint32_t       reserved_tail;
} OFG_SESSION_CONFIG;

typedef struct _OFG_KERNEL_RULE {
    uint16_t action;          /* OFG_KERNEL_RULE_ACTION */
    uint8_t  protocol;        /* 0=ANY, 6=TCP, 17=UDP */
    uint8_t  match_kind;      /* OFG_KERNEL_MATCH_KIND */
    uint32_t pid;
    uint16_t basename_ci[64]; /* lowercase UTF-16 basename (e.g. L"curl.exe") */
} OFG_KERNEL_RULE;

typedef struct _OFG_RULESET_HEADER {
    uint32_t default_action;  /* OFG_KERNEL_RULE_ACTION */
    uint32_t rule_count;      /* <= 256 */
    uint32_t flags;           /* bit 0: follow_children */
    uint32_t reserved;
} OFG_RULESET_HEADER;

typedef struct _OFG_SEED_PROC_ITEM {
    uint32_t pid;
    uint32_t parent_pid;
    uint64_t create_time_100ns;
    uint16_t basename[64];
} OFG_SEED_PROC_ITEM;

typedef struct _OFG_SEED_PROCS_HEADER {
    uint32_t count;
    uint32_t reserved;
} OFG_SEED_PROCS_HEADER;

/* Fixed 200-byte context attached via FwpsApplyModifiedLayerData0 (zero implicit padding) */
typedef struct _OFG_REDIRECT_CONTEXT {
    uint32_t magic;
    uint32_t version;
    uint64_t endpoint_id;
    uint32_t pid;
    uint16_t ip_family;
    uint16_t orig_dst_port;
    uint8_t  orig_dst_ip[16];
    uint8_t  orig_local_ip[16];
    uint16_t orig_local_port;
    uint16_t match_rule_id;
    uint32_t reserved;
    uint64_t proc_create_time;
    uint16_t proc_basename[64];
} OFG_REDIRECT_CONTEXT;

typedef struct _OFG_EVENT_BATCH_HDR {
    uint32_t event_count;
    uint32_t dropped_events;
    uint64_t kernel_qpc_ticks;
} OFG_EVENT_BATCH_HDR;

typedef struct _OFG_EVENT_RECORD {
    uint16_t event_type;
    uint16_t flags;
    uint32_t record_bytes;
    uint64_t endpoint_id;
    uint64_t classify_id;
    uint32_t pid;
    uint16_t ip_family;
    uint8_t  protocol;
    uint8_t  direction;
    uint8_t  local_addr[28];
    uint8_t  remote_addr[28];
    uint32_t payload_len;
    uint32_t reserved;
} OFG_EVENT_RECORD;

/* IOCTL_OFG_SUBMIT_VERDICT input */
typedef struct _OFG_VERDICT_IOCTL {
    uint64_t classify_id;
    uint32_t action; /* 0=PERMIT, 1=BLOCK, 2=REDIRECT */
    uint32_t target_proxy_pid;
    uint8_t  redirect_addr[28];
    uint32_t reserved;
} OFG_VERDICT_IOCTL;

/* IOCTL_OFG_QUERY_PROC_PATH input / output */
typedef struct _OFG_QUERY_PROC_REQ {
    uint32_t pid;
    uint32_t reserved;
} OFG_QUERY_PROC_REQ;

typedef struct _OFG_QUERY_PROC_RESP {
    uint32_t found;
    uint32_t path_chars;
    uint16_t nt_path[260];
} OFG_QUERY_PROC_RESP;

/* IOCTL_OFG_GET_STATS output. New fields are only ever appended; the driver
 * accepts any output buffer of at least OFG_KERNEL_STATS_V1_SIZE bytes and
 * fills the tail fields only when the caller's buffer is large enough. */
typedef struct _OFG_KERNEL_STATS {
    uint32_t session_state;
    uint32_t active_flows;
    uint32_t pending_classifies;
    uint32_t pool_failopen_count;
    uint64_t pool_proc_bytes;
    uint64_t pool_flow_bytes;
    uint64_t pool_pend_bytes;
    uint64_t total_pool_bytes;
    /* ---- end of V1 (48 bytes) ---- */
    uint32_t wfp_registered;              /* 1 = callouts + filters committed to BFE */
    uint32_t callout_unregister_failures; /* FwpsCalloutUnregisterById0 gave up after retries */
} OFG_KERNEL_STATS;

#define OFG_KERNEL_STATS_V1_SIZE 48U

#pragma pack(pop)

#if defined(__cplusplus)
#  define OFG_ABI_STATIC_ASSERT(expr, msg) static_assert((expr), msg)
#else
#  define OFG_ABI_STATIC_ASSERT(expr, msg) _Static_assert((expr), msg)
#endif

OFG_ABI_STATIC_ASSERT(sizeof(OFG_REDIRECT_CONTEXT) == 200, "OFG_REDIRECT_CONTEXT ABI size");
OFG_ABI_STATIC_ASSERT(sizeof(OFG_VERDICT_IOCTL) == 48, "OFG_VERDICT_IOCTL ABI size");
OFG_ABI_STATIC_ASSERT(sizeof(OFG_QUERY_PROC_REQ) == 8, "OFG_QUERY_PROC_REQ ABI size");
OFG_ABI_STATIC_ASSERT(sizeof(OFG_QUERY_PROC_RESP) == 528, "OFG_QUERY_PROC_RESP ABI size");
OFG_ABI_STATIC_ASSERT(sizeof(OFG_KERNEL_STATS) == 56, "OFG_KERNEL_STATS ABI size");
OFG_ABI_STATIC_ASSERT(offsetof(OFG_KERNEL_STATS, wfp_registered) == OFG_KERNEL_STATS_V1_SIZE, "OFG_KERNEL_STATS V1 prefix must not move");
OFG_ABI_STATIC_ASSERT(sizeof(OFG_SESSION_CONFIG) % 8 == 0, "OFG_SESSION_CONFIG must stay 8-byte aligned");

#ifdef __cplusplus
}
#endif
