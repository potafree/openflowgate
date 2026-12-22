#pragma once

/*
 * Clean-room internal header for ofg_wfp.sys (C17 non-PnP KMDF WFP Callout Driver).
 * Strict HVCI rules:
 *   - ZERO ExAllocatePool / ExAllocatePoolWithTag (ExAllocatePool2 NX pool only)
 *   - Hard 16 MiB total NonPagedPool NX budget across 3 buckets
 *   - All classifyFn / WDFTIMER paths are DISPATCH_LEVEL safe
 */

#include "openflowgate/ofg_version.h"
#include "windows/ofg_ioctl.h"

#ifdef _KERNEL_MODE
#define POOL_NX_OPTIN 0
#include <ntifs.h>
#include <wdf.h>
#include <ntstrsafe.h>
#include <fwpsk.h>
#include <fwpmk.h>

#define OFG_MAX_RULES          256
#define OFG_PROC_HASH_BUCKETS  256
#define OFG_MAX_PENDING        256
#define OFG_EVENT_QUEUE_CAP    512

typedef enum _OFG_POOL_BUCKET {
    OFG_BUCKET_PROC = 0,
    OFG_BUCKET_FLOW = 1,
    OFG_BUCKET_PEND = 2
} OFG_POOL_BUCKET;

typedef struct _OFG_ALLOC_HDR {
    SIZE_T          payload_bytes;
    OFG_POOL_BUCKET bucket;
    ULONG           magic;
} OFG_ALLOC_HDR;

typedef struct _OFG_PROC_ENTRY {
    LIST_ENTRY list_entry;
    uint32_t   pid;
    uint32_t   parent_pid;
    uint64_t   create_time_100ns;
    uint32_t   inherited_rule_id;
    uint32_t   alive;
    uint16_t   basename[64];
    uint16_t   nt_path[260];
} OFG_PROC_ENTRY;

typedef struct _OFG_FLOW_CTX {
    uint64_t endpoint_id;
    uint32_t pid;
    uint16_t ip_family;
    uint8_t  protocol;
    uint8_t  direction;
    uint8_t  local_addr[28];
    uint8_t  remote_addr[28];
} OFG_FLOW_CTX;

typedef struct _OFG_PENDING_CLASSIFY {
    LIST_ENTRY list_entry;
    uint64_t   classify_id;
    uint64_t   endpoint_id;
    uint64_t   deadline_100ns;
    UINT64     classify_handle;
    UINT64     filter_id;
    UINT32     layer_id;
    uint16_t   ip_family;
    uint32_t   pid;
    uint8_t    local_addr[28];
    uint8_t    remote_addr[28];
} OFG_PENDING_CLASSIFY;

typedef struct _OFG_QUEUED_EVENT {
    LIST_ENTRY       list_entry;
    OFG_EVENT_RECORD rec;
} OFG_QUEUED_EVENT;

typedef struct _OFG_VERDICT_IOCTL {
    uint64_t classify_id;
    uint32_t action; /* 0=PERMIT, 1=BLOCK, 2=REDIRECT */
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

typedef struct _OFG_UDP_ENDPOINT {
    LIST_ENTRY list_entry;
    uint64_t   endpoint_id;
    UINT64     transport_handle;
    uint32_t   pid;
    uint16_t   ip_family;
    uint16_t   reserved;
    uint8_t    local_addr[28];
} OFG_UDP_ENDPOINT;

typedef struct _OFG_UDP_INJECT_IOCTL {
    uint64_t endpoint_id;
    UINT64   endpoint_handle;
    uint32_t interface_index;
    uint32_t sub_interface_index;
    uint16_t ip_family;
    uint16_t reserved;
    uint32_t payload_len;
    uint8_t  remote_addr[28];
    uint8_t  payload[1];
} OFG_UDP_INJECT_IOCTL;

typedef struct _OFG_GLOBALS {
    WDFDRIVER          driver;
    WDFDEVICE          control_device;
    WDFQUEUE           control_queue;
    WDFQUEUE           event_pend_queue;
    WDFTIMER           watchdog_timer;

    HANDLE             engine_handle;
    HANDLE             bfe_sub_handle;
    HANDLE             redirect_handle;
    HANDLE             udp_inject_handle;
    NDIS_HANDLE        nbl_pool;

    UINT32             callout_connect_v4;
    UINT32             callout_connect_v6;
    UINT32             callout_flow_v4;
    UINT32             callout_flow_v6;
    UINT32             callout_closure_v4;
    UINT32             callout_closure_v6;
    UINT32             callout_udp_assign_v4;
    UINT32             callout_udp_assign_v6;
    UINT32             callout_udp_release_v4;
    UINT32             callout_udp_release_v6;
    UINT32             callout_dgram_v4;
    UINT32             callout_dgram_v6;

    volatile LONG      session_state; /* OFG_SESSION_STATE */
    volatile LONG64    last_heartbeat_100ns;
    volatile LONG64    next_endpoint_id;
    volatile LONG64    next_classify_id;

    volatile LONG64    pool_proc_bytes;
    volatile LONG64    pool_flow_bytes;
    volatile LONG64    pool_pend_bytes;
    volatile LONG64    total_pool_bytes;
    volatile LONG      pool_failopen_count;
    volatile LONG      active_flows;
    volatile LONG      pending_count;
    volatile LONG      dropped_events;

    KSPIN_LOCK         config_lock;
    OFG_SESSION_CONFIG session_cfg;

    KSPIN_LOCK         rule_lock;
    uint32_t           ruleset_active; /* 0 = legacy SYNC_VERDICT all; 1 = use kernel fast-path rules */
    uint32_t           ruleset_default_action;
    uint32_t           ruleset_flags;
    uint32_t           ruleset_count;
    OFG_KERNEL_RULE    ruleset[OFG_MAX_RULES];

    KSPIN_LOCK         proc_lock;
    LIST_ENTRY         proc_buckets[OFG_PROC_HASH_BUCKETS];
    BOOLEAN            proc_notify_registered;

    KSPIN_LOCK         pend_lock;
    LIST_ENTRY         pending_list;

    KSPIN_LOCK         event_lock;
    LIST_ENTRY         event_list;
    ULONG              event_list_count;

    KSPIN_LOCK         udp_lock;
    LIST_ENTRY         udp_list;
} OFG_GLOBALS;

extern OFG_GLOBALS g_Ofg;
extern const GUID OFG_PROVIDER_GUID;
extern const GUID OFG_SUBLAYER_GUID;
extern const GUID OFG_CALLOUT_CONNECT_V4_GUID;
extern const GUID OFG_CALLOUT_CONNECT_V6_GUID;
extern const GUID OFG_CALLOUT_FLOW_V4_GUID;
extern const GUID OFG_CALLOUT_FLOW_V6_GUID;
extern const GUID OFG_CALLOUT_CLOSURE_V4_GUID;
extern const GUID OFG_CALLOUT_CLOSURE_V6_GUID;
extern const GUID OFG_CALLOUT_UDP_ASSIGN_V4_GUID;
extern const GUID OFG_CALLOUT_UDP_ASSIGN_V6_GUID;
extern const GUID OFG_CALLOUT_UDP_RELEASE_V4_GUID;
extern const GUID OFG_CALLOUT_UDP_RELEASE_V6_GUID;
extern const GUID OFG_CALLOUT_DGRAM_V4_GUID;
extern const GUID OFG_CALLOUT_DGRAM_V6_GUID;

/* NX pool quota allocator (ExAllocatePool2 only) */
PVOID OfgAllocNx(_In_ SIZE_T bytes, _In_ OFG_POOL_BUCKET bucket);
VOID  OfgFreeNx(_In_opt_ PVOID ptr);

/* Control device & IOCTL queues */
NTSTATUS OfgCreateControlDevice(_In_ WDFDRIVER driver);
VOID     OfgTriggerFailOpen(_In_ BOOLEAN purge_pending_irps);

/* WFP BFE registration & teardown */
NTSTATUS OfgWfpInit(_In_ PDEVICE_OBJECT wdm_device);
VOID     OfgWfpCleanup(VOID);

/* Process tree tracker */
NTSTATUS OfgProcTreeInit(VOID);
VOID     OfgProcTreeCleanup(VOID);
BOOLEAN  OfgProcLookupBasename(_In_ uint32_t pid, _Out_writes_(64) uint16_t out_name[64], _Out_ uint64_t* out_create_time);
BOOLEAN  OfgProcLookupRuleInfo(_In_ uint32_t pid, _Out_writes_(64) uint16_t out_name[64], _Out_ uint64_t* out_create_time, _Out_ uint32_t* out_parent_pid);
VOID     OfgProcSeedProcess(_In_ const OFG_SEED_PROC_ITEM* item);
BOOLEAN  OfgProcQueryPath(_In_ uint32_t pid, _Out_ OFG_QUERY_PROC_RESP* out_resp);
BOOLEAN  OfgIsExemptPid(_In_ uint32_t pid);
uint32_t OfgEvaluateKernelRules(_In_ uint32_t pid, _In_ uint8_t protocol);
BOOLEAN  OfgMatchesTargetUserSid(_In_ const FWPS_INCOMING_VALUES0* inFixedValues, _In_ UINT32 userIdFieldIndex);

/* Callouts & Inverted Call event pump */
VOID NTAPI OfgClassifyConnectRedirect(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);

VOID NTAPI OfgClassifyFlowEstablished(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);

VOID NTAPI OfgClassifyEndpointClosure(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);

NTSTATUS NTAPI OfgCalloutNotify(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    _In_ const GUID* filterKey,
    _Inout_ FWPS_FILTER1* filter);

VOID NTAPI OfgFlowDeleteFn(_In_ UINT16 layerId, _In_ UINT32 calloutId, _In_ UINT64 flowContext);

VOID     OfgDrainPendingClassifiesPermit(VOID);
NTSTATUS OfgCompletePendingVerdict(_In_ const OFG_VERDICT_IOCTL* verdict);
VOID     OfgEnqueueEvent(_In_ const OFG_EVENT_RECORD* rec);
VOID     OfgPumpEventsToWaitingIrp(VOID);
VOID     OfgClearQueuedEvents(VOID);

/* UDP Datagram callouts & transport injection */
VOID     OfgUdpClearEndpoints(VOID);
NTSTATUS OfgUdpSubsystemInit(VOID);
VOID     OfgUdpSubsystemCleanup(VOID);
NTSTATUS OfgUdpInjectPacket(_In_ const OFG_UDP_INJECT_IOCTL* req, _In_ BOOLEAN is_inbound);

VOID NTAPI OfgClassifyUdpResourceAssign(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);

VOID NTAPI OfgClassifyUdpResourceRelease(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);

VOID NTAPI OfgClassifyDatagramData(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);

/* 25ms WDFTIMER Watchdog */
NTSTATUS OfgWatchdogInit(_In_ WDFDEVICE device);
VOID     OfgWatchdogTouch(VOID);

#endif /* _KERNEL_MODE */
