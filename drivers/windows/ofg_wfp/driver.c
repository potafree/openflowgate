/*
 * OpenFlowGate M1 non-PnP KMDF WFP Callout Driver entry & NX pool allocator.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

OFG_GLOBALS g_Ofg = { 0 };

/* {A49D7C12-7E11-4F3B-9C4E-128A7F00B101} */
const GUID OFG_PROVIDER_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x01 } };

/* {A49D7C12-7E11-4F3B-9C4E-128A7F00B102} */
const GUID OFG_SUBLAYER_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x02 } };

const GUID OFG_CALLOUT_CONNECT_V4_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x11 } };

const GUID OFG_CALLOUT_CONNECT_V6_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x12 } };

const GUID OFG_CALLOUT_FLOW_V4_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x13 } };

const GUID OFG_CALLOUT_FLOW_V6_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x14 } };

const GUID OFG_CALLOUT_CLOSURE_V4_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x15 } };

const GUID OFG_CALLOUT_CLOSURE_V6_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x16 } };

const GUID OFG_CALLOUT_UDP_ASSIGN_V4_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x21 } };

const GUID OFG_CALLOUT_UDP_ASSIGN_V6_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x22 } };

const GUID OFG_CALLOUT_UDP_RELEASE_V4_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x23 } };

const GUID OFG_CALLOUT_UDP_RELEASE_V6_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x24 } };

const GUID OFG_CALLOUT_DGRAM_V4_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x25 } };

const GUID OFG_CALLOUT_DGRAM_V6_GUID =
    { 0xa49d7c12, 0x7e11, 0x4f3b, { 0x9c, 0x4e, 0x12, 0x8a, 0x7f, 0x00, 0xb1, 0x26 } };

#define OFG_ALLOC_MAGIC 0x4E584F47U /* 'GOXN' */

static volatile LONG64* BucketCounter(_In_ OFG_POOL_BUCKET bucket, _Out_ LONG64* out_cap) {
    switch (bucket) {
        case OFG_BUCKET_PROC:
            *out_cap = OFG_POOL_CAP_PROC_BYTES;
            return &g_Ofg.pool_proc_bytes;
        case OFG_BUCKET_FLOW:
            *out_cap = OFG_POOL_CAP_FLOW_BYTES;
            return &g_Ofg.pool_flow_bytes;
        case OFG_BUCKET_PEND:
        default:
            *out_cap = OFG_POOL_CAP_PEND_BYTES;
            return &g_Ofg.pool_pend_bytes;
    }
}

PVOID OfgAllocNx(_In_ SIZE_T bytes, _In_ OFG_POOL_BUCKET bucket) {
    if (bytes == 0 || bytes > (4U * 1024U * 1024U)) return NULL;
    SIZE_T total = sizeof(OFG_ALLOC_HDR) + bytes;
    LONG64 bucket_cap = 0;
    volatile LONG64* counter = BucketCounter(bucket, &bucket_cap);

    LONG64 new_bucket = InterlockedAdd64(counter, (LONG64)total);
    LONG64 new_total = InterlockedAdd64(&g_Ofg.total_pool_bytes, (LONG64)total);
    if (new_bucket > bucket_cap || new_total > OFG_POOL_CAP_TOTAL_BYTES) {
        InterlockedAdd64(counter, -(LONG64)total);
        InterlockedAdd64(&g_Ofg.total_pool_bytes, -(LONG64)total);
        InterlockedIncrement(&g_Ofg.pool_failopen_count);
        return NULL;
    }

    OFG_ALLOC_HDR* hdr = (OFG_ALLOC_HDR*)ExAllocatePool2(POOL_FLAG_NON_PAGED, total, OFG_POOL_TAG);
    if (hdr == NULL) {
        InterlockedAdd64(counter, -(LONG64)total);
        InterlockedAdd64(&g_Ofg.total_pool_bytes, -(LONG64)total);
        InterlockedIncrement(&g_Ofg.pool_failopen_count);
        return NULL;
    }

    hdr->payload_bytes = bytes;
    hdr->bucket = bucket;
    hdr->magic = OFG_ALLOC_MAGIC;
    return (PVOID)(hdr + 1);
}

VOID OfgFreeNx(_In_opt_ PVOID ptr) {
    if (ptr == NULL) return;
    OFG_ALLOC_HDR* hdr = ((OFG_ALLOC_HDR*)ptr) - 1;
    NT_ASSERT(hdr->magic == OFG_ALLOC_MAGIC);
    SIZE_T total = sizeof(OFG_ALLOC_HDR) + hdr->payload_bytes;
    LONG64 dummy_cap = 0;
    volatile LONG64* counter = BucketCounter(hdr->bucket, &dummy_cap);
    InterlockedAdd64(counter, -(LONG64)total);
    InterlockedAdd64(&g_Ofg.total_pool_bytes, -(LONG64)total);
    hdr->magic = 0;
    ExFreePoolWithTag(hdr, OFG_POOL_TAG);
}

static VOID OfgEvtDriverUnload(_In_ WDFDRIVER Driver) {
    UNREFERENCED_PARAMETER(Driver);

    OfgTriggerFailOpen(TRUE);
    if (g_Ofg.watchdog_timer != NULL) {
        WdfTimerStop(g_Ofg.watchdog_timer, TRUE);
    }

    OfgWfpCleanup();
    OfgUdpSubsystemCleanup();
    OfgProcTreeCleanup();
    OfgDrainPendingClassifiesPermit();
    OfgClearQueuedEvents();

    if (g_Ofg.redirect_handle != NULL) {
        FwpsRedirectHandleDestroy0(g_Ofg.redirect_handle);
        g_Ofg.redirect_handle = NULL;
    }

    NT_ASSERT(g_Ofg.total_pool_bytes == 0);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    RtlZeroMemory(&g_Ofg, sizeof(g_Ofg));
    KeInitializeSpinLock(&g_Ofg.config_lock);
    KeInitializeSpinLock(&g_Ofg.rule_lock);
    KeInitializeSpinLock(&g_Ofg.proc_lock);
    KeInitializeSpinLock(&g_Ofg.pend_lock);
    KeInitializeSpinLock(&g_Ofg.event_lock);
    KeInitializeSpinLock(&g_Ofg.udp_lock);
    InitializeListHead(&g_Ofg.pending_list);
    InitializeListHead(&g_Ofg.event_list);
    InitializeListHead(&g_Ofg.udp_list);
    g_Ofg.next_endpoint_id = 100;
    g_Ofg.next_classify_id = 1;
    InterlockedExchange(&g_Ofg.session_state, OFG_STATE_STANDBY);

    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags = WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = OfgEvtDriverUnload;

    NTSTATUS status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &g_Ofg.driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FwpsRedirectHandleCreate0(&OFG_PROVIDER_GUID, 0, &g_Ofg.redirect_handle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = OfgCreateControlDevice(g_Ofg.driver);
    if (!NT_SUCCESS(status)) {
        OfgEvtDriverUnload(g_Ofg.driver);
        return status;
    }

    status = OfgWatchdogInit(g_Ofg.control_device);
    if (!NT_SUCCESS(status)) {
        OfgEvtDriverUnload(g_Ofg.driver);
        return status;
    }

    status = OfgProcTreeInit();
    if (!NT_SUCCESS(status)) {
        OfgEvtDriverUnload(g_Ofg.driver);
        return status;
    }

    status = OfgUdpSubsystemInit();
    if (!NT_SUCCESS(status)) {
        OfgEvtDriverUnload(g_Ofg.driver);
        return status;
    }

    status = OfgWfpInit(WdfDeviceWdmGetDeviceObject(g_Ofg.control_device));
    if (!NT_SUCCESS(status)) {
        OfgEvtDriverUnload(g_Ofg.driver);
        return status;
    }

    return STATUS_SUCCESS;
}

#endif /* _KERNEL_MODE */
