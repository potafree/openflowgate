/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * WFP dynamic BFE session (FWPM_SESSION_FLAG_DYNAMIC), sublayer 0x7800 and
 * single-transaction registration of the ALE_CONNECT_REDIRECT, UDP resource
 * and DATAGRAM_DATA callouts.
 *
 * Registration and teardown run at PASSIVE_LEVEL from DriverEntry, the BFE
 * state callback and unload; g_Ofg.bfe_mutex serialises all of them.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

#define OFG_UNREGISTER_MAX_ATTEMPTS  250U
#define OFG_UNREGISTER_BACKOFF_MS    20

static VOID OfgBfeLock(VOID) {
    (VOID)KeWaitForSingleObject(&g_Ofg.bfe_mutex, Executive, KernelMode, FALSE, NULL);
}

static VOID OfgBfeUnlock(VOID) {
    KeReleaseMutex(&g_Ofg.bfe_mutex, FALSE);
}

static NTSTATUS RegisterSingleLayer(
    _In_ PDEVICE_OBJECT wdm_device,
    _In_ const GUID* callout_key,
    _In_ const GUID* layer_key,
    _In_ const wchar_t* name,
    _In_ FWPS_CALLOUT_CLASSIFY_FN1 classify_fn,
    _In_ FWP_ACTION_TYPE action_type,
    _In_reads_opt_(num_conditions) FWPM_FILTER_CONDITION0* conditions,
    _In_ UINT32 num_conditions,
    _Out_ UINT32* out_callout_id) {
    FWPS_CALLOUT1 s_callout = { 0 };
    s_callout.calloutKey = *callout_key;
    s_callout.classifyFn = classify_fn;
    s_callout.notifyFn = OfgCalloutNotify;
    s_callout.flowDeleteFn = OfgFlowDeleteFn;

    NTSTATUS status = FwpsCalloutRegister1(wdm_device, &s_callout, out_callout_id);
    if (!NT_SUCCESS(status)) {
        *out_callout_id = 0;
        return status;
    }

    FWPM_CALLOUT0 m_callout = { 0 };
    m_callout.calloutKey = *callout_key;
    m_callout.displayData.name = (wchar_t*)name;
    m_callout.providerKey = (GUID*)&OFG_PROVIDER_GUID;
    m_callout.applicableLayer = *layer_key;

    status = FwpmCalloutAdd0(g_Ofg.engine_handle, &m_callout, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    FWPM_FILTER0 filter = { 0 };
    filter.displayData.name = (wchar_t*)name;
    filter.providerKey = (GUID*)&OFG_PROVIDER_GUID;
    filter.layerKey = *layer_key;
    filter.subLayerKey = OFG_SUBLAYER_GUID;
    filter.weight.type = FWP_UINT64;
    UINT64 weight_val = 500ULL;
    filter.weight.uint64 = &weight_val;
    filter.action.type = action_type;
    filter.action.calloutKey = *callout_key;
    filter.filterCondition = conditions;
    filter.numFilterConditions = (conditions != NULL) ? num_conditions : 0;

    return FwpmFilterAdd0(g_Ofg.engine_handle, &filter, NULL, NULL);
}

/* Caller holds bfe_mutex. Closing the dynamic engine session removes every
 * filter/callout/sublayer object this driver added; the runtime callouts are
 * then unregistered, retrying while WFP still reports them busy. */
static VOID TeardownWfpHandlesLocked(VOID) {
    InterlockedExchange(&g_Ofg.wfp_registered, 0);

    if (g_Ofg.engine_handle != NULL) {
        FwpmEngineClose0(g_Ofg.engine_handle);
        g_Ofg.engine_handle = NULL;
    }

    UINT32* ids[] = {
        &g_Ofg.callout_connect_v4,     &g_Ofg.callout_connect_v6,
        &g_Ofg.callout_udp_assign_v4,  &g_Ofg.callout_udp_assign_v6,
        &g_Ofg.callout_udp_release_v4, &g_Ofg.callout_udp_release_v6,
        &g_Ofg.callout_dgram_v4,       &g_Ofg.callout_dgram_v6
    };
    for (size_t i = 0; i < RTL_NUMBER_OF(ids); ++i) {
        if (*(ids[i]) == 0) continue;

        NTSTATUS st = STATUS_UNSUCCESSFUL;
        for (ULONG attempt = 0; attempt < OFG_UNREGISTER_MAX_ATTEMPTS; ++attempt) {
            st = FwpsCalloutUnregisterById0(*(ids[i]));
            if (st != STATUS_DEVICE_BUSY) break;
            LARGE_INTEGER delay;
            delay.QuadPart = -10000LL * OFG_UNREGISTER_BACKOFF_MS; /* relative, 100 ns units */
            (VOID)KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }

        if (NT_SUCCESS(st) || st == STATUS_FWP_CALLOUT_NOT_FOUND) {
            *(ids[i]) = 0;
        } else {
            /* Keep the id so a later teardown retries; surfaced via GET_STATS. */
            InterlockedIncrement(&g_Ofg.callout_unregister_failures);
            DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                "ofg_wfp: FwpsCalloutUnregisterById0(%u) failed 0x%08X\n", *(ids[i]), st);
        }
    }
}

/* Caller holds bfe_mutex. */
static NTSTATUS RegisterAllCalloutsLocked(_In_ PDEVICE_OBJECT wdm_device) {
    if (g_Ofg.engine_handle != NULL) {
        return STATUS_SUCCESS;
    }

    FWPM_SESSION0 session = { 0 };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"OpenFlowGate Dynamic Session";

    NTSTATUS status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Ofg.engine_handle);
    if (!NT_SUCCESS(status)) {
        g_Ofg.engine_handle = NULL;
        return status;
    }

    status = FwpmTransactionBegin0(g_Ofg.engine_handle, 0);
    if (!NT_SUCCESS(status)) {
        TeardownWfpHandlesLocked();
        return status;
    }

    FWPM_PROVIDER0 provider = { 0 };
    provider.providerKey = OFG_PROVIDER_GUID;
    provider.displayData.name = L"OpenFlowGate";
    status = FwpmProviderAdd0(g_Ofg.engine_handle, &provider, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS) {
        goto fail_abort;
    }

    FWPM_SUBLAYER0 sublayer = { 0 };
    sublayer.subLayerKey = OFG_SUBLAYER_GUID;
    sublayer.displayData.name = L"OpenFlowGate Split Sublayer";
    sublayer.providerKey = (GUID*)&OFG_PROVIDER_GUID;
    sublayer.weight = OFG_SUBLAYER_WEIGHT; /* 0x7800: below OS firewall/EDR 0x8000+ */
    status = FwpmSubLayerAdd0(g_Ofg.engine_handle, &sublayer, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS) {
        goto fail_abort;
    }

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_CONNECT_V4_GUID, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
        L"OFG Connect Redirect V4", OfgClassifyConnectRedirect, FWP_ACTION_CALLOUT_TERMINATING,
        NULL, 0, &g_Ofg.callout_connect_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_CONNECT_V6_GUID, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        L"OFG Connect Redirect V6", OfgClassifyConnectRedirect, FWP_ACTION_CALLOUT_TERMINATING,
        NULL, 0, &g_Ofg.callout_connect_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_ASSIGN_V4_GUID, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        L"OFG UDP Assign V4", OfgClassifyUdpResourceAssign, FWP_ACTION_CALLOUT_INSPECTION,
        NULL, 0, &g_Ofg.callout_udp_assign_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_ASSIGN_V6_GUID, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        L"OFG UDP Assign V6", OfgClassifyUdpResourceAssign, FWP_ACTION_CALLOUT_INSPECTION,
        NULL, 0, &g_Ofg.callout_udp_assign_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_RELEASE_V4_GUID, &FWPM_LAYER_ALE_RESOURCE_RELEASE_V4,
        L"OFG UDP Release V4", OfgClassifyUdpResourceRelease, FWP_ACTION_CALLOUT_INSPECTION,
        NULL, 0, &g_Ofg.callout_udp_release_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_RELEASE_V6_GUID, &FWPM_LAYER_ALE_RESOURCE_RELEASE_V6,
        L"OFG UDP Release V6", OfgClassifyUdpResourceRelease, FWP_ACTION_CALLOUT_INSPECTION,
        NULL, 0, &g_Ofg.callout_udp_release_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    /* DATAGRAM_DATA is only invoked for outbound UDP; all other datagrams
     * (inbound, ICMP, raw) never reach the callout. */
    {
        FWPM_FILTER_CONDITION0 dgram_conds[2];
        RtlZeroMemory(dgram_conds, sizeof(dgram_conds));
        dgram_conds[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        dgram_conds[0].matchType = FWP_MATCH_EQUAL;
        dgram_conds[0].conditionValue.type = FWP_UINT8;
        dgram_conds[0].conditionValue.uint8 = IPPROTO_UDP;
        dgram_conds[1].fieldKey = FWPM_CONDITION_DIRECTION;
        dgram_conds[1].matchType = FWP_MATCH_EQUAL;
        dgram_conds[1].conditionValue.type = FWP_UINT32;
        dgram_conds[1].conditionValue.uint32 = FWP_DIRECTION_OUTBOUND;

        status = RegisterSingleLayer(
            wdm_device, &OFG_CALLOUT_DGRAM_V4_GUID, &FWPM_LAYER_DATAGRAM_DATA_V4,
            L"OFG Datagram Data V4", OfgClassifyDatagramData, FWP_ACTION_CALLOUT_TERMINATING,
            dgram_conds, (UINT32)RTL_NUMBER_OF(dgram_conds), &g_Ofg.callout_dgram_v4);
        if (!NT_SUCCESS(status)) goto fail_abort;

        status = RegisterSingleLayer(
            wdm_device, &OFG_CALLOUT_DGRAM_V6_GUID, &FWPM_LAYER_DATAGRAM_DATA_V6,
            L"OFG Datagram Data V6", OfgClassifyDatagramData, FWP_ACTION_CALLOUT_TERMINATING,
            dgram_conds, (UINT32)RTL_NUMBER_OF(dgram_conds), &g_Ofg.callout_dgram_v6);
        if (!NT_SUCCESS(status)) goto fail_abort;
    }

    status = FwpmTransactionCommit0(g_Ofg.engine_handle);
    if (!NT_SUCCESS(status)) {
        goto fail_abort;
    }
    InterlockedExchange(&g_Ofg.wfp_registered, 1);
    return STATUS_SUCCESS;

fail_abort:
    FwpmTransactionAbort0(g_Ofg.engine_handle);
    /* Only release BFE objects here. The BFE state subscription stays in place
     * (this may run inside the BFE state callback) so a later restart retries. */
    TeardownWfpHandlesLocked();
    return status;
}

static NTSTATUS RegisterAllCallouts(_In_ PDEVICE_OBJECT wdm_device) {
    OfgBfeLock();
    NTSTATUS status = RegisterAllCalloutsLocked(wdm_device);
    OfgBfeUnlock();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
            "ofg_wfp: WFP registration failed 0x%08X\n", status);
    }
    return status;
}

static VOID TeardownWfpHandles(VOID) {
    OfgBfeLock();
    TeardownWfpHandlesLocked();
    OfgBfeUnlock();
}

static VOID NTAPI OfgBfeStateCallback(_Inout_ void* context, _In_ FWPM_SERVICE_STATE newState) {
    if (newState == FWPM_SERVICE_STOP_PENDING) {
        /* Release the BFE session and callouts so BFE can stop/restart. */
        OfgTriggerFailOpen(FALSE);
        TeardownWfpHandles();
    } else if (newState == FWPM_SERVICE_RUNNING && context != NULL) {
        /* Failure is recorded in wfp_registered (GET_STATS) and the debug log. */
        (VOID)RegisterAllCallouts((PDEVICE_OBJECT)context);
    }
}

NTSTATUS OfgWfpInit(_In_ PDEVICE_OBJECT wdm_device) {
    /* Always subscribe, even when BFE is already RUNNING, so restarts are seen. */
    NTSTATUS sub_st = FwpmBfeStateSubscribeChanges0(
        wdm_device, OfgBfeStateCallback, wdm_device, &g_Ofg.bfe_sub_handle);
    if (!NT_SUCCESS(sub_st)) {
        g_Ofg.bfe_sub_handle = NULL;
        return sub_st;
    }
    if (FwpmBfeStateGet0() == FWPM_SERVICE_RUNNING) {
        NTSTATUS reg_st = RegisterAllCallouts(wdm_device);
        if (!NT_SUCCESS(reg_st)) {
            OfgWfpCleanup();
            return reg_st;
        }
    }
    return STATUS_SUCCESS;
}

VOID OfgWfpCleanup(VOID) {
    /* Unsubscribe first (outside bfe_mutex) so no new BFE callback can start
     * a registration while the callouts are being torn down. */
    if (g_Ofg.bfe_sub_handle != NULL) {
        FwpmBfeStateUnsubscribeChanges0(g_Ofg.bfe_sub_handle);
        g_Ofg.bfe_sub_handle = NULL;
    }
    TeardownWfpHandles();
}

#endif /* _KERNEL_MODE */
