/*
 * WFP dynamic BFE session (FWPM_SESSION_FLAG_DYNAMIC), Sublayer 0x7800,
 * and atomic transaction registration for ALE_CONNECT_REDIRECT / FLOW / CLOSURE.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

static NTSTATUS RegisterSingleLayer(
    _In_ PDEVICE_OBJECT wdm_device,
    _In_ const GUID* callout_key,
    _In_ const GUID* layer_key,
    _In_ const wchar_t* name,
    _In_ FWPS_CALLOUT_CLASSIFY_FN1 classify_fn,
    _In_ FWP_ACTION_TYPE action_type,
    _Out_ UINT32* out_callout_id) {
    FWPS_CALLOUT1 s_callout = { 0 };
    s_callout.calloutKey = *callout_key;
    s_callout.classifyFn = classify_fn;
    s_callout.notifyFn = OfgCalloutNotify;
    s_callout.flowDeleteFn = OfgFlowDeleteFn;

    NTSTATUS status = FwpsCalloutRegister1(wdm_device, &s_callout, out_callout_id);
    if (!NT_SUCCESS(status)) {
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

    return FwpmFilterAdd0(g_Ofg.engine_handle, &filter, NULL, NULL);
}

static NTSTATUS RegisterAllCallouts(_In_ PDEVICE_OBJECT wdm_device) {
    if (g_Ofg.engine_handle != NULL) {
        return STATUS_SUCCESS;
    }

    FWPM_SESSION0 session = { 0 };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"OpenFlowGate Dynamic Session";

    NTSTATUS status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Ofg.engine_handle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FwpmTransactionBegin0(g_Ofg.engine_handle, 0);
    if (!NT_SUCCESS(status)) {
        FwpmEngineClose0(g_Ofg.engine_handle);
        g_Ofg.engine_handle = NULL;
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
        L"OFG Connect Redirect V4", OfgClassifyConnectRedirect, FWP_ACTION_CALLOUT_TERMINATING, &g_Ofg.callout_connect_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_CONNECT_V6_GUID, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        L"OFG Connect Redirect V6", OfgClassifyConnectRedirect, FWP_ACTION_CALLOUT_TERMINATING, &g_Ofg.callout_connect_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_FLOW_V4_GUID, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
        L"OFG Flow Established V4", OfgClassifyFlowEstablished, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_flow_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_FLOW_V6_GUID, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
        L"OFG Flow Established V6", OfgClassifyFlowEstablished, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_flow_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_CLOSURE_V4_GUID, &FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4,
        L"OFG Endpoint Closure V4", OfgClassifyEndpointClosure, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_closure_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_CLOSURE_V6_GUID, &FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V6,
        L"OFG Endpoint Closure V6", OfgClassifyEndpointClosure, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_closure_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_ASSIGN_V4_GUID, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        L"OFG UDP Assign V4", OfgClassifyUdpResourceAssign, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_udp_assign_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_ASSIGN_V6_GUID, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        L"OFG UDP Assign V6", OfgClassifyUdpResourceAssign, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_udp_assign_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_RELEASE_V4_GUID, &FWPM_LAYER_ALE_RESOURCE_RELEASE_V4,
        L"OFG UDP Release V4", OfgClassifyUdpResourceRelease, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_udp_release_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_UDP_RELEASE_V6_GUID, &FWPM_LAYER_ALE_RESOURCE_RELEASE_V6,
        L"OFG UDP Release V6", OfgClassifyUdpResourceRelease, FWP_ACTION_CALLOUT_INSPECTION, &g_Ofg.callout_udp_release_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_DGRAM_V4_GUID, &FWPM_LAYER_DATAGRAM_DATA_V4,
        L"OFG Datagram Data V4", OfgClassifyDatagramData, FWP_ACTION_CALLOUT_TERMINATING, &g_Ofg.callout_dgram_v4);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = RegisterSingleLayer(
        wdm_device, &OFG_CALLOUT_DGRAM_V6_GUID, &FWPM_LAYER_DATAGRAM_DATA_V6,
        L"OFG Datagram Data V6", OfgClassifyDatagramData, FWP_ACTION_CALLOUT_TERMINATING, &g_Ofg.callout_dgram_v6);
    if (!NT_SUCCESS(status)) goto fail_abort;

    status = FwpmTransactionCommit0(g_Ofg.engine_handle);
    if (!NT_SUCCESS(status)) {
        goto fail_abort;
    }
    return STATUS_SUCCESS;

fail_abort:
    FwpmTransactionAbort0(g_Ofg.engine_handle);
    OfgWfpCleanup();
    return status;
}

static VOID TeardownWfpHandlesOnly(VOID) {
    if (g_Ofg.engine_handle != NULL) {
        FwpmEngineClose0(g_Ofg.engine_handle);
        g_Ofg.engine_handle = NULL;
    }

    UINT32* ids[] = {
        &g_Ofg.callout_connect_v4,     &g_Ofg.callout_connect_v6,
        &g_Ofg.callout_flow_v4,        &g_Ofg.callout_flow_v6,
        &g_Ofg.callout_closure_v4,     &g_Ofg.callout_closure_v6,
        &g_Ofg.callout_udp_assign_v4,  &g_Ofg.callout_udp_assign_v6,
        &g_Ofg.callout_udp_release_v4, &g_Ofg.callout_udp_release_v6,
        &g_Ofg.callout_dgram_v4,       &g_Ofg.callout_dgram_v6
    };
    for (size_t i = 0; i < RTL_NUMBER_OF(ids); ++i) {
        if (*(ids[i]) != 0) {
            FwpsCalloutUnregisterById0(*(ids[i]));
            *(ids[i]) = 0;
        }
    }
}

static VOID NTAPI OfgBfeStateCallback(_Inout_ void* context, _In_ FWPM_SERVICE_STATE newState) {
    if (newState == FWPM_SERVICE_STOP_PENDING) {
        /* P0-WFP-02: release BFE session & callouts cleanly so BFE can stop/restart */
        OfgTriggerFailOpen(FALSE);
        TeardownWfpHandlesOnly();
    } else if (newState == FWPM_SERVICE_RUNNING && context != NULL) {
        (VOID)RegisterAllCallouts((PDEVICE_OBJECT)context);
    }
}

NTSTATUS OfgWfpInit(_In_ PDEVICE_OBJECT wdm_device) {
    /* P0-WFP-02: ALWAYS subscribe to BFE state changes even when BFE is already RUNNING */
    NTSTATUS sub_st = FwpmBfeStateSubscribeChanges0(
        wdm_device, OfgBfeStateCallback, wdm_device, &g_Ofg.bfe_sub_handle);
    if (!NT_SUCCESS(sub_st)) {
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
    if (g_Ofg.bfe_sub_handle != NULL) {
        FwpmBfeStateUnsubscribeChanges0(g_Ofg.bfe_sub_handle);
        g_Ofg.bfe_sub_handle = NULL;
    }
    TeardownWfpHandlesOnly();
}

#endif /* _KERNEL_MODE */
