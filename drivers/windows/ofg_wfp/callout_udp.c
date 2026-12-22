/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * OpenFlowGate UDP observation callouts:
 *  - ALE_RESOURCE_ASSIGNMENT_V4/V6 (UDP socket bound: track SID-matched endpoints)
 *  - ALE_RESOURCE_RELEASE_V4/V6    (UDP socket closed)
 *  - DATAGRAM_DATA_V4/V6           (outbound UDP of tracked endpoints: metadata / BLOCK rule)
 * This driver does not inject packets.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

/* Inspection callouts never decide: they only hand control back to WFP. */
static __inline VOID OfgInspectionContinue(_Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    if (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
    }
}

VOID OfgUdpClearEndpoints(VOID) {
    LIST_ENTRY to_free;
    InitializeListHead(&to_free);
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.udp_lock, &lqh);
    while (!IsListEmpty(&g_Ofg.udp_list)) {
        InsertTailList(&to_free, RemoveHeadList(&g_Ofg.udp_list));
        InterlockedDecrement(&g_Ofg.active_flows);
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
    while (!IsListEmpty(&to_free)) {
        OfgFreeNx(CONTAINING_RECORD(RemoveHeadList(&to_free), OFG_UDP_ENDPOINT, list_entry));
    }
}

VOID OfgUdpSubsystemCleanup(VOID) {
    OfgUdpClearEndpoints();
}

VOID NTAPI OfgClassifyUdpResourceAssign(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    OfgInspectionContinue(classifyOut);
    if (InterlockedCompareExchange(&g_Ofg.session_state, 0, 0) != OFG_STATE_ACTIVE) return;

    BOOLEAN is_v4 = (inFixedValues->layerId == FWPS_LAYER_ALE_RESOURCE_ASSIGNMENT_V4);
    uint8_t proto = is_v4
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_PROTOCOL].value.uint8
        : inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_UDP) return;

    UINT32 user_field = is_v4
        ? FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_ALE_USER_ID
        : FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_ALE_USER_ID;
    if (!OfgMatchesTargetUserSid(inFixedValues, user_field)) return;

    uint32_t pid = 0;
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = (uint32_t)inMetaValues->processId;
    }
    if (pid == 0 || pid == 4 || OfgIsExemptPid(pid)) return;
    if (OfgEvaluateKernelRules(pid, IPPROTO_UDP) == OFG_KRULE_PERMIT) return;
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE)) return;

    OFG_UDP_ENDPOINT* ep = (OFG_UDP_ENDPOINT*)OfgAllocNx(sizeof(OFG_UDP_ENDPOINT), OFG_BUCKET_FLOW);
    if (ep == NULL) return;
    RtlZeroMemory(ep, sizeof(OFG_UDP_ENDPOINT));
    ep->endpoint_id = (uint64_t)InterlockedIncrement64(&g_Ofg.next_endpoint_id);
    ep->transport_handle = inMetaValues->transportEndpointHandle;
    ep->pid = pid;
    ep->ip_family = is_v4 ? AF_INET : AF_INET6;
    if (is_v4) {
        SOCKADDR_IN* sin = (SOCKADDR_IN*)ep->local_addr;
        sin->sin_family = AF_INET;
        sin->sin_port = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_PORT].value.uint16);
        sin->sin_addr.S_un.S_addr = RtlUlongByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_ADDRESS].value.uint32);
    } else {
        SOCKADDR_IN6* sin6 = (SOCKADDR_IN6*)ep->local_addr;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_LOCAL_PORT].value.uint16);
        RtlCopyMemory(&sin6->sin6_addr,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_LOCAL_ADDRESS].value.byteArray16->byteArray16, 16);
    }

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.udp_lock, &lqh);
    InsertHeadList(&g_Ofg.udp_list, &ep->list_entry);
    InterlockedIncrement(&g_Ofg.active_flows);
    KeReleaseInStackQueuedSpinLock(&lqh);

    OFG_EVENT_RECORD ev = { 0 };
    ev.event_type = OFG_EV_UDP_CREATED;
    ev.record_bytes = sizeof(OFG_EVENT_RECORD);
    ev.endpoint_id = ep->endpoint_id;
    ev.pid = pid;
    ev.ip_family = ep->ip_family;
    ev.protocol = IPPROTO_UDP;
    ev.direction = 3;
    RtlCopyMemory(ev.local_addr, ep->local_addr, 28);
    OfgEnqueueEvent(&ev);
}

VOID NTAPI OfgClassifyUdpResourceRelease(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    OfgInspectionContinue(classifyOut);
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE)) return;

    UINT64 th = inMetaValues->transportEndpointHandle;
    OFG_UDP_ENDPOINT* removed = NULL;

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.udp_lock, &lqh);
    for (PLIST_ENTRY cur = g_Ofg.udp_list.Flink; cur != &g_Ofg.udp_list; cur = cur->Flink) {
        OFG_UDP_ENDPOINT* ep = CONTAINING_RECORD(cur, OFG_UDP_ENDPOINT, list_entry);
        if (ep->transport_handle == th) {
            RemoveEntryList(&ep->list_entry);
            InterlockedDecrement(&g_Ofg.active_flows);
            removed = ep;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);

    if (removed != NULL) {
        OFG_EVENT_RECORD ev = { 0 };
        ev.event_type = OFG_EV_UDP_CLOSED;
        ev.record_bytes = sizeof(OFG_EVENT_RECORD);
        ev.endpoint_id = removed->endpoint_id;
        ev.pid = removed->pid;
        ev.ip_family = removed->ip_family;
        ev.protocol = IPPROTO_UDP;
        RtlCopyMemory(ev.local_addr, removed->local_addr, 28);
        OfgEnqueueEvent(&ev);
        OfgFreeNx(removed);
    }
}

VOID NTAPI OfgClassifyDatagramData(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    /* Terminating callout, but it only ever BLOCKs outbound UDP of endpoints
     * that were tracked at ALE_RESOURCE_ASSIGNMENT (and therefore already
     * passed the SID check). Everything else, including SYSTEM, is PERMIT. */
    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) return;
    classifyOut->actionType = FWP_ACTION_PERMIT;

    if (InterlockedCompareExchange(&g_Ofg.session_state, 0, 0) != OFG_STATE_ACTIVE) return;
    if ((g_Ofg.session_cfg.mode_flags & OFG_MODE_FLAG_UDP_DATAGRAM) == 0) return;
    if (layerData == NULL) return;

    uint32_t pid = 0;
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = (uint32_t)inMetaValues->processId;
    }
    if (pid == 0 || pid == 4) return;

    /* The filter already restricts to outbound UDP; keep a cheap defensive check. */
    BOOLEAN is_v4 = (inFixedValues->layerId == FWPS_LAYER_DATAGRAM_DATA_V4);
    FWP_DIRECTION dir = (FWP_DIRECTION)(is_v4
        ? inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION].value.uint32
        : inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION].value.uint32);
    if (dir != FWP_DIRECTION_OUTBOUND) return;

    /* 1. Only endpoints tracked in udp_list (SID-matched at assignment) are candidates. */
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE)) return;
    UINT64 th = inMetaValues->transportEndpointHandle;
    uint64_t ep_id = 0;
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.udp_lock, &lqh);
    for (PLIST_ENTRY cur = g_Ofg.udp_list.Flink; cur != &g_Ofg.udp_list; cur = cur->Flink) {
        OFG_UDP_ENDPOINT* ep = CONTAINING_RECORD(cur, OFG_UDP_ENDPOINT, list_entry);
        if (ep->transport_handle == th) {
            ep_id = ep->endpoint_id;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
    if (ep_id == 0) return;

    /* 2. Only then evaluate exemptions and rules. */
    if (OfgIsExemptPid(pid)) return;
    uint32_t kact = OfgEvaluateKernelRules(pid, IPPROTO_UDP);
    if (kact == OFG_KRULE_PERMIT) return;
    if (kact == OFG_KRULE_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        return;
    }

    NET_BUFFER_LIST* nbl = (NET_BUFFER_LIST*)layerData;
    NET_BUFFER* nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    uint32_t dlen = (nb != NULL) ? (uint32_t)NET_BUFFER_DATA_LENGTH(nb) : 0;

    OFG_EVENT_RECORD ev = { 0 };
    ev.event_type = OFG_EV_UDP_DATAGRAM_SEND;
    ev.record_bytes = sizeof(OFG_EVENT_RECORD);
    ev.endpoint_id = ep_id;
    ev.pid = pid;
    ev.ip_family = is_v4 ? AF_INET : AF_INET6;
    ev.protocol = IPPROTO_UDP;
    ev.direction = 1;
    ev.payload_len = dlen;
    if (is_v4) {
        SOCKADDR_IN* rsin = (SOCKADDR_IN*)ev.remote_addr;
        rsin->sin_family = AF_INET;
        rsin->sin_port = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_PORT].value.uint16);
        rsin->sin_addr.S_un.S_addr = RtlUlongByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_ADDRESS].value.uint32);
    } else {
        SOCKADDR_IN6* rsin6 = (SOCKADDR_IN6*)ev.remote_addr;
        rsin6->sin6_family = AF_INET6;
        rsin6->sin6_port = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_PORT].value.uint16);
        RtlCopyMemory(&rsin6->sin6_addr,
            inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16, 16);
    }
    OfgEnqueueEvent(&ev);
}

#endif /* _KERNEL_MODE */
