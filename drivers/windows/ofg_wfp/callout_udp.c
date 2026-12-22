/*
 * OpenFlowGate M2 UDP Datagram Callouts:
 *  - ALE_RESOURCE_ASSIGNMENT_V4/V6 (UDP socket created)
 *  - ALE_RESOURCE_RELEASE_V4/V6    (UDP socket closed)
 *  - DATAGRAM_DATA_V4/V6           (self-injection anti-loopback & outbound datagram capture)
 *  - FwpsInjectTransportSendAsync0 / FwpsInjectTransportReceiveAsync0 (NX-pool zero-leak)
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

typedef struct _OFG_UDP_INJECT_CTX {
    PVOID payload_buf;
    PMDL  mdl;
} OFG_UDP_INJECT_CTX;

static VOID NTAPI OfgUdpInjectComplete(
    _In_ void* context,
    _Inout_ NET_BUFFER_LIST* netBufferList,
    _In_ BOOLEAN dispatchLevel) {
    UNREFERENCED_PARAMETER(dispatchLevel);
    OFG_UDP_INJECT_CTX* ctx = (OFG_UDP_INJECT_CTX*)context;
    if (netBufferList != NULL) {
        FwpsFreeNetBufferList0(netBufferList);
    }
    if (ctx != NULL) {
        if (ctx->mdl != NULL) IoFreeMdl(ctx->mdl);
        if (ctx->payload_buf != NULL) OfgFreeNx(ctx->payload_buf);
        OfgFreeNx(ctx);
    }
}

NTSTATUS OfgUdpSubsystemInit(VOID) {
    NTSTATUS status = FwpsInjectionHandleCreate0(AF_UNSPEC, FWPS_INJECTION_TYPE_TRANSPORT, &g_Ofg.udp_inject_handle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    NET_BUFFER_LIST_POOL_PARAMETERS params = { 0 };
    params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    params.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    params.Header.Size = sizeof(params);
    params.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    params.fAllocateNetBuffer = TRUE;
    params.ContextSize = 0;
    params.PoolTag = OFG_POOL_TAG;
    params.DataSize = 0;

    g_Ofg.nbl_pool = NdisAllocateNetBufferListPool(NULL, &params);
    if (g_Ofg.nbl_pool == NULL) {
        FwpsInjectionHandleDestroy0(g_Ofg.udp_inject_handle);
        g_Ofg.udp_inject_handle = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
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

    if (g_Ofg.nbl_pool != NULL) {
        NdisFreeNetBufferListPool(g_Ofg.nbl_pool);
        g_Ofg.nbl_pool = NULL;
    }
    if (g_Ofg.udp_inject_handle != NULL) {
        FwpsInjectionHandleDestroy0(g_Ofg.udp_inject_handle);
        g_Ofg.udp_inject_handle = NULL;
    }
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

    classifyOut->actionType = FWP_ACTION_PERMIT;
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
    if (OfgIsExemptPid(pid)) return;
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

    classifyOut->actionType = FWP_ACTION_PERMIT;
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

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) return;
    classifyOut->actionType = FWP_ACTION_PERMIT;

    if (InterlockedCompareExchange(&g_Ofg.session_state, 0, 0) != OFG_STATE_ACTIVE) return;
    if ((g_Ofg.session_cfg.mode_flags & (1U << 2)) == 0) return; /* ENABLE_UDP_DATAGRAM not set */
    if (layerData == NULL || g_Ofg.udp_inject_handle == NULL) return;

    /* Prevent re-intercepting packets injected by our own transport handle */
    NET_BUFFER_LIST* nbl = (NET_BUFFER_LIST*)layerData;
    FWPS_PACKET_INJECTION_STATE inj_state = FwpsQueryPacketInjectionState0(g_Ofg.udp_inject_handle, nbl, NULL);
    if (inj_state == FWPS_PACKET_INJECTED_BY_SELF || inj_state == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
        return;
    }

    uint32_t pid = 0;
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = (uint32_t)inMetaValues->processId;
    }
    if (OfgIsExemptPid(pid)) return;

    /* Emit outbound datagram metadata when kernel rule matches a tracked UDP endpoint */
    BOOLEAN is_v4 = (inFixedValues->layerId == FWPS_LAYER_DATAGRAM_DATA_V4);
    FWP_DIRECTION dir = (FWP_DIRECTION)(is_v4
        ? inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION].value.uint32
        : inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION].value.uint32);
    if (dir != FWP_DIRECTION_OUTBOUND) return;

    uint32_t kact = OfgEvaluateKernelRules(pid, IPPROTO_UDP);
    if (kact == OFG_KRULE_PERMIT) return;
    if (kact == OFG_KRULE_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        return;
    }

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
    if (ep_id == 0) return; /* Not a SID-matched tracked endpoint */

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

NTSTATUS OfgUdpInjectPacket(_In_ const OFG_UDP_INJECT_IOCTL* req, _In_ BOOLEAN is_inbound) {
    if (req == NULL || g_Ofg.udp_inject_handle == NULL || g_Ofg.nbl_pool == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (req->payload_len == 0 || req->payload_len > 65000U) {
        return STATUS_INVALID_PARAMETER;
    }

    OFG_UDP_INJECT_CTX* ctx = (OFG_UDP_INJECT_CTX*)OfgAllocNx(sizeof(OFG_UDP_INJECT_CTX), OFG_BUCKET_PEND);
    if (ctx == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(ctx, sizeof(*ctx));

    ctx->payload_buf = OfgAllocNx(req->payload_len, OFG_BUCKET_PEND);
    if (ctx->payload_buf == NULL) {
        OfgFreeNx(ctx);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(ctx->payload_buf, req->payload, req->payload_len);

    ctx->mdl = IoAllocateMdl(ctx->payload_buf, req->payload_len, FALSE, FALSE, NULL);
    if (ctx->mdl == NULL) {
        OfgFreeNx(ctx->payload_buf);
        OfgFreeNx(ctx);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(ctx->mdl);

    NET_BUFFER_LIST* nbl = NULL;
    NTSTATUS status = FwpsAllocateNetBufferAndNetBufferList0(
        g_Ofg.nbl_pool, 0, 0, ctx->mdl, 0, req->payload_len, &nbl);
    if (!NT_SUCCESS(status) || nbl == NULL) {
        IoFreeMdl(ctx->mdl);
        OfgFreeNx(ctx->payload_buf);
        OfgFreeNx(ctx);
        return status;
    }

    ADDRESS_FAMILY af = (req->ip_family == AF_INET6) ? AF_INET6 : AF_INET;
    if (is_inbound) {
        status = FwpsInjectTransportReceiveAsync0(
            g_Ofg.udp_inject_handle, NULL, NULL, 0, af,
            UNSPECIFIED_COMPARTMENT_ID, req->interface_index, req->sub_interface_index,
            nbl, OfgUdpInjectComplete, ctx);
    } else {
        FWPS_TRANSPORT_SEND_PARAMS1 send_params = { 0 };
        if (af == AF_INET) {
            const SOCKADDR_IN* sin = (const SOCKADDR_IN*)req->remote_addr;
            send_params.remoteAddress = (UCHAR*)&sin->sin_addr;
        } else {
            const SOCKADDR_IN6* sin6 = (const SOCKADDR_IN6*)req->remote_addr;
            send_params.remoteAddress = (UCHAR*)&sin6->sin6_addr;
        }
        status = FwpsInjectTransportSendAsync1(
            g_Ofg.udp_inject_handle, NULL, req->endpoint_handle, 0,
            &send_params, af, UNSPECIFIED_COMPARTMENT_ID, nbl, OfgUdpInjectComplete, ctx);
    }

    if (!NT_SUCCESS(status)) {
        OfgUdpInjectComplete(ctx, nbl, FALSE);
    }
    return status;
}

#endif /* _KERNEL_MODE */
