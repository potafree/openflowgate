/*
 * WFP ALE_CONNECT_REDIRECT_V4/V6 callout, 4-state chain anti-loopback,
 * Inverted Call event batching & FwpsPendClassify0 async verdict completion.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

static VOID WriteIpv4SockAddr(_Out_writes_(28) uint8_t dst[28], _In_ UINT32 ip_host_order, _In_ UINT16 port_host_order) {
    RtlZeroMemory(dst, 28);
    SOCKADDR_IN* sin = (SOCKADDR_IN*)dst;
    sin->sin_family = AF_INET;
    sin->sin_port = RtlUshortByteSwap(port_host_order);
    sin->sin_addr.S_un.S_addr = RtlUlongByteSwap(ip_host_order);
}

static VOID WriteIpv6SockAddr(_Out_writes_(28) uint8_t dst[28], _In_reads_(16) const UINT8* ip6, _In_ UINT16 port_host_order) {
    RtlZeroMemory(dst, 28);
    SOCKADDR_IN6* sin6 = (SOCKADDR_IN6*)dst;
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = RtlUshortByteSwap(port_host_order);
    RtlCopyMemory(&sin6->sin6_addr, ip6, 16);
}

VOID OfgEnqueueEvent(_In_ const OFG_EVENT_RECORD* rec) {
    OFG_QUEUED_EVENT* item = (OFG_QUEUED_EVENT*)OfgAllocNx(sizeof(OFG_QUEUED_EVENT), OFG_BUCKET_PEND);
    if (item == NULL) {
        InterlockedIncrement(&g_Ofg.dropped_events);
        return;
    }
    RtlCopyMemory(&item->rec, rec, sizeof(OFG_EVENT_RECORD));

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.event_lock, &lqh);
    if (g_Ofg.event_list_count >= OFG_EVENT_QUEUE_CAP) {
        PLIST_ENTRY oldest = RemoveHeadList(&g_Ofg.event_list);
        g_Ofg.event_list_count--;
        InterlockedIncrement(&g_Ofg.dropped_events);
        OFG_QUEUED_EVENT* old_item = CONTAINING_RECORD(oldest, OFG_QUEUED_EVENT, list_entry);
        InsertTailList(&g_Ofg.event_list, &item->list_entry);
        g_Ofg.event_list_count++;
        KeReleaseInStackQueuedSpinLock(&lqh);
        OfgFreeNx(old_item);
    } else {
        InsertTailList(&g_Ofg.event_list, &item->list_entry);
        g_Ofg.event_list_count++;
        KeReleaseInStackQueuedSpinLock(&lqh);
    }

    OfgPumpEventsToWaitingIrp();
}

VOID OfgPumpEventsToWaitingIrp(VOID) {
    WDFREQUEST req = NULL;
    if (g_Ofg.event_pend_queue == NULL) return;

    /* Peek if there are events before popping a waiting IRP */
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.event_lock, &lqh);
    BOOLEAN has_events = !IsListEmpty(&g_Ofg.event_list);
    KeReleaseInStackQueuedSpinLock(&lqh);
    if (!has_events) return;

    NTSTATUS st = WdfIoQueueRetrieveNextRequest(g_Ofg.event_pend_queue, &req);
    if (!NT_SUCCESS(st) || req == NULL) return;

    uint8_t* out_buf = NULL;
    size_t out_len = 0;
    st = WdfRequestRetrieveOutputBuffer(req, sizeof(OFG_EVENT_BATCH_HDR), (PVOID*)&out_buf, &out_len);
    if (!NT_SUCCESS(st) || out_buf == NULL) {
        WdfRequestComplete(req, st);
        return;
    }

    OFG_EVENT_BATCH_HDR* hdr = (OFG_EVENT_BATCH_HDR*)out_buf;
    hdr->event_count = 0;
    hdr->dropped_events = (uint32_t)InterlockedExchange(&g_Ofg.dropped_events, 0);
    hdr->kernel_qpc_ticks = (uint64_t)KeQueryInterruptTime();

    size_t offset = sizeof(OFG_EVENT_BATCH_HDR);
    LIST_ENTRY popped;
    InitializeListHead(&popped);

    KeAcquireInStackQueuedSpinLock(&g_Ofg.event_lock, &lqh);
    while (!IsListEmpty(&g_Ofg.event_list) && (offset + sizeof(OFG_EVENT_RECORD) <= out_len)) {
        PLIST_ENTRY e = RemoveHeadList(&g_Ofg.event_list);
        g_Ofg.event_list_count--;
        OFG_QUEUED_EVENT* item = CONTAINING_RECORD(e, OFG_QUEUED_EVENT, list_entry);
        RtlCopyMemory(out_buf + offset, &item->rec, sizeof(OFG_EVENT_RECORD));
        offset += sizeof(OFG_EVENT_RECORD);
        hdr->event_count++;
        InsertTailList(&popped, e);
    }
    KeReleaseInStackQueuedSpinLock(&lqh);

    while (!IsListEmpty(&popped)) {
        PLIST_ENTRY e = RemoveHeadList(&popped);
        OfgFreeNx(CONTAINING_RECORD(e, OFG_QUEUED_EVENT, list_entry));
    }

    WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, offset);
}

VOID OfgClearQueuedEvents(VOID) {
    LIST_ENTRY to_free;
    InitializeListHead(&to_free);
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.event_lock, &lqh);
    while (!IsListEmpty(&g_Ofg.event_list)) {
        InsertTailList(&to_free, RemoveHeadList(&g_Ofg.event_list));
    }
    g_Ofg.event_list_count = 0;
    KeReleaseInStackQueuedSpinLock(&lqh);

    while (!IsListEmpty(&to_free)) {
        OfgFreeNx(CONTAINING_RECORD(RemoveHeadList(&to_free), OFG_QUEUED_EVENT, list_entry));
    }
}

static VOID CompleteSinglePending(
    _In_ OFG_PENDING_CLASSIFY* entry,
    _In_ uint32_t action,
    _In_ uint32_t target_proxy_pid,
    _In_reads_opt_(28) const uint8_t* redirect_addr) {
    FWPS_CLASSIFY_OUT0 out = { 0 };
    out.actionType = (action == 1U) ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;

    if (action == 2U && redirect_addr != NULL) {
        FWPS_CONNECT_REQUEST0* conn_req = NULL;
        NTSTATUS st = FwpsAcquireWritableLayerDataPointer0(
            entry->classify_handle, entry->filter_id, 0, (PVOID*)&conn_req, &out);
        if (NT_SUCCESS(st) && conn_req != NULL) {
            conn_req->localRedirectHandle = g_Ofg.redirect_handle;
            conn_req->localRedirectTargetPID = target_proxy_pid;

            /* WFP takes ownership of localRedirectContext buffer once applied */
            OFG_REDIRECT_CONTEXT* rctx = (OFG_REDIRECT_CONTEXT*)ExAllocatePool2(
                POOL_FLAG_NON_PAGED, sizeof(OFG_REDIRECT_CONTEXT), OFG_POOL_TAG);
            if (rctx != NULL) {
                RtlZeroMemory(rctx, sizeof(OFG_REDIRECT_CONTEXT));
                rctx->magic = OFG_REDIRECT_CTX_MAGIC;
                rctx->version = 1;
                rctx->endpoint_id = entry->endpoint_id;
                rctx->pid = entry->pid;
                rctx->ip_family = entry->ip_family;
                if (entry->ip_family == AF_INET) {
                    const SOCKADDR_IN* rsin = (const SOCKADDR_IN*)entry->remote_addr;
                    const SOCKADDR_IN* lsin = (const SOCKADDR_IN*)entry->local_addr;
                    RtlCopyMemory(rctx->orig_dst_ip, &rsin->sin_addr, 4);
                    rctx->orig_dst_port = RtlUshortByteSwap(rsin->sin_port);
                    RtlCopyMemory(rctx->orig_local_ip, &lsin->sin_addr, 4);
                    rctx->orig_local_port = RtlUshortByteSwap(lsin->sin_port);
                } else {
                    const SOCKADDR_IN6* rsin6 = (const SOCKADDR_IN6*)entry->remote_addr;
                    const SOCKADDR_IN6* lsin6 = (const SOCKADDR_IN6*)entry->local_addr;
                    RtlCopyMemory(rctx->orig_dst_ip, &rsin6->sin6_addr, 16);
                    rctx->orig_dst_port = RtlUshortByteSwap(rsin6->sin6_port);
                    RtlCopyMemory(rctx->orig_local_ip, &lsin6->sin6_addr, 16);
                    rctx->orig_local_port = RtlUshortByteSwap(lsin6->sin6_port);
                }
                OfgProcLookupBasename(entry->pid, rctx->proc_basename, &rctx->proc_create_time);
                conn_req->localRedirectContext = rctx;
                conn_req->localRedirectContextSize = sizeof(OFG_REDIRECT_CONTEXT);
            }

            if (entry->ip_family == AF_INET) {
                RtlCopyMemory(&conn_req->remoteAddressAndPort, redirect_addr, sizeof(SOCKADDR_IN));
            } else {
                RtlCopyMemory(&conn_req->remoteAddressAndPort, redirect_addr, sizeof(SOCKADDR_IN6));
            }
            FwpsApplyModifiedLayerData0(entry->classify_handle, conn_req, 0);
            out.actionType = FWP_ACTION_PERMIT;
        }
    }

    FwpsCompleteClassify0(entry->classify_handle, 0, &out);
    FwpsReleaseClassifyHandle0(entry->classify_handle);
    OfgFreeNx(entry);
}

VOID OfgDrainPendingClassifiesPermit(VOID) {
    LIST_ENTRY drained;
    InitializeListHead(&drained);
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.pend_lock, &lqh);
    while (!IsListEmpty(&g_Ofg.pending_list)) {
        InsertTailList(&drained, RemoveHeadList(&g_Ofg.pending_list));
    }
    InterlockedExchange(&g_Ofg.pending_count, 0);
    KeReleaseInStackQueuedSpinLock(&lqh);

    while (!IsListEmpty(&drained)) {
        OFG_PENDING_CLASSIFY* entry = CONTAINING_RECORD(RemoveHeadList(&drained), OFG_PENDING_CLASSIFY, list_entry);
        CompleteSinglePending(entry, 0U, 0, NULL);
    }
}

NTSTATUS OfgCompletePendingVerdict(_In_ const OFG_VERDICT_IOCTL* verdict) {
    OFG_PENDING_CLASSIFY* found = NULL;
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.pend_lock, &lqh);
    for (PLIST_ENTRY cur = g_Ofg.pending_list.Flink; cur != &g_Ofg.pending_list; cur = cur->Flink) {
        OFG_PENDING_CLASSIFY* p = CONTAINING_RECORD(cur, OFG_PENDING_CLASSIFY, list_entry);
        if (p->classify_id == verdict->classify_id) {
            RemoveEntryList(&p->list_entry);
            InterlockedDecrement(&g_Ofg.pending_count);
            found = p;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);

    if (found == NULL) {
        return STATUS_NOT_FOUND;
    }
    CompleteSinglePending(found, verdict->action, verdict->target_proxy_pid, verdict->redirect_addr);
    return STATUS_SUCCESS;
}

VOID NTAPI OfgClassifyConnectRedirect(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    if (InterlockedCompareExchange(&g_Ofg.session_state, 0, 0) != OFG_STATE_ACTIVE) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    uint32_t pid = 0;
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        pid = (uint32_t)inMetaValues->processId;
    }
    if (pid == 0 || pid == 4 || OfgIsExemptPid(pid)) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    /* 4-state chain anti-loopback check */
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE)) {
        FWPS_CONNECTION_REDIRECT_STATE rstate = FwpsQueryConnectionRedirectState0(
            inMetaValues->redirectRecords, g_Ofg.redirect_handle, NULL);
        if (rstate == FWPS_CONNECTION_REDIRECTED_BY_SELF ||
            rstate == FWPS_CONNECTION_PREVIOUSLY_REDIRECTED_BY_SELF) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
    }

    BOOLEAN is_v4 = (inFixedValues->layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V4);
    uint8_t proto = is_v4
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL].value.uint8
        : inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_TCP) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    /* P0-SEC-02: Isolate by target user SID so SYSTEM/Session 0/other users are never intercepted */
    UINT32 user_field = is_v4
        ? FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_USER_ID
        : FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_USER_ID;
    if (!OfgMatchesTargetUserSid(inFixedValues, user_field)) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    /* Fast-PERMIT traffic already targeting our own local proxy port on loopback (IPv4 & IPv6) */
    BOOLEAN is_loopback_dst = FALSE;
    if (is_v4) {
        UINT32 dst_ip = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        UINT16 dst_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16;
        if ((dst_ip >> 24) == 127U) {
            is_loopback_dst = TRUE;
            if (g_Ofg.session_cfg.local_tcp_v4_port != 0 && dst_port == g_Ofg.session_cfg.local_tcp_v4_port) {
                classifyOut->actionType = FWP_ACTION_PERMIT;
                return;
            }
        }
    } else {
        const UINT8* dst_ip6 = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16;
        UINT16 dst_port6 = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16;
        BOOLEAN is_v6_loopback = TRUE;
        for (int b = 0; b < 15; ++b) {
            if (dst_ip6[b] != 0) { is_v6_loopback = FALSE; break; }
        }
        if (is_v6_loopback && dst_ip6[15] == 1) {
            is_loopback_dst = TRUE;
            if (g_Ofg.session_cfg.local_tcp_v6_port != 0 && dst_port6 == g_Ofg.session_cfg.local_tcp_v6_port) {
                classifyOut->actionType = FWP_ACTION_PERMIT;
                return;
            }
        }
    }

    /* Kernel fast-path ruleset evaluation (zero FwpsPendClassify0 / zero userland RTT!) */
    uint32_t kact = OfgEvaluateKernelRules(pid, IPPROTO_TCP);
    if (kact == OFG_KRULE_PERMIT) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }
    if (kact == OFG_KRULE_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        return;
    }
    if (kact == OFG_KRULE_REDIRECT_FAST) {
        if (is_loopback_dst) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
        uint16_t redir_port = 0;
        uint32_t proxy_pid = 0;
        KLOCK_QUEUE_HANDLE clqh;
        KeAcquireInStackQueuedSpinLock(&g_Ofg.config_lock, &clqh);
        redir_port = is_v4 ? g_Ofg.session_cfg.local_tcp_v4_port : g_Ofg.session_cfg.local_tcp_v6_port;
        proxy_pid = g_Ofg.session_cfg.target_proxy_pid;
        KeReleaseInStackQueuedSpinLock(&clqh);

        if (redir_port == 0 || proxy_pid == 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }

        OFG_REDIRECT_CONTEXT* rctx = (OFG_REDIRECT_CONTEXT*)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, sizeof(OFG_REDIRECT_CONTEXT), OFG_POOL_TAG);
        if (rctx == NULL) {
            InterlockedIncrement(&g_Ofg.pool_failopen_count);
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
        RtlZeroMemory(rctx, sizeof(OFG_REDIRECT_CONTEXT));
        rctx->magic = OFG_REDIRECT_CTX_MAGIC;
        rctx->version = 1;
        rctx->endpoint_id = (uint64_t)InterlockedIncrement64(&g_Ofg.next_endpoint_id);
        rctx->pid = pid;
        rctx->ip_family = is_v4 ? AF_INET : AF_INET6;
        if (is_v4) {
            UINT32 rip = RtlUlongByteSwap(inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.uint32);
            UINT32 lip = RtlUlongByteSwap(inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_ADDRESS].value.uint32);
            RtlCopyMemory(rctx->orig_dst_ip, &rip, 4);
            rctx->orig_dst_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16;
            RtlCopyMemory(rctx->orig_local_ip, &lip, 4);
            rctx->orig_local_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_PORT].value.uint16;
        } else {
            RtlCopyMemory(rctx->orig_dst_ip,
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16, 16);
            rctx->orig_dst_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16;
            RtlCopyMemory(rctx->orig_local_ip,
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_ADDRESS].value.byteArray16->byteArray16, 16);
            rctx->orig_local_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_PORT].value.uint16;
        }
        OfgProcLookupBasename(pid, rctx->proc_basename, &rctx->proc_create_time);

        UINT64 ch = 0;
        NTSTATUS st = FwpsAcquireClassifyHandle0((void*)classifyContext, 0, &ch);
        if (!NT_SUCCESS(st)) {
            ExFreePoolWithTag(rctx, OFG_POOL_TAG);
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }

        FWPS_CONNECT_REQUEST0* conn_req = NULL;
        st = FwpsAcquireWritableLayerDataPointer0(ch, filter->filterId, 0, (PVOID*)&conn_req, classifyOut);
        if (!NT_SUCCESS(st) || conn_req == NULL) {
            FwpsReleaseClassifyHandle0(ch);
            ExFreePoolWithTag(rctx, OFG_POOL_TAG);
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }

        conn_req->localRedirectHandle = g_Ofg.redirect_handle;
        conn_req->localRedirectTargetPID = proxy_pid;
        conn_req->localRedirectContext = rctx;
        conn_req->localRedirectContextSize = sizeof(OFG_REDIRECT_CONTEXT);

        if (is_v4) {
            SOCKADDR_IN* sin = (SOCKADDR_IN*)&conn_req->remoteAddressAndPort;
            RtlZeroMemory(sin, sizeof(*sin));
            sin->sin_family = AF_INET;
            sin->sin_addr.S_un.S_addr = RtlUlongByteSwap(0x7F000001U); /* 127.0.0.1 */
            sin->sin_port = RtlUshortByteSwap(redir_port);
        } else {
            SOCKADDR_IN6* sin6 = (SOCKADDR_IN6*)&conn_req->remoteAddressAndPort;
            RtlZeroMemory(sin6, sizeof(*sin6));
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr.u.Byte[15] = 1; /* ::1 */
            sin6->sin6_port = RtlUshortByteSwap(redir_port);
        }

        FwpsApplyModifiedLayerData0(ch, conn_req, 0);
        FwpsReleaseClassifyHandle0(ch);
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    if (InterlockedCompareExchange(&g_Ofg.pending_count, 0, 0) >= OFG_MAX_PENDING) {
        InterlockedIncrement(&g_Ofg.pool_failopen_count);
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    UINT64 classify_handle = 0;
    NTSTATUS st = FwpsAcquireClassifyHandle0((void*)classifyContext, 0, &classify_handle);
    if (!NT_SUCCESS(st)) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    OFG_PENDING_CLASSIFY* entry = (OFG_PENDING_CLASSIFY*)OfgAllocNx(sizeof(OFG_PENDING_CLASSIFY), OFG_BUCKET_PEND);
    if (entry == NULL) {
        FwpsReleaseClassifyHandle0(classify_handle);
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    RtlZeroMemory(entry, sizeof(OFG_PENDING_CLASSIFY));
    entry->classify_handle = classify_handle;
    entry->filter_id = filter->filterId;
    entry->layer_id = inFixedValues->layerId;
    entry->ip_family = is_v4 ? AF_INET : AF_INET6;
    entry->pid = pid;
    entry->endpoint_id = (uint64_t)InterlockedIncrement64(&g_Ofg.next_endpoint_id);
    entry->classify_id = (uint64_t)InterlockedIncrement64(&g_Ofg.next_classify_id);

    uint32_t verdict_ms = g_Ofg.session_cfg.verdict_timeout_ms;
    if (verdict_ms == 0) verdict_ms = OFG_VERDICT_TIMEOUT_DEFAULT_MS;
    entry->deadline_100ns = (uint64_t)KeQueryInterruptTime() + (uint64_t)verdict_ms * 10000ULL;

    if (is_v4) {
        WriteIpv4SockAddr(
            entry->local_addr,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_ADDRESS].value.uint32,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_PORT].value.uint16);
        WriteIpv4SockAddr(
            entry->remote_addr,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.uint32,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16);
    } else {
        WriteIpv6SockAddr(
            entry->local_addr,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_ADDRESS].value.byteArray16->byteArray16,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_PORT].value.uint16);
        WriteIpv6SockAddr(
            entry->remote_addr,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16);
    }

    st = FwpsPendClassify0(classify_handle, filter->filterId, 0, classifyOut);
    if (!NT_SUCCESS(st)) {
        FwpsReleaseClassifyHandle0(classify_handle);
        OfgFreeNx(entry);
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    classifyOut->actionType = FWP_ACTION_BLOCK;
    classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;

    OFG_EVENT_RECORD ev = { 0 };
    ev.event_type = OFG_EV_TCP_CONNECT_REQ;
    ev.flags = 1; /* REQUIRES_VERDICT */
    ev.record_bytes = sizeof(OFG_EVENT_RECORD);
    ev.endpoint_id = entry->endpoint_id;
    ev.classify_id = entry->classify_id;
    ev.pid = pid;
    ev.ip_family = entry->ip_family;
    ev.protocol = IPPROTO_TCP;
    ev.direction = 1;
    RtlCopyMemory(ev.local_addr, entry->local_addr, 28);
    RtlCopyMemory(ev.remote_addr, entry->remote_addr, 28);

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.pend_lock, &lqh);
    /* P0-WFP-01: re-verify ACTIVE under pend_lock so a concurrent Fail-Open/Stop
     * can NEVER leave a freshly pended entry orphaned in pending_list! */
    if (InterlockedCompareExchange(&g_Ofg.session_state, 0, 0) != OFG_STATE_ACTIVE) {
        KeReleaseInStackQueuedSpinLock(&lqh);
        CompleteSinglePending(entry, 0U, 0, NULL);
        return;
    }
    InsertTailList(&g_Ofg.pending_list, &entry->list_entry);
    InterlockedIncrement(&g_Ofg.pending_count);
    KeReleaseInStackQueuedSpinLock(&lqh);

    OfgEnqueueEvent(&ev);
}

VOID NTAPI OfgClassifyFlowEstablished(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

VOID NTAPI OfgClassifyEndpointClosure(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

NTSTATUS NTAPI OfgCalloutNotify(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    _In_ const GUID* filterKey,
    _Inout_ FWPS_FILTER1* filter) {
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

VOID NTAPI OfgFlowDeleteFn(_In_ UINT16 layerId, _In_ UINT32 calloutId, _In_ UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    if (flowContext != 0) {
        InterlockedDecrement(&g_Ofg.active_flows);
        OfgFreeNx((PVOID)(ULONG_PTR)flowContext);
    }
}

#endif /* _KERNEL_MODE */
