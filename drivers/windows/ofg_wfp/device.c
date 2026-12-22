/*
 * Control WDFDEVICE, SDDL access control, Inverted Call queues & <2ms EvtFileCleanup Fail-Open.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

DECLARE_CONST_UNICODE_STRING(g_OfgDeviceName, OFG_DEVICE_NAME_W);
DECLARE_CONST_UNICODE_STRING(g_OfgDosDeviceName, OFG_DOS_DEVICE_NAME_W);
DECLARE_CONST_UNICODE_STRING(g_OfgDeviceSddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

VOID OfgTriggerFailOpen(_In_ BOOLEAN purge_pending_irps) {
    InterlockedExchange(&g_Ofg.session_state, OFG_STATE_FAIL_OPEN);
    if (purge_pending_irps && g_Ofg.event_pend_queue != NULL) {
        WdfIoQueuePurge(g_Ofg.event_pend_queue, WDF_NO_EVENT_CALLBACK, WDF_NO_CONTEXT);
    }
    OfgDrainPendingClassifiesPermit();
    OfgClearQueuedEvents();
    OfgUdpClearEndpoints();
}

static VOID OfgEvtFileCreate(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _In_ WDFFILEOBJECT FileObject) {
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(FileObject);

#ifdef _WIN64
    if (IoIs32bitProcess(WdfRequestWdmGetIrp(Request))) {
        WdfRequestComplete(Request, STATUS_NOT_SUPPORTED);
        return;
    }
#endif
    if (g_Ofg.event_pend_queue != NULL) {
        WdfIoQueueStart(g_Ofg.event_pend_queue);
    }
    WdfRequestComplete(Request, STATUS_SUCCESS);
}

static VOID OfgEvtFileCleanup(_In_ WDFFILEOBJECT FileObject) {
    UNREFERENCED_PARAMETER(FileObject);
    /* <2ms instant Fail-Open when userland daemon exits or crashes (taskkill /F) */
    OfgTriggerFailOpen(TRUE);
}

static VOID OfgEvtFileClose(_In_ WDFFILEOBJECT FileObject) {
    UNREFERENCED_PARAMETER(FileObject);
    InterlockedExchange(&g_Ofg.session_state, OFG_STATE_STANDBY);
}

static VOID OfgEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode) {
    UNREFERENCED_PARAMETER(Queue);

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    SIZE_T info_bytes = 0;

    switch (IoControlCode) {
        case IOCTL_OFG_GET_VERSION: {
            uint32_t* out_ver = NULL;
            if (OutputBufferLength < sizeof(uint32_t)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(uint32_t), (PVOID*)&out_ver, NULL);
            if (NT_SUCCESS(status)) {
                *out_ver = OFG_ABI_VERSION;
                info_bytes = sizeof(uint32_t);
            }
            break;
        }

        case IOCTL_OFG_SESSION_START: {
            OFG_SESSION_CONFIG* in_cfg = NULL;
            if (InputBufferLength < sizeof(OFG_SESSION_CONFIG)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(OFG_SESSION_CONFIG), (PVOID*)&in_cfg, NULL);
            if (!NT_SUCCESS(status)) break;
            if (in_cfg->abi_version != OFG_ABI_VERSION) {
                status = STATUS_REVISION_MISMATCH;
                break;
            }

            KLOCK_QUEUE_HANDLE lqh;
            KeAcquireInStackQueuedSpinLock(&g_Ofg.config_lock, &lqh);
            RtlCopyMemory(&g_Ofg.session_cfg, in_cfg, sizeof(OFG_SESSION_CONFIG));
            if (g_Ofg.session_cfg.heartbeat_timeout_ms < OFG_HEARTBEAT_MIN_MS) {
                g_Ofg.session_cfg.heartbeat_timeout_ms = OFG_HEARTBEAT_MIN_MS;
            } else if (g_Ofg.session_cfg.heartbeat_timeout_ms > OFG_HEARTBEAT_MAX_MS) {
                g_Ofg.session_cfg.heartbeat_timeout_ms = OFG_HEARTBEAT_MAX_MS;
            }
            if (g_Ofg.session_cfg.verdict_timeout_ms == 0) {
                g_Ofg.session_cfg.verdict_timeout_ms = OFG_VERDICT_TIMEOUT_DEFAULT_MS;
            }
            if (g_Ofg.session_cfg.exempt_pid_count > 16) {
                g_Ofg.session_cfg.exempt_pid_count = 16;
            }
            if (g_Ofg.session_cfg.target_user_sid_len > OFG_MAX_USER_SID_BYTES) {
                g_Ofg.session_cfg.target_user_sid_len = OFG_MAX_USER_SID_BYTES;
            }
            KeReleaseInStackQueuedSpinLock(&lqh);

            OfgWatchdogTouch();
            InterlockedExchange(&g_Ofg.session_state, OFG_STATE_ACTIVE);
            status = STATUS_SUCCESS;
            break;
        }

        case IOCTL_OFG_SESSION_STOP: {
            InterlockedExchange(&g_Ofg.session_state, OFG_STATE_STANDBY);
            {
                KLOCK_QUEUE_HANDLE rlqh;
                KeAcquireInStackQueuedSpinLock(&g_Ofg.rule_lock, &rlqh);
                g_Ofg.ruleset_active = 0;
                g_Ofg.ruleset_count = 0;
                KeReleaseInStackQueuedSpinLock(&rlqh);
            }
            OfgDrainPendingClassifiesPermit();
            OfgClearQueuedEvents();
            OfgUdpClearEndpoints();
            status = STATUS_SUCCESS;
            break;
        }

        case IOCTL_OFG_SET_RULESET: {
            OFG_RULESET_HEADER* hdr = NULL;
            size_t actual_len = 0;
            if (InputBufferLength < sizeof(OFG_RULESET_HEADER)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(OFG_RULESET_HEADER), (PVOID*)&hdr, &actual_len);
            if (!NT_SUCCESS(status)) break;
            if (hdr->rule_count > OFG_MAX_RULES) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            size_t need = sizeof(OFG_RULESET_HEADER) + (size_t)hdr->rule_count * sizeof(OFG_KERNEL_RULE);
            if (actual_len < need) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            const OFG_KERNEL_RULE* rules = (const OFG_KERNEL_RULE*)(hdr + 1);
            KLOCK_QUEUE_HANDLE rlqh;
            KeAcquireInStackQueuedSpinLock(&g_Ofg.rule_lock, &rlqh);
            g_Ofg.ruleset_default_action = hdr->default_action;
            g_Ofg.ruleset_flags = hdr->flags;
            g_Ofg.ruleset_count = hdr->rule_count;
            if (hdr->rule_count > 0) {
                RtlCopyMemory(g_Ofg.ruleset, rules, (size_t)hdr->rule_count * sizeof(OFG_KERNEL_RULE));
            }
            g_Ofg.ruleset_active = 1;
            KeReleaseInStackQueuedSpinLock(&rlqh);
            OfgWatchdogTouch();
            status = STATUS_SUCCESS;
            break;
        }

        case IOCTL_OFG_SEED_PROCESSES: {
            OFG_SEED_PROCS_HEADER* hdr = NULL;
            size_t actual_len = 0;
            if (InputBufferLength < sizeof(OFG_SEED_PROCS_HEADER)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(OFG_SEED_PROCS_HEADER), (PVOID*)&hdr, &actual_len);
            if (!NT_SUCCESS(status)) break;
            if (hdr->count > 2048U) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            size_t need = sizeof(OFG_SEED_PROCS_HEADER) + (size_t)hdr->count * sizeof(OFG_SEED_PROC_ITEM);
            if (actual_len < need) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            const OFG_SEED_PROC_ITEM* items = (const OFG_SEED_PROC_ITEM*)(hdr + 1);
            for (uint32_t i = 0; i < hdr->count; ++i) {
                OfgProcSeedProcess(&items[i]);
            }
            OfgWatchdogTouch();
            status = STATUS_SUCCESS;
            break;
        }

        case IOCTL_OFG_HEARTBEAT: {
            OfgWatchdogTouch();
            status = STATUS_SUCCESS;
            break;
        }

        case IOCTL_OFG_GET_STATS: {
            OFG_KERNEL_STATS* out_st = NULL;
            if (OutputBufferLength < sizeof(OFG_KERNEL_STATS)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(OFG_KERNEL_STATS), (PVOID*)&out_st, NULL);
            if (NT_SUCCESS(status)) {
                out_st->session_state = (uint32_t)InterlockedCompareExchange(&g_Ofg.session_state, 0, 0);
                out_st->active_flows = (uint32_t)InterlockedCompareExchange(&g_Ofg.active_flows, 0, 0);
                out_st->pending_classifies = (uint32_t)InterlockedCompareExchange(&g_Ofg.pending_count, 0, 0);
                out_st->pool_failopen_count = (uint32_t)InterlockedCompareExchange(&g_Ofg.pool_failopen_count, 0, 0);
                out_st->pool_proc_bytes = (uint64_t)InterlockedCompareExchange64(&g_Ofg.pool_proc_bytes, 0, 0);
                out_st->pool_flow_bytes = (uint64_t)InterlockedCompareExchange64(&g_Ofg.pool_flow_bytes, 0, 0);
                out_st->pool_pend_bytes = (uint64_t)InterlockedCompareExchange64(&g_Ofg.pool_pend_bytes, 0, 0);
                out_st->total_pool_bytes = (uint64_t)InterlockedCompareExchange64(&g_Ofg.total_pool_bytes, 0, 0);
                info_bytes = sizeof(OFG_KERNEL_STATS);
            }
            break;
        }

        case IOCTL_OFG_QUERY_PROC_PATH: {
            OFG_QUERY_PROC_REQ* req = NULL;
            OFG_QUERY_PROC_RESP* resp = NULL;
            if (InputBufferLength < sizeof(OFG_QUERY_PROC_REQ) || OutputBufferLength < sizeof(OFG_QUERY_PROC_RESP)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(OFG_QUERY_PROC_REQ), (PVOID*)&req, NULL);
            if (!NT_SUCCESS(status)) break;
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(OFG_QUERY_PROC_RESP), (PVOID*)&resp, NULL);
            if (!NT_SUCCESS(status)) break;
            RtlZeroMemory(resp, sizeof(OFG_QUERY_PROC_RESP));
            OfgProcQueryPath(req->pid, resp);
            info_bytes = sizeof(OFG_QUERY_PROC_RESP);
            status = STATUS_SUCCESS;
            break;
        }

        case IOCTL_OFG_DEQUEUE_EVENTS: {
            if (OutputBufferLength < sizeof(OFG_EVENT_BATCH_HDR) + sizeof(OFG_EVENT_RECORD)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            OfgWatchdogTouch();
            status = WdfRequestForwardToIoQueue(Request, g_Ofg.event_pend_queue);
            if (NT_SUCCESS(status)) {
                OfgPumpEventsToWaitingIrp();
                return; /* Request owned by event_pend_queue */
            }
            break;
        }

        case IOCTL_OFG_SUBMIT_VERDICT: {
            OFG_VERDICT_IOCTL* in_v = NULL;
            if (InputBufferLength < sizeof(OFG_VERDICT_IOCTL)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(OFG_VERDICT_IOCTL), (PVOID*)&in_v, NULL);
            if (!NT_SUCCESS(status)) break;
            OfgWatchdogTouch();
            status = OfgCompletePendingVerdict(in_v);
            break;
        }

        case IOCTL_OFG_UDP_INJECT_SEND:
        case IOCTL_OFG_UDP_INJECT_RECV: {
            OFG_UDP_INJECT_IOCTL* in_u = NULL;
            size_t actual_len = 0;
            if (InputBufferLength < sizeof(OFG_UDP_INJECT_IOCTL)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(OFG_UDP_INJECT_IOCTL), (PVOID*)&in_u, &actual_len);
            if (!NT_SUCCESS(status)) break;
            if (FIELD_OFFSET(OFG_UDP_INJECT_IOCTL, payload) + in_u->payload_len > actual_len) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            OfgWatchdogTouch();
            status = OfgUdpInjectPacket(in_u, (IoControlCode == IOCTL_OFG_UDP_INJECT_RECV) ? TRUE : FALSE);
            break;
        }

        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    WdfRequestCompleteWithInformation(Request, status, info_bytes);
}

NTSTATUS OfgCreateControlDevice(_In_ WDFDRIVER driver) {
    PWDFDEVICE_INIT dev_init = WdfControlDeviceInitAllocate(driver, &g_OfgDeviceSddl);
    if (dev_init == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WdfDeviceInitSetDeviceType(dev_init, FILE_DEVICE_NETWORK);
    WdfDeviceInitSetIoType(dev_init, WdfDeviceIoDirect);
    WdfDeviceInitSetExclusive(dev_init, TRUE);

    NTSTATUS status = WdfDeviceInitAssignName(dev_init, &g_OfgDeviceName);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(dev_init);
        return status;
    }

    WDF_FILEOBJECT_CONFIG file_cfg;
    WDF_FILEOBJECT_CONFIG_INIT(&file_cfg, OfgEvtFileCreate, OfgEvtFileClose, OfgEvtFileCleanup);
    WdfDeviceInitSetFileObjectConfig(dev_init, &file_cfg, WDF_NO_OBJECT_ATTRIBUTES);

    WDFDEVICE device = NULL;
    status = WdfDeviceCreate(&dev_init, WDF_NO_OBJECT_ATTRIBUTES, &device);
    if (!NT_SUCCESS(status)) {
        if (dev_init != NULL) WdfDeviceInitFree(dev_init);
        return status;
    }

    status = WdfDeviceCreateSymbolicLink(device, &g_OfgDosDeviceName);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG q_cfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&q_cfg, WdfIoQueueDispatchParallel);
    q_cfg.EvtIoDeviceControl = OfgEvtIoDeviceControl;
    status = WdfIoQueueCreate(device, &q_cfg, WDF_NO_OBJECT_ATTRIBUTES, &g_Ofg.control_queue);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG pend_cfg;
    WDF_IO_QUEUE_CONFIG_INIT(&pend_cfg, WdfIoQueueDispatchManual);
    status = WdfIoQueueCreate(device, &pend_cfg, WDF_NO_OBJECT_ATTRIBUTES, &g_Ofg.event_pend_queue);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_Ofg.control_device = device;
    WdfControlFinishInitializing(device);
    return STATUS_SUCCESS;
}

#endif /* _KERNEL_MODE */
