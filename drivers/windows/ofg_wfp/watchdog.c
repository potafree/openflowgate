/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * 25 ms WDFTIMER watchdog: Fail-Open when the daemon heartbeat is older than
 * heartbeat_timeout_ms (50..5000 ms, default 1000 ms), and PERMIT any pended
 * classify whose verdict deadline (default 50 ms) has passed.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

VOID OfgWatchdogTouch(VOID) {
    InterlockedExchange64(&g_Ofg.last_heartbeat_100ns, (LONG64)KeQueryInterruptTime());
}

static VOID OfgEvtWatchdogTimer(_In_ WDFTIMER Timer) {
    UNREFERENCED_PARAMETER(Timer);

    uint64_t now = (uint64_t)KeQueryInterruptTime();
    LONG state = InterlockedCompareExchange(&g_Ofg.session_state, 0, 0);
    if (state == OFG_STATE_ACTIVE) {
        uint64_t last = (uint64_t)InterlockedCompareExchange64(&g_Ofg.last_heartbeat_100ns, 0, 0);
        uint32_t hb_ms;
        KLOCK_QUEUE_HANDLE clqh;
        KeAcquireInStackQueuedSpinLock(&g_Ofg.config_lock, &clqh);
        hb_ms = g_Ofg.session_cfg.heartbeat_timeout_ms;
        KeReleaseInStackQueuedSpinLock(&clqh);
        if (hb_ms < OFG_HEARTBEAT_MIN_MS) hb_ms = OFG_HEARTBEAT_DEFAULT_MS;
        if (hb_ms > OFG_HEARTBEAT_MAX_MS) hb_ms = OFG_HEARTBEAT_MAX_MS;

        if (now > last && (now - last) > ((uint64_t)hb_ms * 10000ULL)) {
            OfgTriggerFailOpen(TRUE);
            return;
        }
    }

    /* Sweep pending_list whenever pending_count > 0, in every state. This is
     * also the only completion path for classifies that were queued while the
     * session was leaving ACTIVE (classifyFn never completes them inline). */
    if (InterlockedCompareExchange(&g_Ofg.pending_count, 0, 0) == 0) {
        return;
    }

    LIST_ENTRY expired;
    InitializeListHead(&expired);
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.pend_lock, &lqh);
    BOOLEAN force_drain = (InterlockedCompareExchange(&g_Ofg.session_state, 0, 0) != OFG_STATE_ACTIVE);
    PLIST_ENTRY cur = g_Ofg.pending_list.Flink;
    while (cur != &g_Ofg.pending_list) {
        PLIST_ENTRY next = cur->Flink;
        OFG_PENDING_CLASSIFY* p = CONTAINING_RECORD(cur, OFG_PENDING_CLASSIFY, list_entry);
        if (force_drain || now >= p->deadline_100ns) {
            RemoveEntryList(cur);
            InterlockedDecrement(&g_Ofg.pending_count);
            InsertTailList(&expired, cur);
        }
        cur = next;
    }
    KeReleaseInStackQueuedSpinLock(&lqh);

    while (!IsListEmpty(&expired)) {
        OFG_PENDING_CLASSIFY* p = CONTAINING_RECORD(RemoveHeadList(&expired), OFG_PENDING_CLASSIFY, list_entry);
        FWPS_CLASSIFY_OUT0 out = { 0 };
        out.actionType = FWP_ACTION_PERMIT;
        FwpsCompleteClassify0(p->classify_handle, 0, &out);
        FwpsReleaseClassifyHandle0(p->classify_handle);
        OfgFreeNx(p);
    }
}

NTSTATUS OfgWatchdogInit(_In_ WDFDEVICE device) {
    WDF_TIMER_CONFIG tcfg;
    WDF_TIMER_CONFIG_INIT_PERIODIC(&tcfg, OfgEvtWatchdogTimer, 25);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;

    NTSTATUS status = WdfTimerCreate(&tcfg, &attrs, &g_Ofg.watchdog_timer);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    OfgWatchdogTouch();
    WdfTimerStart(g_Ofg.watchdog_timer, WDF_REL_TIMEOUT_IN_MS(25));
    return STATUS_SUCCESS;
}

#endif /* _KERNEL_MODE */
