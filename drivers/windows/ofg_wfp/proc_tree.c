/*
 * Clean-room process tree tracker (PsSetCreateProcessNotifyRoutineEx).
 * Requires /INTEGRITYCHECK linker flag. Caches NT path & basename at PASSIVE_LEVEL
 * so DISPATCH_LEVEL classifyFn lookups never touch paged memory.
 */

#include "ofg_wfp.h"

#ifdef _KERNEL_MODE

static ULONG ProcHash(_In_ uint32_t pid) {
    return (pid >> 2) & (OFG_PROC_HASH_BUCKETS - 1);
}

static VOID CopyUnicodeSlice(_In_opt_ PCUNICODE_STRING src, _Out_writes_(cap) uint16_t* dst, _In_ size_t cap) {
    RtlZeroMemory(dst, cap * sizeof(uint16_t));
    if (src == NULL || src->Buffer == NULL || src->Length == 0 || cap <= 1) return;
    size_t chars = src->Length / sizeof(WCHAR);
    if (chars >= cap) chars = cap - 1;
    RtlCopyMemory(dst, src->Buffer, chars * sizeof(uint16_t));
    dst[chars] = 0;
}

static VOID ExtractBasename(_In_opt_ PCUNICODE_STRING src, _Out_writes_(64) uint16_t out_name[64]) {
    RtlZeroMemory(out_name, 64 * sizeof(uint16_t));
    if (src == NULL || src->Buffer == NULL || src->Length == 0) return;
    size_t chars = src->Length / sizeof(WCHAR);
    size_t start = 0;
    for (size_t i = chars; i > 0; --i) {
        if (src->Buffer[i - 1] == L'\\' || src->Buffer[i - 1] == L'/') {
            start = i;
            break;
        }
    }
    size_t len = chars - start;
    if (len >= 64) len = 63;
    RtlCopyMemory(out_name, &src->Buffer[start], len * sizeof(uint16_t));
    out_name[len] = 0;
}

static VOID OfgProcessNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo) {
    uint32_t pid = (uint32_t)(ULONG_PTR)ProcessId;
    uint64_t create_time = (uint64_t)PsGetProcessCreateTimeQuadPart(Process);
    ULONG bucket = ProcHash(pid);

    if (CreateInfo != NULL) {
        OFG_PROC_ENTRY* node = (OFG_PROC_ENTRY*)OfgAllocNx(sizeof(OFG_PROC_ENTRY), OFG_BUCKET_PROC);
        if (node == NULL) return;
        RtlZeroMemory(node, sizeof(OFG_PROC_ENTRY));
        node->pid = pid;
        node->parent_pid = (uint32_t)(ULONG_PTR)CreateInfo->ParentProcessId;
        node->create_time_100ns = create_time;
        node->alive = 1;
        CopyUnicodeSlice(CreateInfo->ImageFileName, node->nt_path, 260);
        ExtractBasename(CreateInfo->ImageFileName, node->basename);

        KLOCK_QUEUE_HANDLE lqh;
        KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);

        /* Inherit parent rule synchronously before child main thread runs */
        ULONG pbucket = ProcHash(node->parent_pid);
        for (PLIST_ENTRY cur = g_Ofg.proc_buckets[pbucket].Flink;
             cur != &g_Ofg.proc_buckets[pbucket];
             cur = cur->Flink) {
            OFG_PROC_ENTRY* p = CONTAINING_RECORD(cur, OFG_PROC_ENTRY, list_entry);
            if (p->pid == node->parent_pid && p->alive) {
                node->inherited_rule_id = p->inherited_rule_id;
                break;
            }
        }

        InsertHeadList(&g_Ofg.proc_buckets[bucket], &node->list_entry);
        KeReleaseInStackQueuedSpinLock(&lqh);
    } else {
        OFG_PROC_ENTRY* to_free = NULL;
        KLOCK_QUEUE_HANDLE lqh;
        KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);
        for (PLIST_ENTRY cur = g_Ofg.proc_buckets[bucket].Flink;
             cur != &g_Ofg.proc_buckets[bucket];
             cur = cur->Flink) {
            OFG_PROC_ENTRY* p = CONTAINING_RECORD(cur, OFG_PROC_ENTRY, list_entry);
            if (p->pid == pid && p->create_time_100ns == create_time) {
                RemoveEntryList(&p->list_entry);
                to_free = p;
                break;
            }
        }
        KeReleaseInStackQueuedSpinLock(&lqh);
        if (to_free != NULL) {
            OfgFreeNx(to_free);
        }
    }
}

NTSTATUS OfgProcTreeInit(VOID) {
    for (ULONG i = 0; i < OFG_PROC_HASH_BUCKETS; ++i) {
        InitializeListHead(&g_Ofg.proc_buckets[i]);
    }
    NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(OfgProcessNotifyEx, FALSE);
    if (NT_SUCCESS(status)) {
        g_Ofg.proc_notify_registered = TRUE;
    }
    return status;
}

VOID OfgProcTreeCleanup(VOID) {
    if (g_Ofg.proc_notify_registered) {
        PsSetCreateProcessNotifyRoutineEx(OfgProcessNotifyEx, TRUE);
        g_Ofg.proc_notify_registered = FALSE;
    }
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);
    for (ULONG i = 0; i < OFG_PROC_HASH_BUCKETS; ++i) {
        while (!IsListEmpty(&g_Ofg.proc_buckets[i])) {
            PLIST_ENTRY e = RemoveHeadList(&g_Ofg.proc_buckets[i]);
            OFG_PROC_ENTRY* p = CONTAINING_RECORD(e, OFG_PROC_ENTRY, list_entry);
            KeReleaseInStackQueuedSpinLock(&lqh);
            OfgFreeNx(p);
            KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
}

BOOLEAN OfgProcLookupBasename(_In_ uint32_t pid, _Out_writes_(64) uint16_t out_name[64], _Out_ uint64_t* out_create_time) {
    RtlZeroMemory(out_name, 64 * sizeof(uint16_t));
    *out_create_time = 0;
    ULONG bucket = ProcHash(pid);
    BOOLEAN found = FALSE;

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);
    for (PLIST_ENTRY cur = g_Ofg.proc_buckets[bucket].Flink;
         cur != &g_Ofg.proc_buckets[bucket];
         cur = cur->Flink) {
        OFG_PROC_ENTRY* p = CONTAINING_RECORD(cur, OFG_PROC_ENTRY, list_entry);
        if (p->pid == pid && p->alive) {
            RtlCopyMemory(out_name, p->basename, 64 * sizeof(uint16_t));
            *out_create_time = p->create_time_100ns;
            found = TRUE;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
    return found;
}

BOOLEAN OfgProcQueryPath(_In_ uint32_t pid, _Out_ OFG_QUERY_PROC_RESP* out_resp) {
    ULONG bucket = ProcHash(pid);
    BOOLEAN found = FALSE;

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);
    for (PLIST_ENTRY cur = g_Ofg.proc_buckets[bucket].Flink;
         cur != &g_Ofg.proc_buckets[bucket];
         cur = cur->Flink) {
        OFG_PROC_ENTRY* p = CONTAINING_RECORD(cur, OFG_PROC_ENTRY, list_entry);
        if (p->pid == pid && p->alive) {
            RtlCopyMemory(out_resp->nt_path, p->nt_path, 260 * sizeof(uint16_t));
            uint32_t len = 0;
            while (len < 259 && out_resp->nt_path[len] != 0) ++len;
            out_resp->path_chars = len;
            out_resp->found = 1;
            found = TRUE;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
    return found;
}

BOOLEAN OfgIsExemptPid(_In_ uint32_t pid) {
    BOOLEAN exempt = FALSE;
    uint64_t live_ct = 0;
    uint16_t dummy_name[64];
    (VOID)OfgProcLookupBasename(pid, dummy_name, &live_ct);

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.config_lock, &lqh);
    if (pid == g_Ofg.session_cfg.target_proxy_pid && pid != 0) {
        exempt = TRUE;
    } else {
        uint32_t n = g_Ofg.session_cfg.exempt_pid_count;
        if (n > 16) n = 16;
        for (uint32_t i = 0; i < n; ++i) {
            if (g_Ofg.session_cfg.exempt_pids[i].pid == pid) {
                uint64_t want_ct = g_Ofg.session_cfg.exempt_pids[i].create_time_100ns;
                if (want_ct == 0 || live_ct == 0 || want_ct == live_ct) {
                    exempt = TRUE;
                    break;
                }
            }
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
    return exempt;
}

#endif /* _KERNEL_MODE */
