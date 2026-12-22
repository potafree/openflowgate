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

BOOLEAN OfgProcLookupRuleInfo(
    _In_ uint32_t pid,
    _Out_writes_(64) uint16_t out_name[64],
    _Out_ uint64_t* out_create_time,
    _Out_ uint32_t* out_parent_pid) {
    RtlZeroMemory(out_name, 64 * sizeof(uint16_t));
    *out_create_time = 0;
    *out_parent_pid = 0;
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
            *out_parent_pid = p->parent_pid;
            found = TRUE;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lqh);
    return found;
}

BOOLEAN OfgProcLookupBasename(_In_ uint32_t pid, _Out_writes_(64) uint16_t out_name[64], _Out_ uint64_t* out_create_time) {
    uint32_t dummy_ppid = 0;
    return OfgProcLookupRuleInfo(pid, out_name, out_create_time, &dummy_ppid);
}

VOID OfgProcSeedProcess(_In_ const OFG_SEED_PROC_ITEM* item) {
    if (item == NULL || item->pid == 0 || item->pid == 4) return;
    ULONG bucket = ProcHash(item->pid);

    OFG_PROC_ENTRY* node = (OFG_PROC_ENTRY*)OfgAllocNx(sizeof(OFG_PROC_ENTRY), OFG_BUCKET_PROC);
    if (node == NULL) return;
    RtlZeroMemory(node, sizeof(OFG_PROC_ENTRY));
    node->pid = item->pid;
    node->parent_pid = item->parent_pid;
    node->create_time_100ns = item->create_time_100ns;
    node->alive = 1;
    RtlCopyMemory(node->basename, item->basename, 63 * sizeof(uint16_t));
    node->basename[63] = 0;

    BOOLEAN duplicate = FALSE;
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.proc_lock, &lqh);
    for (PLIST_ENTRY cur = g_Ofg.proc_buckets[bucket].Flink;
         cur != &g_Ofg.proc_buckets[bucket];
         cur = cur->Flink) {
        OFG_PROC_ENTRY* p = CONTAINING_RECORD(cur, OFG_PROC_ENTRY, list_entry);
        if (p->pid == item->pid && p->alive) {
            if (p->basename[0] == 0 && node->basename[0] != 0) {
                RtlCopyMemory(p->basename, node->basename, 64 * sizeof(uint16_t));
            }
            duplicate = TRUE;
            break;
        }
    }
    if (!duplicate) {
        InsertHeadList(&g_Ofg.proc_buckets[bucket], &node->list_entry);
    }
    KeReleaseInStackQueuedSpinLock(&lqh);

    if (duplicate) {
        OfgFreeNx(node);
    }
}

static __inline uint16_t AsciiLower16(_In_ uint16_t c) {
    return (c >= (uint16_t)L'A' && c <= (uint16_t)L'Z') ? (uint16_t)(c + 32U) : c;
}

static BOOLEAN EqualsBasenameCi(_In_reads_(64) const uint16_t a[64], _In_reads_(64) const uint16_t b[64]) {
    if (a[0] == 0 || b[0] == 0) return FALSE;
    for (size_t i = 0; i < 64; ++i) {
        uint16_t ca = AsciiLower16(a[i]);
        uint16_t cb = AsciiLower16(b[i]);
        if (ca != cb) return FALSE;
        if (ca == 0) return TRUE;
    }
    return TRUE;
}

uint32_t OfgEvaluateKernelRules(_In_ uint32_t pid, _In_ uint8_t protocol) {
    /* Gather process + up to 4 ancestors without nesting proc_lock inside rule_lock */
    uint32_t chain_pids[5] = { 0 };
    uint16_t chain_names[5][64];
    RtlZeroMemory(chain_names, sizeof(chain_names));
    uint32_t depth = 0;

    uint32_t cur_pid = pid;
    for (uint32_t hop = 0; hop < 5 && cur_pid != 0 && cur_pid != 4; ++hop) {
        uint64_t ct = 0;
        uint32_t ppid = 0;
        chain_pids[depth] = cur_pid;
        BOOLEAN ok = OfgProcLookupRuleInfo(cur_pid, chain_names[depth], &ct, &ppid);
        depth++;
        if (!ok || ppid == 0 || ppid == cur_pid) break;
        cur_pid = ppid;
    }

    uint32_t action = OFG_KRULE_SYNC_VERDICT;
    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.rule_lock, &lqh);
    if (!g_Ofg.ruleset_active) {
        KeReleaseInStackQueuedSpinLock(&lqh);
        return OFG_KRULE_SYNC_VERDICT;
    }

    uint32_t check_depth = (g_Ofg.ruleset_flags & 1U) ? depth : (depth > 0 ? 1U : 0U);
    action = g_Ofg.ruleset_default_action;

    for (uint32_t i = 0; i < g_Ofg.ruleset_count; ++i) {
        const OFG_KERNEL_RULE* r = &g_Ofg.ruleset[i];
        if (r->protocol != 0 && r->protocol != protocol) continue;

        BOOLEAN matched = FALSE;
        if (r->match_kind == OFG_KMATCH_ANY) {
            matched = TRUE;
        } else if (r->match_kind == OFG_KMATCH_PID) {
            for (uint32_t d = 0; d < check_depth; ++d) {
                if (chain_pids[d] == r->pid) {
                    matched = TRUE;
                    break;
                }
            }
        } else if (r->match_kind == OFG_KMATCH_BASENAME_CI) {
            for (uint32_t d = 0; d < check_depth; ++d) {
                if (EqualsBasenameCi(chain_names[d], r->basename_ci)) {
                    matched = TRUE;
                    break;
                }
            }
        }

        if (matched) {
            action = r->action;
            break;
        }
    }

    KeReleaseInStackQueuedSpinLock(&lqh);
    return action;
}

BOOLEAN OfgMatchesTargetUserSid(_In_ const FWPS_INCOMING_VALUES0* inFixedValues, _In_ UINT32 userIdFieldIndex) {
    uint32_t want_len = 0;
    uint8_t want_sid[OFG_MAX_USER_SID_BYTES];

    KLOCK_QUEUE_HANDLE lqh;
    KeAcquireInStackQueuedSpinLock(&g_Ofg.config_lock, &lqh);
    want_len = g_Ofg.session_cfg.target_user_sid_len;
    if (want_len > OFG_MAX_USER_SID_BYTES) want_len = OFG_MAX_USER_SID_BYTES;
    if (want_len > 0) {
        RtlCopyMemory(want_sid, g_Ofg.session_cfg.target_user_sid, want_len);
    }
    KeReleaseInStackQueuedSpinLock(&lqh);

    if (want_len == 0) {
        return TRUE; /* No user SID restriction configured */
    }
    if (inFixedValues == NULL || inFixedValues->valueCount <= userIdFieldIndex) {
        return FALSE;
    }

    const FWP_VALUE0* val = &inFixedValues->incomingValue[userIdFieldIndex].value;
    if (val->type != FWP_TOKEN_ACCESS_INFORMATION_TYPE || val->tokenAccessInformation == NULL) {
        return FALSE;
    }
    const FWP_BYTE_BLOB* blob = val->tokenAccessInformation;
    if (blob->data == NULL || blob->size < sizeof(TOKEN_ACCESS_INFORMATION)) {
        return FALSE;
    }

    const TOKEN_ACCESS_INFORMATION* tai = (const TOKEN_ACCESS_INFORMATION*)blob->data;
    if (tai->SidHash == NULL || tai->SidHash->SidCount == 0 ||
        tai->SidHash->SidAttr == NULL || tai->SidHash->SidAttr[0].Sid == NULL) {
        return FALSE;
    }

    /* DISPATCH_LEVEL-safe binary SID length & byte equality (zero paged Rtl*Sid calls) */
    const uint8_t* sid_bytes = (const uint8_t*)tai->SidHash->SidAttr[0].Sid;
    if (sid_bytes[0] != 1U || sid_bytes[1] > 15U) {
        return FALSE;
    }
    uint32_t sid_len = 8U + 4U * (uint32_t)sid_bytes[1];
    if (sid_len != want_len) {
        return FALSE;
    }
    return RtlEqualMemory(sid_bytes, want_sid, want_len) ? TRUE : FALSE;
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
