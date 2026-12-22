// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace ofg {

// Correctness-first, bounded-memory, lock-striped (PID, CreateTime) process path cache.
//
// Invariant: NEVER key by PID alone! Windows reuses PIDs rapidly after process exit.
// Every cache entry is tagged by the exact (uint32_t pid, uint64_t create_time_100ns)
// tuple:
//   - Fast path (kernel WFP events that already carry create_time_100ns):
//     0 syscalls, O(1) 4-way set-associative lookup (~30-60 ns).
//   - Userland path (legacy nf_getProcessNameW(pid) with PID only):
//     lightweight PROCESS_QUERY_LIMITED_INFORMATION + GetProcessTimes verifies
//     create_time_100ns and skips QueryFullProcessImageNameW on hit.
//   - Fixed memory footprint: 256 sets x 4 ways = 1024 entries (about 2 MiB, no heap churn on the hot path).
class ProcPathCache {
public:
    static constexpr size_t kNumSets = 256;
    static constexpr size_t kWays = 4;
    static constexpr size_t kNumStripes = 16;
    static constexpr size_t kMaxPathChars = 1024;

    struct Stats {
        uint64_t hits = 0;
        uint64_t misses = 0;
        uint64_t insertions = 0;
        uint64_t invalidations = 0;
        uint64_t pid_reuse_mismatches = 0;
    };

    ProcPathCache();
    ~ProcPathCache();

    ProcPathCache(const ProcPathCache&) = delete;
    ProcPathCache& operator=(const ProcPathCache&) = delete;

    // Zero-syscall lookup when caller already holds kernel-provided (pid, create_time_100ns).
    bool lookup_exact(uint32_t pid, uint64_t create_time_100ns, uint16_t* out_utf16, uint32_t buf_chars);

    // Insert or update an entry keyed by exact (pid, create_time_100ns).
    void insert(uint32_t pid, uint64_t create_time_100ns, const uint16_t* path_utf16, uint32_t chars);

    // Explicitly invalidate on process exit notification.
    void invalidate(uint32_t pid, uint64_t create_time_100ns);

    // Clear all cached entries and reset counters.
    void clear();

    // Userland-verified lookup for PID-only callers: verifies live process create_time
    // via GetProcessTimes before trusting the cache (100% immune to PID reuse).
    // When expected_create_time_100ns is non-zero, the live process must carry exactly that
    // creation time; otherwise the PID was reused and the call fails instead of mis-attributing.
    bool query_live_pid(uint32_t pid, uint16_t* out_utf16, uint32_t buf_chars,
                        uint64_t expected_create_time_100ns = 0);

    Stats stats() const;

private:
    struct Impl;
    Impl* impl_;
};

// Shared process-wide cache instance used by ofg.dll / nfapi.dll.
ProcPathCache& global_proc_cache();

} // namespace ofg
