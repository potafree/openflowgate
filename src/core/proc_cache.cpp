// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/proc_cache.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <shared_mutex>
#endif

#include <algorithm>
#include <array>
#include <cstring>

namespace ofg {

namespace {

inline size_t set_index_for_pid(uint32_t pid) {
    // Multiplicative hash (Knuth golden ratio) spreads Windows 4-byte-aligned PIDs evenly.
    uint32_t h = pid * 2654435761u;
    return static_cast<size_t>((h >> 24) & (ProcPathCache::kNumSets - 1));
}

struct CacheEntry {
    uint32_t pid = 0;
    uint16_t path_len = 0;
    uint8_t  valid = 0;
    uint8_t  reserved = 0;
    uint64_t create_time_100ns = 0;
    std::atomic<uint64_t> last_use{0};
    uint16_t path_utf16[ProcPathCache::kMaxPathChars]{};
};

struct CacheSet {
    CacheEntry ways[ProcPathCache::kWays]{};
};

#ifdef _WIN32
struct StripeLock {
    SRWLOCK srw = SRWLOCK_INIT;
    void lock_shared() { AcquireSRWLockShared(&srw); }
    void unlock_shared() { ReleaseSRWLockShared(&srw); }
    void lock_exclusive() { AcquireSRWLockExclusive(&srw); }
    void unlock_exclusive() { ReleaseSRWLockExclusive(&srw); }
};
#else
struct StripeLock {
    std::shared_mutex mu;
    void lock_shared() { mu.lock_shared(); }
    void unlock_shared() { mu.unlock_shared(); }
    void lock_exclusive() { mu.lock(); }
    void unlock_exclusive() { mu.unlock(); }
};
#endif

} // namespace

struct ProcPathCache::Impl {
    std::array<CacheSet, kNumSets> sets{};
    std::array<StripeLock, kNumStripes> locks{};
    std::atomic<uint64_t> clock{1};

    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> misses{0};
    std::atomic<uint64_t> insertions{0};
    std::atomic<uint64_t> invalidations{0};
    std::atomic<uint64_t> pid_reuse_mismatches{0};
};

ProcPathCache::ProcPathCache() : impl_(new Impl()) {}
ProcPathCache::~ProcPathCache() { delete impl_; }

bool ProcPathCache::lookup_exact(uint32_t pid, uint64_t create_time_100ns, uint16_t* out_utf16, uint32_t buf_chars) {
    if (pid == 0 || create_time_100ns == 0 || !out_utf16 || buf_chars == 0) return false;
    size_t idx = set_index_for_pid(pid);
    auto& lk = impl_->locks[idx & (kNumStripes - 1)];

    lk.lock_shared();
    auto& set = impl_->sets[idx];
    bool saw_same_pid_diff_ct = false;
    for (size_t w = 0; w < kWays; ++w) {
        auto& e = set.ways[w];
        if (!e.valid || e.pid != pid) continue;
        if (e.create_time_100ns == create_time_100ns) {
            uint32_t copy_n = std::min<uint32_t>(e.path_len, buf_chars - 1);
            if (copy_n > 0) {
                std::memcpy(out_utf16, e.path_utf16, copy_n * sizeof(uint16_t));
            }
            out_utf16[copy_n] = 0;
            // refresh LRU clock atomically on shared read hit!
            e.last_use.store(impl_->clock.fetch_add(1, std::memory_order_relaxed), std::memory_order_relaxed);
            lk.unlock_shared();
            impl_->hits.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        saw_same_pid_diff_ct = true;
    }
    lk.unlock_shared();

    impl_->misses.fetch_add(1, std::memory_order_relaxed);
    if (saw_same_pid_diff_ct) {
        impl_->pid_reuse_mismatches.fetch_add(1, std::memory_order_relaxed);
    }
    return false;
}

void ProcPathCache::insert(uint32_t pid, uint64_t create_time_100ns, const uint16_t* path_utf16, uint32_t chars) {
    if (pid == 0 || create_time_100ns == 0 || !path_utf16 || chars == 0) return;
    size_t idx = set_index_for_pid(pid);
    auto& lk = impl_->locks[idx & (kNumStripes - 1)];
    uint64_t tick = impl_->clock.fetch_add(1, std::memory_order_relaxed);
    uint16_t clamped = static_cast<uint16_t>(std::min<uint32_t>(chars, static_cast<uint32_t>(kMaxPathChars - 1)));

    lk.lock_exclusive();
    auto& set = impl_->sets[idx];
    // Pass 1 scans ALL ways for an existing entry with the same PID
    // (guaranteeing 0 duplicate PID rows even if an earlier way was invalidated!).
    size_t victim = kWays;
    for (size_t w = 0; w < kWays; ++w) {
        if (set.ways[w].valid && set.ways[w].pid == pid) {
            victim = w;
            break;
        }
    }
    if (victim == kWays) {
        uint64_t oldest_use = UINT64_MAX;
        victim = 0;
        for (size_t w = 0; w < kWays; ++w) {
            if (!set.ways[w].valid) {
                victim = w;
                break;
            }
            uint64_t lu = set.ways[w].last_use.load(std::memory_order_relaxed);
            if (lu < oldest_use) {
                oldest_use = lu;
                victim = w;
            }
        }
    }
    auto& dst = set.ways[victim];
    dst.pid = pid;
    dst.create_time_100ns = create_time_100ns;
    dst.path_len = clamped;
    dst.last_use.store(tick, std::memory_order_relaxed);
    dst.valid = 1;
    std::memcpy(dst.path_utf16, path_utf16, clamped * sizeof(uint16_t));
    dst.path_utf16[clamped] = 0;
    lk.unlock_exclusive();

    impl_->insertions.fetch_add(1, std::memory_order_relaxed);
}

void ProcPathCache::invalidate(uint32_t pid, uint64_t create_time_100ns) {
    if (pid == 0) return;
    size_t idx = set_index_for_pid(pid);
    auto& lk = impl_->locks[idx & (kNumStripes - 1)];
    lk.lock_exclusive();
    auto& set = impl_->sets[idx];
    for (size_t w = 0; w < kWays; ++w) {
        auto& e = set.ways[w];
        if (e.valid && e.pid == pid && (create_time_100ns == 0 || e.create_time_100ns == create_time_100ns)) {
            e.valid = 0;
            impl_->invalidations.fetch_add(1, std::memory_order_relaxed);
        }
    }
    lk.unlock_exclusive();
}

void ProcPathCache::clear() {
    for (size_t s = 0; s < kNumStripes; ++s) impl_->locks[s].lock_exclusive();
    for (auto& set : impl_->sets) {
        for (auto& e : set.ways) e.valid = 0;
    }
    impl_->hits.store(0, std::memory_order_relaxed);
    impl_->misses.store(0, std::memory_order_relaxed);
    impl_->insertions.store(0, std::memory_order_relaxed);
    impl_->invalidations.store(0, std::memory_order_relaxed);
    impl_->pid_reuse_mismatches.store(0, std::memory_order_relaxed);
    for (size_t s = kNumStripes; s > 0; --s) impl_->locks[s - 1].unlock_exclusive();
}

bool ProcPathCache::query_live_pid(uint32_t pid, uint16_t* out_utf16, uint32_t buf_chars,
                                   uint64_t expected_create_time_100ns) {
#ifdef _WIN32
    if (pid == 0 || !out_utf16 || buf_chars == 0) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;

    FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
    BOOL tok = GetProcessTimes(h, &ft_create, &ft_exit, &ft_kernel, &ft_user);
    uint64_t ct = (static_cast<uint64_t>(ft_create.dwHighDateTime) << 32) | ft_create.dwLowDateTime;
    if (expected_create_time_100ns != 0 && (!tok || ct != expected_create_time_100ns)) {
        CloseHandle(h);
        return false; // PID was reused by a different process
    }
    if (tok && ct != 0 && lookup_exact(pid, ct, out_utf16, buf_chars)) {
        CloseHandle(h);
        return true;
    }

    wchar_t tmp[kMaxPathChars]{};
    DWORD len = static_cast<DWORD>(kMaxPathChars);
    BOOL qok = QueryFullProcessImageNameW(h, 0, tmp, &len);
    CloseHandle(h);
    if (!qok || len == 0) return false;

    if (tok && ct != 0) {
        insert(pid, ct, reinterpret_cast<const uint16_t*>(tmp), static_cast<uint32_t>(len));
    }
    uint32_t copy_n = std::min<uint32_t>(static_cast<uint32_t>(len), buf_chars - 1);
    std::memcpy(out_utf16, tmp, copy_n * sizeof(uint16_t));
    out_utf16[copy_n] = 0;
    return true;
#else
    (void)pid; (void)out_utf16; (void)buf_chars; (void)expected_create_time_100ns;
    return false;
#endif
}

ProcPathCache::Stats ProcPathCache::stats() const {
    Stats s{};
    s.hits = impl_->hits.load(std::memory_order_relaxed);
    s.misses = impl_->misses.load(std::memory_order_relaxed);
    s.insertions = impl_->insertions.load(std::memory_order_relaxed);
    s.invalidations = impl_->invalidations.load(std::memory_order_relaxed);
    s.pid_reuse_mismatches = impl_->pid_reuse_mismatches.load(std::memory_order_relaxed);
    return s;
}

ProcPathCache& global_proc_cache() {
    static ProcPathCache instance;
    return instance;
}

} // namespace ofg
