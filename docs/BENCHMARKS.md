# OpenFlowGate Benchmarks

These numbers come from a single session on one isolated test machine. They are point measurements, not statistical distributions: differences of a few percent are within run-to-run noise, and percentage deltas are indicative only. Re-run on your own hardware before drawing conclusions.

**All OpenFlowGate runs were taken with Driver Verifier flags `0x0209BB` enabled** (Special Pool, Force IRQL, Pool Tracking, I/O Verification, Deadlock Detection, Security Checks, DDI Compliance). Verifier slows the driver, so absolute OpenFlowGate numbers are pessimistic; the Direct and TUN runs do not exercise the driver.

## 1. Test environment

| Item | Value |
|---|---|
| Host | Isolated Hyper-V guest, Windows 11 build 22621 |
| CPU | 4 vCPU, Intel Core i5-13400 host |
| Kernel driver | `ofg_wfp.sys`, Driver Verifier `0x0209BB` enabled |
| Contenders | **Direct** (no interception); **OpenFlowGate WFP** (kernel PERMIT fast path / redirect to the IOCP relay); **TUN** = the `sing_tun` + gVisor user-space stack inside a third-party proxy core, using `wintun.dll` 0.14.1 (this is not Wintun in isolation) |

Terminology: `core_cpu` is CPU time of the third-party proxy core process, `ofg_cpu` is CPU time of `ofg_service`. "Bytes into core" is traffic that was forwarded through the user-mode proxy core.

## 2. Direct vs OpenFlowGate WFP vs TUN

### 2.1 Non-target application (traffic that should bypass the proxy)

**256 MiB TCP throughput**

| Mode | Throughput | core_cpu | ofg_cpu | Bytes into core | Total private memory |
|---|---|---|---|---|---|
| Direct | 342.9 MB/s | - | - | - | - |
| OpenFlowGate WFP | 375.2 MB/s | 0.0 ms | 0.0 ms | 0 B | 65.63 MiB |
| TUN | 242.3 MB/s | 1390.6 ms | - | 268,435,661 B | 93.23 MiB |

Reading this table: interception cannot make a flow faster than no interception, so the 9% gap between WFP and Direct is run-to-run noise (it also shows how large noise can be in this setup). WFP and Direct should be treated as equivalent for bulk throughput; the meaningful result is that no bytes and no CPU went to user mode, whereas the TUN stack carried every byte (WFP vs TUN: throughput +54.8%, memory -29.6%, measured within the same noise).

**200 short connections (connect + small round trip)**

| Mode | p50 | Connections/s |
|---|---|---|
| Direct | 0.807 ms | 649.5 |
| OpenFlowGate WFP | 1.021 ms | 428.8 |
| TUN | 2.649 ms | 285.2 |

Against Direct, WFP adds **+26.5% p50 latency** and gives **-34.0% connections/s**. Every new connection still passes through the kernel callout even when it is permitted, and these runs had Driver Verifier enabled, which inflates that cost. Against TUN, WFP p50 is 2.59x lower.

### 2.2 Whitelisted (proxied) application

**128 MiB throughput**

| Mode | Throughput | Total CPU | Total memory |
|---|---|---|---|
| OpenFlowGate WFP | 194.1 MB/s | 500.1 ms (core 156.3 + ofg 343.8) | 67.67 MiB |
| TUN | 187.1 MB/s | 828.1 ms | 92.82 MiB |

The 3.7% throughput difference is within noise. CPU (-39.6%) and memory (-27.1%) differences are larger but come from a single run each.

**64 concurrent x 16 rounds of 4 KiB round trips**

| Mode | Total time | p50 | p95 | p99 |
|---|---|---|---|---|
| OpenFlowGate WFP | 336.8 ms | 0.441 ms | 2.355 ms | 4.452 ms |
| TUN | 510.0 ms | 0.871 ms | 4.271 ms | 6.815 ms |

### 2.3 Process attribution

30 short-lived processes were launched; the connection owner was identified correctly in 30/30 cases (WFP) and 30/30 (TUN).

### 2.4 Idle footprint

| Mode | Private memory | Threads | Notes |
|---|---|---|---|
| OpenFlowGate WFP | 63.07 MiB (third-party core 60.45 MiB + `ofg_service` 2.62 MiB) | 6 | Kernel NX pool: 92 KiB |
| TUN | 80.16 MiB | 16 | - |

Only 2.62 MiB of the WFP figure belongs to OpenFlowGate; the rest is the proxy core, which both configurations run.

## 3. Fail-Open on forced kill

Under Driver Verifier `0x0209BB`, the control process was terminated with `TerminateProcess` (one sample):

- The file-cleanup path ran in 1.299 ms (design target: under 100 ms) and direct connectivity was restored.
- Driver unload under Verifier: no bugchecks and no pool leaks were observed in that run.

## 4. IOCP relay vs thread-per-connection model

Same machine, 512 concurrent keep-alive connections, comparing the OpenFlowGate relay against Netch's thread-per-connection model (the Netch version and configuration used are not recorded in this repository):

| Engine | RAM | Threads |
|---|---|---|
| OpenFlowGate IOCP relay | 2.21 - 2.51 MiB | 5 - 8 |
| Netch | 103.75 MiB | 1029 |

This reflects the architectural difference (no per-connection thread or buffer versus one thread per connection); it is not a like-for-like feature comparison.

## 5. ProcPathCache

The cache is keyed by `(PID, CreateTime)`, so a recycled PID does not return a stale path.

| Operation | Result |
|---|---|
| `query_live_pid` | 17.2x faster than uncached |
| `lookup_exact` | 783x - 944x faster, no system call on a hit |
| PID-reuse false hits | 0 |

## 6. Reproducing

```powershell
cmake -S . -B build-msvc -A x64
cmake --build build-msvc --config Release --parallel
.\build-msvc\Release\ofg_bench.exe     # micro-benchmarks (see benchmarks/ofg_bench.cpp)
```

Only the micro-benchmarks (the ProcPathCache numbers in section 5 and the in-repo thread-per-connection baseline in `ofg_bench`) are reproducible from this repository. The end-to-end harness, the third-party proxy core and its configuration, and the Netch version used for sections 2 to 4 are **not** included, so those numbers cannot be reproduced from the repository alone. Running the driver requires a test-signed build in a disposable VM; see [MICROSOFT_SIGNING_CHECKLIST.md](MICROSOFT_SIGNING_CHECKLIST.md). Do not run the driver with Verifier on a machine you care about.
