# OpenFlowGate Benchmarks

All numbers below were measured in a single session on one isolated test machine.
They are point measurements, not statistical distributions: treat percentage deltas as indicative and re-run on your own hardware before drawing conclusions.

## 1. Test environment

| Item | Value |
|---|---|
| Host | Isolated Hyper-V guest, Windows 11 Build 22621 |
| CPU | 4 vCPU, Intel Core i5-13400 host |
| Kernel driver | `ofg_wfp.sys` with **Driver Verifier flags `0x0209BB`** enabled |
| Contenders | **Direct** (no interception), **OpenFlowGate WFP** (kernel PERMIT fast path), **Wintun TUN** (`sing_tun` + gVisor stack, Microsoft-signed `wintun.dll` 0.14.1) |

Terminology: `core_cpu` is CPU time of the proxy core process, `ofg_cpu` is CPU time of `ofg_service`. "Bytes into core" is the traffic that was forwarded through the user-mode proxy core.

## 2. WFP fast path vs Wintun TUN

### 2.1 Non-target application (traffic that must bypass the proxy)

**256 MiB TCP throughput**

| Mode | Throughput | core_cpu | ofg_cpu | Bytes into core | Total private memory |
|---|---|---|---|---|---|
| Direct | 342.9 MB/s | – | – | – | – |
| **OpenFlowGate WFP** | **375.2 MB/s** | 0.0 ms | 0.0 ms | **0 B** | 65.63 MiB |
| Wintun TUN | 242.3 MB/s | 1390.6 ms | – | 268,435,661 B | 93.23 MiB |

WFP vs Wintun: throughput **+54.8%**, bypass CPU **0 ms**, memory **-29.6%**.
The kernel PERMIT decision means a non-target flow never reaches user mode; Wintun must carry every byte through the TUN device and user-space stack.

**200 short-connection RTT**

| Mode | p50 | Connections/s |
|---|---|---|
| Direct | 0.807 ms | 649.5 |
| **OpenFlowGate WFP** | **1.021 ms** | 428.8 |
| Wintun TUN | 2.649 ms | 285.2 |

WFP p50 latency is **2.59x lower** than Wintun.

### 2.2 Whitelisted proxied application

**128 MiB throughput**

| Mode | Throughput | Total CPU | Total memory |
|---|---|---|---|
| **OpenFlowGate WFP** | **194.1 MB/s** | 500.1 ms (core 156.3 + ofg 343.8) | 67.67 MiB |
| Wintun TUN | 187.1 MB/s | 828.1 ms | 92.82 MiB |

WFP vs Wintun: CPU **-39.6%**, memory **-27.1%**.

**64 concurrent x 16 rounds of 4 KiB round trips**

| Mode | Total time | p50 | p95 | p99 |
|---|---|---|---|---|
| **OpenFlowGate WFP** | **336.8 ms** | 0.441 ms | 2.355 ms | 4.452 ms |
| Wintun TUN | 510.0 ms | 0.871 ms | 4.271 ms | 6.815 ms |

WFP p50 is **1.98x lower**.

### 2.3 Process attribution

30 short-lived processes were launched; the connection owner was identified correctly in **30/30** (WFP) and **30/30** (Wintun).

### 2.4 Idle footprint

| Mode | Private memory | Threads | Notes |
|---|---|---|---|
| **OpenFlowGate WFP** | **63.07 MiB** (core 60.45 + `ofg_service` 2.62) | 6 | Kernel NX pool: 92 KiB |
| Wintun TUN | 80.16 MiB | 16 | – |

## 3. Fail-Open on forced kill

Under Driver Verifier `0x0209BB`, the control process was terminated with `TerminateProcess`:

- `EvtFileCleanup` ran in **1.299 ms** (SLA: < 100 ms), restoring direct connectivity.
- Driver unload under Verifier: **0 bugchecks, 0 pool leaks**.

## 4. ZeroBuf-IOCP vs Netch thread model

Same machine, 512 concurrent keep-alive connections:

| Engine | RAM | Threads |
|---|---|---|
| OpenFlowGate ZeroBuf-IOCP | 2.21 – 2.51 MiB | 5 – 8 |
| Netch | 103.75 MiB | 1029 |

Roughly **41-47x less memory** and **128-205x fewer threads**.

## 5. ProcPathCache

The cache is keyed by `(PID, CreateTime)`, so a recycled PID can never return a stale path.

| Operation | Result |
|---|---|
| `query_live_pid` | 17.2x faster than uncached |
| `lookup_exact` | 783x – 944x faster, zero system calls on a hit |
| PID-reuse false hits | 0 |

## 6. Reproducing

```powershell
cmake -S . -B build-msvc -A x64
cmake --build build-msvc --config Release --parallel
.\build-msvc\Release\ofg_bench.exe     # micro-benchmarks (see benchmarks/ofg_bench.cpp)
```

The end-to-end WFP-vs-Wintun runs require a test-signed driver in a disposable VM; see [MICROSOFT_SIGNING_CHECKLIST.md](MICROSOFT_SIGNING_CHECKLIST.md). Do not run the driver with Verifier on a machine you care about.
