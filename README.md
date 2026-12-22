# OpenFlowGate

[![CI](https://github.com/potafree/openflowgate/actions/workflows/ci.yml/badge.svg)](https://github.com/potafree/openflowgate/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

**Clean-room, per-application transparent network interception and split-tunneling engine for Windows, built on a KMDF WFP callout driver and a zero-copy IOCP proxy.**

Non-target traffic is permitted in the kernel and never touches user mode; only whitelisted applications are redirected to the proxy. No TUN adapter, no user-space TCP/IP stack.

> **简明中文概览**：OpenFlowGate 是 potafree LLC 的洁净室（clean-room）按应用透明分流引擎。内核态 KMDF WFP 驱动对非目标进程直接放行（快路径，零用户态开销），仅将白名单进程的连接重定向到基于 IOCP 的零拷贝代理。提供 `nfapi.dll` 兼容垫片，驱动支持 HVCI、NX 池，进程被强杀后 `<100ms` 自动 Fail-Open。实测数据见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)。

## Features

- **Kernel fast path** – WFP `ALE_CONNECT_REDIRECT` callouts decide per process; non-target flows are PERMITted with zero user-mode cost.
- **ZeroBuf-IOCP proxy** – fixed small thread pool, no per-connection thread or buffer copy.
- **ProcPathCache** – process path lookup keyed by `(PID, CreateTime)`; PID reuse can never yield a stale hit.
- **Fail-Open** – `EvtFileCleanup` restores direct connectivity within `<100 ms` of control-process death; BFE restarts are handled.
- **Hardened control plane** – SID-isolated named pipe, OFGR v2 redirect frames with a per-session 256-bit token (see [SECURITY.md](SECURITY.md)).
- **Stable C ABI** – `include/openflowgate/ofg_api.h` (C17) plus a binary-compatible `nfapi.dll` shim.
- **Driver hygiene** – KMDF 1.31 (min 1.25), HVCI-compatible, NX pool only, verified under Driver Verifier.

## Architecture

```mermaid
flowchart LR
    App[Target app] -->|connect| WFP
    Other[Non-target app] -->|connect| WFP
    subgraph Kernel
        WFP["ofg_wfp.sys<br/>ALE_CONNECT_REDIRECT"]
    end
    WFP -- "PERMIT (fast path)" --> Net[(Network)]
    WFP -- "redirect + OFGR v2 context" --> IOCP
    subgraph User mode
        SVC[ofg_service<br/>control pipe, SID check]
        IOCP[ZeroBuf-IOCP proxy]
        PC[ProcPathCache]
        SHIM[nfapi.dll shim]
    end
    SVC <-->|IOCTL| WFP
    SVC --> IOCP
    IOCP --> PC
    SHIM --> SVC
    IOCP --> Core[Proxy core]
    Core --> Net
```

## Performance at a glance

Isolated Hyper-V, Windows 11 Build 22621, 4 vCPU, Driver Verifier `0x0209BB` on. Full methodology and raw numbers: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Scenario | Direct | OpenFlowGate WFP | Wintun TUN (sing_tun + gVisor) |
|---|---|---|---|
| Non-target app, 256 MiB TCP | 342.9 MB/s | **375.2 MB/s** (0 ms core CPU, 0 B into core) | 242.3 MB/s (1390.6 ms core CPU) |
| Non-target app, short-conn p50 RTT | 0.807 ms | **1.021 ms** | 2.649 ms |
| Proxied app, 128 MiB | – | **194.1 MB/s**, 500.1 ms CPU | 187.1 MB/s, 828.1 ms CPU |
| Proxied app, 64x16 4 KiB p50 | – | **0.441 ms** | 0.871 ms |
| Idle private memory | – | **63.07 MiB** / 6 threads | 80.16 MiB / 16 threads |
| Forced-kill Fail-Open | – | **1.299 ms** (SLA <100 ms) | – |

Also: 512 keep-alive connections use 2.21–2.51 MiB / 5–8 threads versus 103.75 MiB / 1029 threads for Netch.

## Build and test

Requires Windows, Visual Studio 2022 (MSVC x64) and CMake. The kernel driver additionally needs the WDK.

```powershell
cmake -S . -B build-msvc -A x64
cmake --build build-msvc --config Release --parallel

.\build-msvc\Release\ofg_abi_c17_test.exe
.\build-msvc\Release\ofg_tier_a_tests.exe
.\build-msvc\Release\ofg_service.exe --self-check
ctest --test-dir build-msvc -C Release --output-on-failure
```

- **Tier A** (host-clean): mock-driver fault injection, C17 ABI contract, IOCP, ProcPathCache, `nfapi.dll` flow tests. Runs in CI.
- **Tier B** (`ofg_tier_b_kernel_test`): requires the real `ofg_wfp.sys` in a disposable test-signing VM.
- Driver build: [tools/build_wfp_sys.ps1](tools/build_wfp_sys.ps1). Partner Center submission package: [tools/pack_partner_center_cab.ps1](tools/pack_partner_center_cab.ps1).

## Repository layout

| Path | Contents |
|---|---|
| `include/` | Public C17 ABI (`openflowgate/`) and `nfapi_compat/` |
| `src/core`, `src/service`, `src/nfapi_shim` | Proxy engine, service, `nfapi.dll` shim |
| `drivers/windows/ofg_wfp/` | KMDF WFP callout driver and INF |
| `tests/`, `benchmarks/` | Tier-A/B tests and micro-benchmarks |

## Documentation

- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) – measured data and methodology
- [docs/MICROSOFT_SIGNING_CHECKLIST.md](docs/MICROSOFT_SIGNING_CHECKLIST.md) – attestation / hardware certification checklist
- [SECURITY.md](SECURITY.md) – threat model and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) – contribution workflow
- [CLEANROOM_POLICY.md](CLEANROOM_POLICY.md) – clean-room development rules
- [CLA.md](CLA.md) · [TRADEMARK.md](TRADEMARK.md)

## Licensing

Dual-licensed by `potafree LLC`:

1. **Open source** – GPL-3.0-or-later, see [LICENSE](LICENSE). Compatible with the wider GPLv3 ecosystem.
2. **Commercial** – for closed-source clients, VPNs, game accelerators and OEM integrations, see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).

External contributions require the [CLA](CLA.md) and adherence to the [clean-room policy](CLEANROOM_POLICY.md).
