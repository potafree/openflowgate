# OpenFlowGate

[![CI](https://github.com/potafree/openflowgate/actions/workflows/ci.yml/badge.svg)](https://github.com/potafree/openflowgate/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

**Per-application transparent TCP redirection for Windows, built on a KMDF Windows Filtering Platform (WFP) callout driver and an IOCP relay with no per-connection buffers.**

Traffic from applications that are not selected is permitted in the kernel and never reaches the user-mode relay; selected applications are redirected to a local relay that forwards to a downstream proxy core. There is no TUN adapter and no user-space TCP/IP stack.

> **Status: v0.1, pre-release.** See [Scope and limitations](#scope-and-limitations) before relying on it.

## Scope and limitations

- **IPv4 TCP only.** Only IPv4 TCP connections are redirected. IPv6 connections and UDP traffic (including QUIC and DNS) of a selected application are **not** proxied and go out directly. The driver reports UDP socket metadata only.
- **Not a security enforcement boundary.** OpenFlowGate is a split-tunneling and routing aid. Block/redirect decisions are made by a user-mode control plane under bounded queues and timeouts, and the system fails open: a process that floods the driver, a stalled service, or a driver/BFE restart can result in direct connections. Do not use it to prevent traffic from leaving a machine.
- **Windows 10 version 2004 (build 19041) or later**, x64 only. The driver is built against KMDF 1.31 and uses `ExAllocatePool2`.
- **C ABI is experimental.** `ofg_rules_*`, `ofg_endpoint_*` and `ofg_udp_inject_*` are implemented only by the mock driver used in tests; on a real kernel session they return `OFG_ERR_NOT_SUPPORTED`. `ofg_driver_install` / `ofg_driver_uninstall` also return `OFG_ERR_NOT_SUPPORTED` (install the driver with its INF package). The `nfapi.dll` shim exposes the same limits.
- **Unsigned.** There are no official signed binaries yet. Run the driver only in a disposable test-signing VM until a signed release exists.

## Features

- **Kernel fast path** - WFP `ALE_CONNECT_REDIRECT` callouts decide per process. Non-target flows are permitted in the kernel without user-mode involvement, but every new connection still passes through the callout (see the short-connection numbers in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)).
- **IOCP relay with no per-connection buffer** - a fixed small thread pool, no thread per connection, and no permanently allocated per-connection buffer. Data is received into a per-worker scratch buffer and sent onward, so it is not zero-copy; a pooled slab is leased only while a send is back-pressured.
- **ProcPathCache** - process path lookup keyed by `(PID, CreateTime)`; a recycled PID does not produce a cache hit.
- **Fail-Open** - when the control process dies or stops sending heartbeats, the driver stops intercepting and pending connections are permitted. After a Fail-Open, the service detects the lost session and re-establishes it.
- **Authenticated control plane** - the control pipe derives the caller's identity from the pipe client's impersonation token, restricts the session to that user's SID, and binds the session to its owner. Redirect frames (OFGR v2) carry a per-session 256-bit token supplied by the pipe client (see [SECURITY.md](SECURITY.md)).
- **Driver hygiene** - KMDF 1.31, HVCI-compatible PE gate, `ExAllocatePool2` non-paged allocations only.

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
        SVC[ofg_service<br/>control pipe, token SID check]
        IOCP[IOCP relay]
        PC[ProcPathCache]
        SHIM[nfapi.dll shim]
    end
    SVC <-->|IOCTL| WFP
    SVC --> IOCP
    IOCP --> PC
    SHIM --> SVC
    IOCP --> Core[Downstream proxy core]
    Core --> Net
```

The downstream proxy core is a separate program. It owns generation of the per-session token (use a CSPRNG), passes it to `ofg_service` over the control pipe, and must verify it on the loopback listener that receives redirected connections.

## Performance at a glance

Single session on an isolated Hyper-V guest (Windows 11 build 22621, 4 vCPU) with **Driver Verifier `0x0209BB` enabled for all OpenFlowGate runs**. These are point measurements, not distributions; differences of a few percent are within run-to-run noise. Full methodology, caveats and raw numbers: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Scenario | Direct | OpenFlowGate WFP | TUN (`sing_tun` + gVisor) |
|---|---|---|---|
| Non-target app, 256 MiB TCP | 342.9 MB/s | 375.2 MB/s (noise: cannot exceed Direct) | 242.3 MB/s |
| Non-target app, 200 short connections, p50 | 0.807 ms | 1.021 ms (+26.5% vs Direct) | 2.649 ms |
| Non-target app, 200 short connections, conn/s | 649.5 | 428.8 (-34.0% vs Direct) | 285.2 |
| Proxied app, 128 MiB | - | 194.1 MB/s | 187.1 MB/s |
| Proxied app, 64x16 4 KiB round trips, p50 | - | 0.441 ms | 0.871 ms |
| Idle private memory (including the 60.45 MiB third-party core) | - | 63.07 MiB | 80.16 MiB |
| Forced-kill Fail-Open (single sample) | - | 1.299 ms | - |

The TUN column is the `sing_tun` + gVisor stack inside a third-party core using `wintun.dll`; it is not Wintun in isolation.

## Build and test

Requires Windows, Visual Studio 2022 (MSVC x64) and CMake. The kernel driver additionally needs the WDK.

```powershell
cmake -S . -B build-msvc -A x64
cmake --build build-msvc --config Release --parallel

ctest --test-dir build-msvc -C Release --output-on-failure   # C17 ABI test + Tier-A tests
.\build-msvc\Release\ofg_service.exe --self-check
```

- **Tier A** (host-clean): mock-driver fault injection, C17 ABI contract, IOCP relay, ProcPathCache, `nfapi.dll` export table and shim flow. Runs in CI.
- **Tier B** (`ofg_tier_b_kernel_test`): requires the real `ofg_wfp.sys` in a disposable test-signing VM. Not run in CI.
- Driver build: [tools/build_wfp_sys.ps1](tools/build_wfp_sys.ps1). Partner Center submission package: [tools/pack_partner_center_cab.ps1](tools/pack_partner_center_cab.ps1).

## Repository layout

| Path | Contents |
|---|---|
| `include/` | Public C17 ABI (`openflowgate/`), shared kernel/user structures (`windows/`), and `nfapi_compat/` |
| `src/core`, `src/service`, `src/nfapi_shim` | Relay engine, service, `nfapi.dll` shim |
| `drivers/windows/ofg_wfp/` | KMDF WFP callout driver and INF |
| `tests/`, `benchmarks/` | Tier-A/B tests and micro-benchmarks |

## Documentation

- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) - measured data, methodology and caveats
- [docs/MICROSOFT_SIGNING_CHECKLIST.md](docs/MICROSOFT_SIGNING_CHECKLIST.md) - code-signing plan and checklist
- [SECURITY.md](SECURITY.md) - threat model, limits and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) - contribution workflow
- [CLEANROOM_POLICY.md](CLEANROOM_POLICY.md) - clean-room development rules
- [TRADEMARK.md](TRADEMARK.md) - trademark and interoperability guidance

## Code Signing Policy

Free code signing for official release binaries is requested from [SignPath.io](https://signpath.io/), using a certificate provided by the [SignPath Foundation](https://signpath.org/). All release binaries are built directly from this public repository via GitHub Actions (`.github/workflows/release.yml`).

OpenFlowGate collects no telemetry, analytics, or user data.

## License

OpenFlowGate is licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`); see [LICENSE](LICENSE). Contributions are accepted under the same license (see [CONTRIBUTING.md](CONTRIBUTING.md)) and must follow the [clean-room policy](CLEANROOM_POLICY.md).
