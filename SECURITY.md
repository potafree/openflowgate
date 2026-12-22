# Security Policy

## Architectural Security Guarantees

OpenFlowGate is designed as a **strictly fail-open, privilege-separated, HVCI-compliant** Windows Filtering Platform (WFP) split-tunneling engine:

1. **HVCI & Memory Safety (`ofg_wfp.sys`)**:
   - Compiled with `/KERNEL /INTEGRITYCHECK /GUARD:CF /GS`, `POOL_NX_OPTIN=0`, and `ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)` exclusively.
   - Zero RWX sections (enforced automatically by `tools/build_wfp_sys.ps1` binary PE gate).
   - Hard 16 MiB NX NonPagedPool ceiling across process, flow, and pending buckets; exceeding quota triggers immediate Fail-Open instead of kernel OOM.
   - Verified under **Windows Driver Verifier `0x0209BB`** (Special Pool, Force IRQL, Pool Tracking, I/O Verification, Deadlock Detection, Security Checks, DDI Compliance).
2. **Instant Fail-Open (`<100ms` SLA, `<2ms` on crash)**:
   - `EvtFileCleanup` drains all pending classifies to `FWP_ACTION_PERMIT` in **<2 ms** if the userland service crashes or is terminated (`TerminateProcess`).
   - 25 ms `WDFTIMER` watchdog enforces a hard 90 ms heartbeat deadline to prevent hung userland code from stalling system networking.
3. **No BYOVD / Arbitrary Kernel Access Surface**:
   - Control device `\\.\OpenFlowGate` is locked with SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` (`SYSTEM` and `Administrators` only), exclusive handle, and rejects WoW64 32-bit IOCTLs.
   - Exposes no arbitrary physical/virtual memory read/write, no arbitrary process termination, and no MSR/port I/O primitives.
4. **Multi-User & Privilege Isolation**:
   - Control Named Pipe `\\.\pipe\openflowgate-v1` sets `PIPE_REJECT_REMOTE_CLIENTS` and derives the target user's binary SID directly from the kernel-verified pipe client token (`GetNamedPipeClientProcessId` + `OpenProcessToken`).
   - Kernel callouts filter by `ALE_USER_ID`, ensuring `SYSTEM`, Session 0 services, and other logged-in users are never intercepted.
   - Loopback redirect frames (**OFGR v2**) require a per-session 256-bit `crypto/rand` token verified in constant time, and `IocpProxyEngine` rejects non-WFP loopback connections lacking a valid kernel `OFG_REDIRECT_CONTEXT`.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Report privately via the repository's GitHub Security Advisories tab (or contact `security@potafree.net`) with reproduction steps, Windows build number, and Driver Verifier logs if applicable. We aim to acknowledge reports within 72 hours.
