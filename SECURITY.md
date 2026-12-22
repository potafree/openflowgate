# Security Policy

## What OpenFlowGate is and is not

OpenFlowGate is a per-application split-tunneling and redirection component. It is designed to **fail open** so that a fault in the control plane restores direct connectivity instead of cutting the machine off the network.

It is **not a security enforcement boundary**. Block and redirect decisions depend on a user-mode control plane, bounded kernel queues, and timeouts after which connections are permitted. A local process that floods the driver, a stalled service, or a driver/BFE restart can lead to traffic going out directly. Do not rely on OpenFlowGate to prevent traffic from leaving a machine.

Scope of v0.1: IPv4 TCP redirection only. IPv6 and UDP traffic of a selected application is not proxied.

## Design measures

1. **Kernel driver (`ofg_wfp.sys`)**
   - Built with `/KERNEL /INTEGRITYCHECK /GUARD:CF /GS`; non-paged allocations use `ExAllocatePool2`. Zero RWX sections is checked by the PE gate in `tools/build_wfp_sys.ps1`.
   - A 16 MiB budget limits the tracked process, flow, and pending-classify buckets; exceeding a bucket makes the driver permit instead of allocating more. Some allocations (redirect contexts, MDLs/NBLs) are made outside that budget.
   - Tested under Windows Driver Verifier flags `0x0209BB` (Special Pool, Force IRQL, Pool Tracking, I/O Verification, Deadlock Detection, Security Checks, DDI Compliance). That is a test configuration, not a proof of absence of defects, and the low-resource simulation flag was not part of it.
2. **Fail-Open**
   - If the process holding the control device handle exits, cleanup drains pending classifies with `FWP_ACTION_PERMIT`.
   - A watchdog flips the session to Fail-Open when no heartbeat arrives within the configured timeout (50 ms to 5000 ms, default 1000 ms). The userland transport sends heartbeats from a dedicated thread using a monotonic clock and polls the kernel session state. If it observes Fail-Open or a failed request, `ofg_service` reopens the session and re-pushes the process seed and ruleset. `status` reports the real kernel state (`ready`, `fail-open`, `standby`).
3. **Control device**
   - `\\.\OpenFlowGate` is restricted to `SYSTEM` and `Administrators` (SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`), opened exclusively, and rejects WoW64 callers.
4. **Control pipe (`\\.\pipe\openflowgate-v1`)**
   - DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`: SYSTEM, Administrators, and interactive users only. `PIPE_REJECT_REMOTE_CLIENTS` is set.
   - The single pipe instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`; the service exits with an error if the name is already taken, so another process cannot pre-register the pipe and capture a client's token.
   - The caller's identity is taken from the kernel impersonation token (`ImpersonateNamedPipeClient` + `OpenThreadToken`), never from a PID. If the SID cannot be obtained, `configure` and `stop` are refused (fail closed), and the driver rejects a session without a target SID unless an explicit all-users flag is set.
   - The session is bound to its owner's SID. Only the owner or an Administrator can `stop` or `configure` an active session.
   - The `wfpRedir` loopback port must have a listener whose owning process runs as the same user as the caller.
   - Requests are read in chunks with a 3 second total deadline and a 64 KiB cap.
5. **Per-user scope**
   - Kernel callouts match the target user's SID via `ALE_USER_ID`, so other users' traffic and SYSTEM services are not intercepted by a session created through the control pipe. Sessions opened through the C API default to the calling user; intercepting all users requires `OFG_SESSION_FLAG_ALL_USERS`.
6. **Redirect frames (OFGR v2)**
   - The relay prepends the original destination, process path and a 256-bit per-session token to each redirected connection, and it rejects loopback connections that lack a valid kernel redirect context.
   - The token is supplied by the pipe client. Generating it with a CSPRNG and verifying it in constant time on the receiving side is the responsibility of the downstream proxy core; neither is implemented in this repository.

## Known limitations

- A local process can degrade interception by generating very many connections (queue overflow and verdict timeouts permit traffic).
- IPv6 and UDP are not proxied; applications that use them bypass the relay.
- Process matching in the kernel uses the executable base name (case-insensitive, 63 characters), not a full path or signature.
- The driver is unsigned until a signing path is completed (see `docs/MICROSOFT_SIGNING_CHECKLIST.md`).

## Reporting a vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities. Report privately through the repository's **GitHub Security Advisories** ("Report a vulnerability" under the Security tab) with reproduction steps, the Windows build number, and Driver Verifier logs if applicable. We aim to acknowledge reports within 7 days.

## Supported versions

Only the latest release and the `main` branch receive security fixes. Reports are handled privately and a fix is released before details are published; we will agree a disclosure date with the reporter, typically within 90 days of the report.
