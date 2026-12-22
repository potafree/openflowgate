# Code Signing Checklist

This document tracks what is needed to ship `ofg_wfp.sys` and the user-mode binaries (`ofg_service.exe`, `ofg.dll`, `nfapi.dll`) to Windows users with Secure Boot and HVCI enabled. Nothing here is signed yet. Items are unchecked until evidence (logs, tool output) is attached to the release.

Supported baseline: **Windows 10 version 2004 (build 19041) or later, x64** (the driver uses `ExAllocatePool2` and is built against KMDF 1.31). Older builds are not supported.

## 1. Technical readiness (attach evidence before submission)

- [ ] **HVCI / Code Integrity PE gate** passes: `/KERNEL /INTEGRITYCHECK /GUARD:CF /GS`, no RWX sections, `ExAllocatePool2` non-paged allocations only (`tools/build_wfp_sys.ps1`, `HVCI_PE_GATE=PASS`). Attach the script output.
- [ ] **KMDF**: built against KMDF 1.31 with the minimum KMDF version matching the 2004 baseline. INF, build script and docs state the same floor.
- [ ] **InfVerif** (`/w /v`) passes on the final INF with the final `DriverVer` stamped. Attach the output.
- [ ] **Driver Verifier** (`0x0209BB`, plus a low-resource-simulation run) completed with no bugchecks and no pool leaks in a disposable VM. Attach the logs.
- [ ] **Tier-B suite** passes against the signed-for-test build, including the heartbeat-stall recovery test.
- [ ] **Package**: [ofg_wfp.inf](../drivers/windows/ofg_wfp/ofg_wfp.inf) and [pack_partner_center_cab.ps1](../tools/pack_partner_center_cab.ps1) produce the submission CAB; a PDB is included.

## 2. User-mode binaries: SignPath Foundation (free for open-source projects)

Applies to `ofg_service.exe`, `ofg.dll` and `nfapi.dll` built from this repository only. SignPath Foundation certificates cover binaries built from the approved project's public source by its CI; they do not cover downstream or third-party programs.

Conditions (verify against the current terms at <https://signpath.org/> before applying):

1. The project uses an OSI-approved license with no commercial dual-licensing. OpenFlowGate is `GPL-3.0-or-later` only.
2. The source is public, and the signed artifacts are built by the project's own CI from a tagged commit. [.github/workflows/release.yml](../.github/workflows/release.yml) builds on tag `v*` and attaches the unsigned Release binaries (with SHA-256 sums) to the GitHub release so that SignPath can review the origin.
3. A security policy exists ([SECURITY.md](../SECURITY.md)), and signing requests are approved by a project maintainer.

Notes:

- The CI does not claim bit-for-bit reproducible builds (no `/Brepro`, toolchain not pinned). Do not describe the builds as reproducible.
- An OV-class code-signing signature identifies the publisher and reduces some warnings; SmartScreen reputation still accrues over time and is not guaranteed.

## 3. Kernel driver: Microsoft Partner Center (Hardware Program)

Windows with Secure Boot requires Microsoft-signed kernel drivers.

1. **Organization and certificate.** Register an EV code-signing certificate under the project's legal entity (a cloud-HSM-backed certificate is typical), or use an approved fiscal host that holds an active Hardware Program account.
2. **Enroll in Partner Center (Hardware Program)** with a Microsoft Entra ID tenant and complete the identity validation.
3. **Attestation signing submission.**
   - Run `tools\build_wfp_sys.ps1` and `tools\pack_partner_center_cab.ps1`.
   - Sign `OpenFlowGate-wfp-x64-*.cab` with the EV certificate (SHA-256 and an RFC 3161 timestamp).
   - Upload to Partner Center (Hardware > Driver > New hardware submission) for Windows 10/11 x64 and download the Microsoft-signed `ofg_wfp.sys` and `ofg_wfp.cat`.
4. **Limits of attestation signing.** Attestation-signed drivers load on client Windows only; Windows Server requires a WHQL/HLK-certified submission. Check Microsoft's current Hardware Dev Center documentation for any change in signing requirements before each release; this document does not assert any future policy dates.
5. **Static analysis.** Run Static Driver Verifier and the WDK CodeQL queries against the driver and archive the results with the release evidence.

## 4. Operating unsigned

Until a signed driver exists, the driver can only be loaded on a machine in test-signing mode. Use a disposable VM; do not enable test-signing on a machine you depend on.
