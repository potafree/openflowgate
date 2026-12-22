# Microsoft Driver Signing & Open-Source Signing Checklist

This document tracks the exact steps required to ship `ofg_wfp.sys` and OpenFlowGate user-mode binaries (`ofg_service.exe`, `ofg.dll`, `nfapi.dll`) to production Windows 10/11 users with Secure Boot and HVCI enabled.

## 1. Pre-Submission Technical Readiness (Already Verified)

- [x] **HVCI / Code Integrity PE Gate**: `/KERNEL /INTEGRITYCHECK /GUARD:CF /GS`, zero RWX sections, `ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)` only (`tools/build_wfp_sys.ps1` `HVCI_PE_GATE=PASS`).
- [x] **KMDF Compatibility**: KMDF 1.31 with `KMDF_MINIMUM_VERSION_REQUIRED=25` (Windows 10 1809+ and all Windows 11 builds).
- [x] **Driver Verifier `0x0209BB`**: Full Tier-B kernel + 3-process E2E passed with 0 BSODs and 0 pool leaks in isolated Windows 11 Gen2 VM.
- [x] **Fail-Open & Multi-User Hardening**: `<2ms` crash Fail-Open (`EvtFileCleanup`), 90 ms watchdog, `ALE_USER_ID` caller SID isolation, SDDL `SY/BA` exclusive control device.
- [x] **INF & CAB Packaging**: [ofg_wfp.inf](../drivers/windows/ofg_wfp/ofg_wfp.inf) + [pack_partner_center_cab.ps1](../tools/pack_partner_center_cab.ps1).

## 2. User-Mode Free Open-Source Signing (SignPath Foundation — $0/yr)

For user-mode artifacts (`ofg_service.exe`, `ofg.dll`, `nfapi.dll`, and downstream `Laclune.exe`):

1. Publish `openflowgate` publicly under `GPL-3.0-or-later` with deterministic GitHub Actions CI builds (`.github/workflows/ci.yml`).
2. Apply to **[SignPath Foundation](https://signpath.org/)** for free open-source code signing (requires public OSS license, clean security policy [SECURITY.md](../SECURITY.md), and CI-driven reproducible builds).
3. Configure GitHub Actions to submit release artifacts to SignPath for Authenticode signing (eliminates Windows SmartScreen warnings on user-mode executables).

## 3. Kernel-Mode Microsoft Driver Signing (Partner Center)

Windows 10/11 with Secure Boot enforces Microsoft-signed kernel drivers:

1. **Legal Entity & EV Code Signing Certificate**:
   - Register an EV Code Signing Certificate (cloud HSM, e.g., DigiCert KeyLocker / Sectigo / SSL.com eSigner) under the project's legal entity (`potafree LLC`), or via an approved open-source sponsor/fiscal host with an active Microsoft Hardware Developer Program account.
2. **Enroll in Microsoft Partner Center (Hardware Program)**:
   - Sign in with Microsoft Entra ID tenant, upload the EV-signed challenge file to verify identity.
3. **Attestation Signing Submission (Current — ~10 min turnaround)**:
   - Run `tools\build_wfp_sys.ps1` and `tools\pack_partner_center_cab.ps1`.
   - Sign `OpenFlowGate-wfp-x64-*.cab` with the EV certificate (`SHA-256` + RFC 3161 timestamp).
   - Upload to Partner Center → Hardware → Driver → New Hardware Submission → select Windows 10/11 x64 targets → download Microsoft-signed `ofg_wfp.sys` + `ofg_wfp.cat`.
4. **WHCP / HLK Roadmap (2027 H2 / 2028 H1 Microsoft Policy)**:
   - Microsoft has announced stricter WHCP/HLK requirements for production drivers starting 2027 H2 and deprecation of Attestation signing for non-PnP drivers in 2028 H1.
   - Run the Windows Hardware Lab Kit (HLK) non-PnP / Static Driver Verifier (SDV) / CodeQL (`microsoft/windows-drivers-rs` / WDK CodeQL query pack) suite against `ofg_wfp.sys` and archive `.hlkx` logs before Attestation deprecation.

## 4. Fallback While Unsigned

Downstream clients (such as Laclune Windows) support a **swappable split-tunneling backend**:
- Default **$0 backend**: WireGuard's official Microsoft-signed `wintun.dll` (`backend: "wintun"`).
- Opt-in **high-performance backend**: OpenFlowGate WFP (`backend: "wfp"`), which activates automatically as soon as a signed `ofg_wfp.sys` + `ofg_service.exe` is installed.
