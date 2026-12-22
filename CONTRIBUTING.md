# Contributing to OpenFlowGate

Thank you for your interest in contributing to **OpenFlowGate**!

## Clean-Room & Licensing Rules (Mandatory)

1. **100% Clean-Room Contributions**: Never copy, adapt, or translate code from third-party proprietary or copyleft drivers/redirectors (including NetFilter SDK, WinpkFilter/ProxiFyre, Mullvad `win-split-tunnel`, Safing Portmaster, ProtonVPN CalloutDriver, or Netch). See [CLEANROOM_POLICY.md](CLEANROOM_POLICY.md).
2. **License & CLA**: All contributions are licensed under **GPL-3.0-or-later** (`LICENSE`) and require agreement to [CLA.md](CLA.md) so the project remains cleanly maintainable and eligible for Microsoft Hardware Developer Program signing.
3. **Zero Real Secrets / Private Hosts**: Tests and docs must use only RFC 5737 test IPs (`198.51.100.x`, `203.0.113.x`) and `example-*` host/app names.

## Engineering Standards

- **Kernel Driver (`drivers/windows/ofg_wfp/`)**:
  - Pure C17, `/W4 /WX`, KMDF 1.31 (min 1.25), `/INTEGRITYCHECK`, `/GUARD:CF`.
  - Strict HVCI compliance: zero RWX sections, `ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)` only (never `ExAllocatePool`/`ExAllocatePoolWithTag`), hard 16 MiB NX pool cap.
  - All `classifyFn` / `WDFTIMER` callbacks must be `DISPATCH_LEVEL`-safe (zero paged code or pageable `Rtl*` helpers).
  - Every kernel PR must pass Driver Verifier `0x0209BB` inside an isolated VM (0 BSOD, 0 pool leaks, `<100ms` Fail-Open SLA).
- **Userland (`src/`)**:
  - Pure C++20, MSVC `/W4 /WX /permissive-`, zero thread-per-connection blocking loops (native Windows IOCP only).
  - Process lookups must verify `(PID, CreateTime)` to prevent PID-reuse aliasing.

## Local Verification

```powershell
# Tier-A: Build userland + ABI checks + mock-driver fault injection + IOCP tests
cmake -S . -B build-msvc
cmake --build build-msvc --config Release --parallel
ctest --test-dir build-msvc -C Release --output-on-failure

# Tier-A: Build unsigned driver + PE HVCI & NX-Pool static gate (requires WDK 10.0.26100+)
powershell -NoProfile -ExecutionPolicy Bypass -File tools\build_wfp_sys.ps1
```
