# Contributing to OpenFlowGate

Thank you for your interest in contributing to OpenFlowGate.

## Licensing and clean-room rules (mandatory)

1. **Clean-room contributions.** Do not copy, adapt, or translate code from third-party proprietary or copyleft drivers and redirectors. See [CLEANROOM_POLICY.md](CLEANROOM_POLICY.md).
2. **License.** The project is licensed under **GPL-3.0-or-later** ([LICENSE](LICENSE)). By submitting a contribution you agree that it is licensed under the same terms. We ask that every commit carries a `Signed-off-by:` line (`git commit -s`), certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/). No separate contributor agreement is required.
3. **SPDX headers.** New source files start with `SPDX-License-Identifier: GPL-3.0-or-later`.
4. **No real secrets or private hosts.** Tests and docs may use only RFC 5737 test addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), loopback, and `example-*` host/app names.
5. **English only.** Source, comments, documentation, commit messages and issue text are in English.

## Engineering standards

- **Kernel driver (`drivers/windows/ofg_wfp/`)**
  - C17, `/W4 /WX`, KMDF 1.31, targeting Windows 10 version 2004 and later, `/INTEGRITYCHECK`, `/GUARD:CF`.
  - HVCI compliance: no RWX sections, `ExAllocatePool2` with non-paged flags only (never `ExAllocatePool` or `ExAllocatePoolWithTag`).
  - All `classifyFn` and `WDFTIMER` callbacks must be safe at `DISPATCH_LEVEL` (no paged code or pageable `Rtl*` helpers).
  - Kernel changes should be exercised under Driver Verifier in an isolated VM (include low-resource simulation runs for failure paths).
- **User mode (`src/`)**
  - C++20, MSVC `/W4 /WX /permissive-`, `/guard:cf`, no thread-per-connection loops (native Windows IOCP only).
  - Process lookups must verify `(PID, CreateTime)` to prevent PID-reuse aliasing.
  - Authorization decisions use tokens, never PIDs.

## Local verification

```powershell
# Tier A: build user mode, ABI checks, mock-driver fault injection, IOCP tests
cmake -S . -B build-msvc -A x64
cmake --build build-msvc --config Release --parallel
ctest --test-dir build-msvc -C Release --output-on-failure

# Driver build and PE (HVCI / NX pool) gate; requires the WDK
powershell -NoProfile -ExecutionPolicy Bypass -File tools\build_wfp_sys.ps1
```
