# OpenFlowGate

Clean-room cross-platform per-app transparent network interception & split-tunneling engine, featuring:
- Unified C99/C17 control & data-plane ABI (`include/openflowgate/ofg_api.h`)
- Clean-room Windows KMDF WFP Callout Driver contract (`include/windows/ofg_ioctl.h`, `drivers/windows/ofg_wfp/`)
- Binary-compatible Tier-1 `nfapi.dll` C ABI shim (`include/nfapi_compat/`, `src/nfapi_shim/`) built purely on top of `ofg_api.h`
- Host-clean Tier-A verification suite (`ofg-mock-driver` fault injection + MSVC C17/C++20 ABI contract + `nfapi.dll` export/Netch-flow tests)

## Licensing Status
Pending final founder selection between:
- Option A: `AGPL-3.0-only` + Commercial Dual-License (+ explicit `GPL-3.0-or-later` grant to Laclune)
- Option B: `GPL-3.0-or-later` + Commercial Dual-License

All code in this repository is 100% clean-room authored by `potafree LLC` with zero third-party Copyleft code.
