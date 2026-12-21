# OpenFlowGate

Clean-room cross-platform per-app transparent network interception & split-tunneling engine by `potafree LLC`:
- Unified C99/C17 control & data-plane ABI (`include/openflowgate/ofg_api.h`)
- Clean-room Windows non-PnP KMDF WFP Callout Driver (`drivers/windows/ofg_wfp/`, HVCI / NX-pool / `<100ms` Fail-Open)
- Binary-compatible Tier-1 `nfapi.dll` C ABI shim (`include/nfapi_compat/`, `src/nfapi_shim/`) built strictly on top of `ofg_api.h`
- Host-clean Tier-A verification suite (`ofg-mock-driver` fault injection + MSVC C17/C++20 ABI contract + `nfapi.dll` export/Netch-flow tests)

## Licensing
OpenFlowGate is dual-licensed by `potafree LLC`:
1. **Open Source**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`, see [LICENSE](LICENSE)) — directly compatible with Laclune, Netch, mihomo, and the broader GPLv3 ecosystem.
2. **Commercial Dual-License**: Available for closed-source desktop clients, commercial VPNs, game accelerators, and OEM/enterprise integrations (see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

All external contributions require signing the Contributor License Agreement ([CLA.md](CLA.md)) and adhering to [CLEANROOM_POLICY.md](CLEANROOM_POLICY.md).
