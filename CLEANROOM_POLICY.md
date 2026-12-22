# Clean-Room Engineering Policy

1. Every file in this repository must be authored from scratch by the project's contributors, who certify their contributions under the Developer Certificate of Origin (see [CONTRIBUTING.md](CONTRIBUTING.md)).
2. Permitted references: Microsoft Learn public WDK/WFP documentation, Windows SDK/WDK public headers, and black-box interface and behavior specifications.
3. Prohibited: copying, translating, or importing code from other split-tunnel or redirector projects or products, including Mullvad `win-split-tunnel`, Safing Portmaster, ProtonVPN, WinDivert, ProxiFyre/WinpkFilter, Netch, the commercial NetFilter SDK, and mihomo.
4. No real hostnames, usernames, credentials, or private network addresses. Test fixtures use `example-*` names and RFC 5737, loopback, or CGNAT ranges only.

## Compatibility layer provenance

`include/nfapi_compat/*` and `src/nfapi_shim/*` reproduce the names, calling conventions and structure layouts of a third-party NetFilter-style API so that existing clients can load `nfapi.dll`. Such a layer may only describe the externally observable binary interface. A written record of how each layout was derived (public documentation or observed interface only, no copied source) must be added to the repository and reviewed by the maintainers (and by counsel, if the project is published under names that reference those products) before a public release. Until that record exists, treat the compatibility layer as unreviewed.

Tests must not redistribute third-party binaries. `tests/tier_b_kernel_test.cpp` can load a user-supplied third-party redirector placed next to the test executable, for interoperability testing; that binary is never committed.
