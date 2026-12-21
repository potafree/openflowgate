# Clean-Room Engineering Policy

1. Every file in `openflowgate` MUST be authored from scratch by `potafree LLC` or under a signed Harmony CLA.
2. Permitted references: Microsoft Learn public WDK/WFP documentation, Windows SDK/WDK public headers, and black-box ABI/behavior specifications.
3. Strictly prohibited: copying, translating, or importing any code from Mullvad, Safing Portmaster, ProtonVPN, WinDivert, ProxiFyre/WinpkFilter, Netch, commercial NetFilter SDK, or Laclune/mihomo.
4. No real hostnames, usernames, credentials, or private network addresses; test fixtures must use `example-*` and RFC 5737 / loopback / CGNAT ranges only.
