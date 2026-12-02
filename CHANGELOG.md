# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-02

### Added
- Dual-core supervisor (`vilyr-core`) supporting `Xray-core` (Go low-memory env profile) and `xray-rust`, pre-flight dry-run validation, `PR_SET_PDEATHSIG` teardown, and 30s Dead-Man's-Switch rollback.
- Transport and URI parser support for `VLESS + REALITY`, `XHTTP` (`xmux`, `xPaddingObfsMode`, nested `downloadSettings`), and `Hysteria2` (`ALPN h3`, Salamander/brutal, `pinnedPeerCertSha256`) with 256 MiB OOM guardrails.
- Zero-`.dat` selective routing (`vilyr-routing`) with reversed-label `DomainTrie`, coalesced IPv4/IPv6 `CidrSet`, dual-stack RFC 1035 UDP/TCP DNS forwarder, and standalone `table inet vilyr` (`Redirect` / `Tproxy`).
- Embedded Material You Preact/TypeScript SPA (`vilyr-web`, `--features embed-ui`) with Argon2id + CSRF auth, RU/EN localization, dynamic OKLCH palettes, and SSE telemetry.
- Multicall `vilyrd` / `vilyrctl` CLI (`status`, `bypass`, `trace`, `diag`, `parse`, `--version`) and OpenWrt `procd` init script (`deploy/openwrt/vilyrd.init`).
