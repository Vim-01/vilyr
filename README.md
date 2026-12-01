# Shunt — Edge Selective Router

Lightweight selective proxy and DNS-guided routing daemon for resource-constrained OpenWrt routers (256 MiB RAM / 60 MiB Flash, e.g. Xiaomi AX3000T `MT7981B`) and Linux hosts.

## Architecture

- **Dual-Core Supervisor (`shunt-core`)**: Supports both official `Xray-core` (Go, memory-capped with `GOMEMLIMIT=40MiB`, `GOGC=50`, `GODEBUG=madvdontneed=1`) and `xray-rust` (`XRAY_TUN_PROFILE=low-memory`), with first-class `XHTTP` (`auto`, `stream-one`, `packet-up`, `stream-up`, `xmux`, `xPaddingObfsMode`, `downloadSettings`), `VLESS + REALITY` (`X25519MLKEM768` guardrails), and `Hysteria2` support.
- **Zero-`.dat` Selective Routing (`shunt-routing`)**: Reversed-label `DomainTrie` + coalesced IPv4/IPv6 `CidrSet` paired with an in-process RFC 1035 UDP/TCP DNS forwarder (`127.0.0.1:5353`) that updates standalone `table inet shunt` (`nftables`, auto-probing `redirect` vs `tproxy`) before returning DNS answers.
- **Embedded Web Control & Dead-Man's-Switch (`shunt-web`, `shuntd`)**: Axum HTTP API + SSE telemetry with Argon2id auth, CSRF protection, 30s activation auto-rollback, hardware telemetry, and multicall `shuntd` / `shuntctl` binary.

## Workspace Layout

```
backend/
  Cargo.toml
  crates/
    shunt-core/     # ConfigStore, secrets, URI/XHTTP parser, guardrails, core supervisor, HTTPS fetcher
    shunt-routing/  # DomainTrie, CidrSet, RFC 1035 DNS forwarder, nftables table inet shunt, sysctl
    shunt-web/      # Axum API, Argon2id auth, CSRF/sessions, rollback timer, SSE, feature-gated UI embed
    shuntd/         # Multicall daemon & CLI, Linux /proc telemetry, signal handling
```

## Development

```bash
cd backend
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
