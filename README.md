# Vilyr

Lightweight selective proxy and DNS-guided router for 256 MiB OpenWrt routers and Linux hosts.

**English** | [Русский](README.ru.md)

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Vim-01/vilyr)](https://github.com/Vim-01/vilyr/releases)
[![CI](https://github.com/Vim-01/vilyr/actions/workflows/ci.yml/badge.svg)](https://github.com/Vim-01/vilyr/actions/workflows/ci.yml)

## Capabilities

- **Dual-core supervisor (`vilyr-core`)**: Manages `Xray-core` (Go, capped with `GOMEMLIMIT=40MiB`, `GOGC=50`, `GODEBUG=madvdontneed=1`, `GOMAXPROCS=2`) and `xray-rust` (`XRAY_TUN_PROFILE=low-memory`), with pre-flight dry-run validation and 30s auto-rollback.
- **Transports & OOM guardrails**: First-class `XHTTP` (`auto`, `stream-one`, `packet-up`, `stream-up`, `xmux`, `xPaddingObfsMode`, nested `downloadSettings`), `VLESS + REALITY`, and `Hysteria2` (`ALPN h3`, `finalmask` Salamander/brutal, `pinnedPeerCertSha256`) with 256 MiB OOM guardrails.
- **Zero-`.dat` selective routing (`vilyr-routing`)**: Reversed-label `DomainTrie` + coalesced IPv4/IPv6 `CidrSet` paired with a dual-stack RFC 1035 DNS forwarder (`[::]:5353`) that populates standalone `table inet vilyr` (`nftables`, auto-probing `Redirect` vs `Tproxy`) before returning DNS replies.
- **Single-binary Material You UI (`vilyr-web`, `frontend/`)**: Preact + TypeScript UI (`< 80 KiB` gzipped) embedded into `vilyrd` (`--features embed-ui`), with Argon2id (`16 MiB` single-flight) + CSRF auth, RU/EN localization, dynamic OKLCH palettes, and SSE telemetry.

## Requirements

- Linux host or OpenWrt 25.12+ router (`nftables` with `nft` CLI).
- Installed proxy core binary: `xray` (`Xray-core`) or `xray-rust`.
- **Kernel mode note**: `xray-rust` requires `Tproxy` (`kmod-nft-tproxy` and `kmod-nft-socket` on OpenWrt); kernels supporting only `Redirect` work with `Xray-core` (`vilyr` blocks switching to `xray-rust` on `Redirect`-only kernels).

## Installation (OpenWrt `aarch64`)

```sh
# Copy static vilyrd binary from Releases and create the CLI symlink
install -m 0755 vilyrd-linux-aarch64-musl /usr/bin/vilyrd
ln -sf /usr/bin/vilyrd /usr/bin/vilyrctl

# Install and enable the procd service
install -m 0755 vilyrd.init /etc/init.d/vilyrd
/etc/init.d/vilyrd enable
/etc/init.d/vilyrd start
```

Open `http://<router-ip>:18443` from your LAN (initial setup is restricted to RFC1918/localhost interfaces).

## CLI

| Command | Purpose |
|---|---|
| `vilyrd [--state-dir DIR] [--listen HOST:PORT] [--dry-run-nft] [--no-dns]` | Run daemon, DNS forwarder, core supervisor, and web UI |
| `vilyrd --version` / `vilyrd -V` | Print binary version |
| `vilyrctl status [--state-dir DIR]` | Show runtime core and routing status |
| `vilyrctl bypass <on\|off> [--state-dir DIR]` | Toggle traffic bypass via SSH |
| `vilyrctl trace <domain-or-ip> [--mac MAC] [--state-dir DIR]` | Trace rule decision for a target or LAN MAC |
| `vilyrctl diag [--state-dir DIR]` | Print redacted diagnostics JSON |
| `vilyrctl parse <uri>` | Parse and validate a `vless://` or `hy2://` URI |

## Build from Source

```bash
# Single-binary builds (frontend + embed-ui Rust release)
./scripts/build-release.sh host
./scripts/build-release.sh aarch64-musl

# Verification
cd frontend && pnpm exec tsc --noEmit && pnpm run build
cd ../backend
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features vilyr-web/embed-ui -- -D warnings
cargo test --workspace --locked --features vilyr-web/embed-ui
```

## Security & Fail-Safe

- State directory (`/etc/vilyr`) is `0700`; `config.json`, `auth.json`, `core.json`, and snapshots are atomically written with `0600`.
- Secrets (`node.secret`, `tls.short_id`, `hy2_obfs_password`, `download_settings.short_id`, subscription URLs) are redacted from logs, diagnostics, exports, and API responses (`__UNCHANGED__`).
- Crash-loop `SafeMode` flushes `table inet vilyr` rules to fail open; core/routing changes use a 30s Dead-Man's-Switch auto-rollback unless confirmed.

## License

GNU AGPL-3.0-only — see [LICENSE](LICENSE).
