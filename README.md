# Vilyr — Edge Selective Router

Lightweight selective proxy and DNS-guided routing daemon for resource-constrained OpenWrt routers (256 MiB RAM / 60 MiB Flash, e.g. Xiaomi AX3000T `MT7981B`) and Linux hosts.

## Key Capabilities

- **Dual-Core Supervisor (`vilyr-core`)**: Supports both official `Xray-core` (Go, memory-capped with `GOMEMLIMIT=40MiB`, `GOGC=50`, `GODEBUG=madvdontneed=1`, `GOMAXPROCS=2`) and `xray-rust` (`XRAY_TUN_PROFILE=low-memory`), switchable with pre-flight dry-run validation and a 30s Dead-Man's-Switch auto-rollback.
- **Russia 2026 Censorship-Bypass Transports**: First-class `XHTTP` (`auto`, `stream-one`, `packet-up`, `stream-up`, `xmux`, `xPaddingObfsMode`, nested `downloadSettings`), `VLESS + REALITY`, and `Hysteria2` (`ALPN h3`, `finalmask` Salamander/brutal, `pinnedPeerCertSha256`), plus 256 MiB OOM guardrails.
- **Zero-`.dat` Selective Routing (`vilyr-routing`)**: Reversed-label `DomainTrie` + coalesced IPv4/IPv6 `CidrSet` paired with an in-process RFC 1035 UDP/TCP DNS forwarder (`0.0.0.0:5353`) that populates standalone `table inet vilyr` (`nftables`, auto-probing `Redirect` vs family-qualified `Tproxy`) before returning DNS replies.
- **Material You Single-Binary UI (`vilyr-web`, `frontend/`)**: Preact + Signals + TypeScript UI using dynamic OKLCH tonal palettes, live OS `AccentColor` detection, 7 color seeds, Dark/Light/Auto modes, RU/EN localization, Argon2id auth (`16 MiB` single-flight), CSRF protection, and SSE live telemetry — gzipped (`< 80 KiB`) and embedded directly inside `vilyrd` via `--features embed-ui`.

## Workspace Layout

```
backend/
  crates/
    vilyr-core/     # Secrets, atomic 0600 ConfigStore, URI/XHTTP parser, guardrails, core supervisor, HTTPS fetcher
    vilyr-routing/  # Compact DomainTrie, coalesced CidrSet, RFC 1035 DNS forwarder, table inet vilyr, sysctl
    vilyr-web/      # Axum REST/SSE API, Argon2id + CSRF auth, 30s rollback, /proc telemetry, embed-ui assets
    vilyrd/         # Multicall daemon & CLI (`vilyrd` / `vilyrctl`), SIGHUP reload, SafeMode fail-open
frontend/           # Material 3 Expressive / Material You Preact + TS SPA
deploy/openwrt/     # OpenWrt 25.12 procd init script (`vilyrd.init`)
scripts/            # End-to-end build helper (`build-release.sh`)
```

## Build & Verification

```bash
# Backend checks & tests
cd backend
cargo +1.96.0 fmt --all -- --check
cargo +1.96.0 clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Full single-binary build (frontend + embed-ui Rust release)
./scripts/build-release.sh host
./scripts/build-release.sh aarch64-musl
```

## OpenWrt 25.12 Installation (`aarch64` / AX3000T)

1. Copy the statically linked `vilyrd` binary to `/usr/bin/vilyrd` (`chmod 755`).
2. Create the multicall CLI symlink: `ln -sf /usr/bin/vilyrd /usr/bin/vilyrctl`.
3. Install `deploy/openwrt/vilyrd.init` to `/etc/init.d/vilyrd` (`chmod 755`):
   ```sh
   /etc/init.d/vilyrd enable
   /etc/init.d/vilyrd start
   ```
4. Open `http://<router-ip>:18443` from your LAN (initial setup is restricted to RFC1918/localhost interfaces).
5. Use `/usr/bin/vilyrctl bypass on` / `off` or `vilyrctl trace youtube.com` cleanly from SSH at any time.

## Security Model

- All secrets (`node.secret`, `tls.short_id`, `hy2_obfs_password`, `download_settings.short_id`, subscription URLs) are redacted from logs, diagnostic bundles, exports, and API reads (`__UNCHANGED__`).
- Config files (`config.json`, `auth.json`, snapshots, `core.json`) are atomically written with `0600` permissions inside `0700` state directories.
- Web sessions use `HttpOnly; SameSite=Strict` cookies + constant-time `X-CSRF-Token` validation and IP login rate-limiting.
