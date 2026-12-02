# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-02

### Added
- **SNI-Level Xray Routing (`build_xray_routing`)**: Generates domain routing rules for `redir-in` ordered by `DomainTrie` specificity (exact before suffix, deepest suffix first), preventing CDN shared-IP collisions from sending Direct or `.ru` domains through the foreign proxy. In `BypassRu` preset, automatically appends `["domain:ru", "domain:xn--p1ai"] -> "direct"` after custom rules (preserving `SelectiveRefilter` `.ru` bypass exceptions); under `BypassRu`, `redir-in` SNI `.ru` direct rules also take precedence for `ProxyAll` devices unless overridden by a custom domain `Proxy` rule. Custom rule and preset changes cleanly restart the running core only when Xray routing rules actually change.
- **Optional LAN Client DoH / DoT Blocker (`block_client_doh_dot`)**: Disabled (`false`) by default and configurable under **Engine -> Memory & Low-RAM Tuning**. When enabled, rejects TCP/UDP port `853` and known public DoH resolver IPs on port `443` in `forward` (while returning before transparent proxy interception so `AllProxy`/`BypassRu` cannot override the block), and answers `NXDOMAIN` for public DoH hostnames from LAN peers while exempting loopback (including IPv4-mapped `::ffff:127.0.0.1`).

### Changed
- **DNS Proxy IP Upper TTL Clamp**: Increased dynamic `proxy_v4`/`proxy_v6` timeout upper bound from `7200` seconds (2 hours) to `43200` seconds (12 hours) across both `nftables` (Netlink + `nft` fallback) and `iptables` (`ipset`), reducing mid-session drops for long-lived connections while retaining the `1800`s minimum floor.

## [0.2.0] - 2026-12-02

### Added
- **Universal OpenWrt (`22.03`–`25.12+`) & Multi-Arch Static Builds**: Static musl binaries for `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, and `armv7-unknown-linux-musleabihf` alongside `deploy/openwrt/install.sh` (supporting both `apk` and `opkg`, BusyBox-safe file installation, and automatic `kmod-nft-*` installation).
- **Keenetic & Netcraze (`KeeneticOS 4.x` + Entware) Support**: New `IptablesIpsetDriver` (`iptables`/`iptables-legacy` + `ipset` + `VILYR_DIVERT` TPROXY / Redirect + UDP/QUIC guard), debounced `SIGUSR1` + `vilyrctl reload-firewall` hot firewall re-apply preserving dynamic `ipset` entries, Entware DHCP lease discovery (`/opt/var/lib/misc/dnsmasq.leases`), and `deploy/keenetic/{S99vilyrd,100-vilyr.sh,install.sh}`.
- **`nft_fib_inet` Capability Probe & First-Run Auto-Detection**: Probing `/proc/modules`, `/sys/module`, `modules.builtin`, and `modules.dep` automatically omits `fib daddr type` when `kmod-nft-fib` is absent on minimal OpenWrt; first-run config auto-detects `127.0.0.1:5053` via `/proc/net/udp{,6}` (falling back to `1.1.1.1:53`) and locates installed `xray` binaries under `/usr/bin`, `/opt/sbin`, or `/opt/bin`.

### Fixed
- Silenced Xray-core per-connection `accepted tcp:...` log floods via `"access": "none"` while retaining `"loglevel": "warning"` in RAM `LogRing`.
- Updated `release.yml` `x86_64` build from dynamically linked glibc to static `x86_64-unknown-linux-musl` so binaries run on all `x86_64` OpenWrt and Linux distributions.
- Aligned documentation (`README.md`, `README.ru.md`) with embedded UI size (`~34 KiB` gz), `kmod-nft-fib`, `ip-full`, `Tproxy` UDP/QUIC requirements on `Xray-core`, `OpenWrt 22.03–25.12+`, and KeeneticOS/Netcraze setup.

## [0.1.6] - 2026-12-02

### Added
- Synthetic tunnel activation probe (`POST /api/v1/activation/probe`) streaming a lightweight 204 latency check + up to 512 KiB payload benchmark through SOCKS5 directly inside the 30-second Dead-Man's-Switch confirmation banner.
- Extended router telemetry ring history (`GET /api/v1/diagnostics/telemetry/summary`) with `Live / 1m / 5m / 15m / Avg / Peak` windows on the Overview dashboard covering CPU %, `softirq %`, Load `1m/5m/15m`, `MemAvailable`, `vilyrd`/`xray` RSS & open FDs, `zram` Swap, WAN `RX/TX Mbps & pps`, Conntrack, sockets (`used / TCP / TW / UDP`), and SoC temperature.

### Fixed
- Cleared the pre-filled `'admin'` username value on the login form (`AuthGate.tsx`) and added `name="username"` / `name="password"` attributes so browser password managers populate saved credentials properly.

## [0.1.5] - 2026-12-02

### Fixed
- **Critical**: Eliminated the `nft -f -` fork-storm during DNS bursts on low-RAM routers (256 MiB / `mtk-wdt` 30s hardware watchdog) by updating `proxy_v4` / `proxy_v6` directly via Linux `AF_NETLINK` `NFT_MSG_NEWSETELEM` batches with a coalescing DNS IP batcher (`ProxyIpBatcher`), serializing CLI `nft` execution behind `exec_lock`, and dropping duplicate `re:filter` buffers early during ruleset commits.
- Hardened `dns_prerouting` and `prerouting` chains with `iifname "lo" return` and `fib daddr type { local, broadcast, multicast } return` guards so router-terminated and WAN return flows are safely bypassed in both `Tproxy` and `AllProxy` modes.

## [0.1.4] - 2026-12-02

### Fixed
- **Critical**: Moved Redirect-mode UDP/QUIC `reject` rules out of `hook prerouting` (`block_filter`) into a dedicated `hook forward priority filter - 5` chain (`redirect_udp_guard`) so Linux kernels with `panic_on_oops=1` (e.g. AX3000T `6.12.112`) never hit a pre-routing null `skb_dst` Oops inside `nf_send_unreach` when browsers/apps send HTTP/3 or Discord UDP traffic.

## [0.1.3] - 2026-12-02

### Fixed
- Return immediate `NXDOMAIN` (`rcode=3`) for browser/OS DoH and Private Relay canary domains (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`) in `vilyr-routing`'s DNS forwarder so browsers do not bypass router DNS-guided `nftables` routing.
- Clamp dynamically inserted `proxy_v4` / `proxy_v6` nftables element timeouts to `1800s..7200s` (30m–2h) and cache refresh window to `60s..600s` so short CDN DNS TTLs (60–120s) cannot drop active browser connections prematurely.

## [0.1.2] - 2026-12-02

### Added
- Material 3 inline button and segmented-control loading spinners (`RippleButton` & `SegmentedControl` `loading` states + in-flight request locking) across activation, probing, subscription sync, `re:filter` sync, routing presets, per-device MAC policies, rule CRUD, rollback confirmation, and engine switching.
- Automatic `re:filter` list refresh scheduler (`refilter_auto_sync_hours`, default `24h`, configurable via `PUT /api/v1/routing/refilter/schedule` and the Routing view).

### Fixed
- Deduplicated repeated identical toast notifications so multiple clicks never flood the notification stack.

## [0.1.1] - 2026-12-02

### Added
- Background subscription auto-sync scheduler (`auto_sync_hours`, checked every 5 minutes) with automatic fallback via the active proxy SOCKS5 port and `PUT /api/v1/subscriptions/{id}` endpoint.
- Explicit `x_padding_header`, `x_padding_key`, `x_padding_method`, `x_padding_placement`, and `uplink_data_*` support in `XhttpExtra`, plus editable fork binary paths (`xray*`) in `EngineView`.
- Overview alert card when `selective_refilter` has 0 loaded domains/CIDRs so missing `re:filter` lists are immediately visible and actionable in one click.

### Fixed
- Mixed integer/empty-string `extra.xmux` fields (such as `"cMaxReuseTimes": 0` and `"maxConcurrency": ""`), numeric `xPaddingBytes`, and `security=tls` SNI defaults when parsing VLESS XHTTP subscription URIs.
- Surfaced partial subscription `parse_errors` in sync API responses, `last_error`, and UI notifications instead of silently dropping unparsed lines.
- Allowed safe `xray-*` fork executable names under `/usr/bin/`, `/usr/local/bin/`, and `/opt/` in `validate_bin_path`.

## [0.1.0] - 2026-12-02

### Added
- Dual-core supervisor (`vilyr-core`) supporting `Xray-core` (Go low-memory env profile) and `xray-rust`, pre-flight dry-run validation, `PR_SET_PDEATHSIG` teardown, and 30s Dead-Man's-Switch rollback.
- Transport and URI parser support for `VLESS + REALITY`, `XHTTP` (`xmux`, `xPaddingObfsMode`, nested `downloadSettings`), and `Hysteria2` (`ALPN h3`, Salamander/brutal, `pinnedPeerCertSha256`) with 256 MiB OOM guardrails.
- Zero-`.dat` selective routing (`vilyr-routing`) with reversed-label `DomainTrie`, coalesced IPv4/IPv6 `CidrSet`, dual-stack RFC 1035 UDP/TCP DNS forwarder, and standalone `table inet vilyr` (`Redirect` / `Tproxy`).
- Embedded Material You Preact/TypeScript SPA (`vilyr-web`, `--features embed-ui`) with Argon2id + CSRF auth, RU/EN localization, dynamic OKLCH palettes, and SSE telemetry.
- Multicall `vilyrd` / `vilyrctl` CLI (`status`, `bypass`, `trace`, `diag`, `parse`, `--version`) and OpenWrt `procd` init script (`deploy/openwrt/vilyrd.init`).
