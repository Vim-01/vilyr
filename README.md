# Vilyr — Edge Selective Router

Lightweight Rust (`vilyrd` + `vilyrctl`) control plane, DNS-guided packet router, and embedded Web UI (~34 KiB gzipped) for **OpenWrt (`22.03 – 25.12+`)**, **Keenetic / Netcraze (`KeeneticOS 4.x + Entware`)**, and standalone Linux edge routers.

## Architecture & Key Capabilities

- **Single Static Binary (`vilyrd` / `vilyrctl`)**: Async Tokio daemon embedding the Preact/Vite Web UI (`rust-embed`, HTTP+SSE, session cookies + CSRF, Argon2id, brute-force lockouts). No LuCI, Python, or Node runtime required on the router.
- **Dual Firewall Backends (Auto-Detected)**:
  - **OpenWrt / Modern Linux (`nftables`)**: Owns an isolated `table inet vilyr` (`fw4`-independent). Automatically probes `/proc/modules`, `/sys/module`, `modules.builtin`, and `modules.dep` for `nft_tproxy`, `nft_socket`, `nft_redir`, and `nft_fib_inet` (omitting `fib daddr type` automatically when `kmod-nft-fib` is absent on minimal images).
  - **Keenetic / Netcraze / Legacy Linux (`iptables` + `ipset`)**: Manages `VILYR_*` custom chains (`VILYR_DIVERT` + `TPROXY`, or `REDIRECT` + UDP/QUIC guard) and `ipset` tables (`hash:ip` with TTL and `hash:net` with `/0` split to `/1`). Integrates with KeeneticOS NDM via `/opt/etc/ndm/netfilter.d/100-vilyr.sh` (`vilyrctl reload-firewall` -> debounced `SIGUSR1` without flushing learned dynamic proxy IPs or restarting Xray).
- **Zero-Fork Dynamic Routing**: Dual-stack (`[::]:5353`) UDP/TCP DNS forwarder populates `proxy_v4`/`proxy_v6` directly via Linux `AF_NETLINK` `NFT_MSG_NEWSETELEM` batches on `nftables` or coalesced `ipset restore -exist` on `iptables`. First-run config auto-detects local `127.0.0.1:5053` (`https-dns-proxy`) via `/proc/net/udp{,6}` or falls back to `1.1.1.1:53`.
- **Dual Proxy Core Engines**: Managed `Xray-core` (VLESS, XHTTP, Reality, Hysteria2, `access: "none"` + `loglevel: "warning"` to RAM `LogRing` with zero flash writes) and optional `xray-rust` (`Tproxy` required).
- **Dead-Man's-Switch & Rich Telemetry**: 30s auto-rollback on tunnel/engine activation with built-in SOCKS5 probe (`POST /api/v1/activation/probe`), emergency bypass (`vilyrctl bypass on`), and `Live / 1m / 5m / 15m / Avg / Peak` router telemetry (CPU %, softirq %, RAM, Xray RSS/FDs, conntrack, sockets, WAN Mbps/pps, SoC temperature).

## Supported Architectures

Static musl releases are published for:

- `x86_64` (`vilyrd-linux-x86_64-musl`)
- `aarch64` (`vilyrd-linux-aarch64-musl` — e.g. Xiaomi AX3000T / Filogic, RPi4/5, ARM64 routers)
- `armv7` (`vilyrd-linux-armv7-musleabihf` — ARMv7 OpenWrt & Keenetic routers)

> **Note on MIPS/MIPSEL**: 32-bit `mips` / `mipsel` routers are unsupported due to upstream `ring` crate architecture constraints.

## Installation on OpenWrt (`22.03 – 25.12+`)

Both `apk` (24.10+ / 25.x) and `opkg` (22.03 / 23.05 / 24.10) are supported.

### One-Line Installer

```sh
curl -fsSL https://github.com/Vim-01/vilyr/releases/latest/download/vilyr-openwrt-install.sh | sh
```

*(If `curl` is not installed yet, use `uclient-fetch -O - ... | sh`.)*

### Manual OpenWrt Setup (BusyBox-Safe)

1. Install packages (`apk add` or `opkg install`):
   - Required: `nftables-json` *(or `nftables`)*, `kmod-nft-nat`, `kmod-nft-redir`, `ip-full`, `ca-bundle`, `xray-core`
   - Recommended: `kmod-nft-fib` (router-terminated local/WAN guard)
   - Required for **full UDP/QUIC (`Tproxy` mode)** even with `Xray-core`: `kmod-nft-tproxy`, `kmod-nft-socket` *(without them, Vilyr automatically selects `Redirect` TCP mode + ICMP-reject UDP/QUIC guard)*
2. Place binary using `mv`/`cp` + `chmod` *(stock BusyBox lacks the GNU `install` command)*:
   ```sh
   rm -f /usr/bin/vilyrd
   mv /tmp/vilyrd-linux-aarch64-musl /usr/bin/vilyrd
   chmod 0755 /usr/bin/vilyrd
   ln -sf /usr/bin/vilyrd /usr/bin/vilyrctl
   ```
3. Install [`deploy/openwrt/vilyrd.init`](deploy/openwrt/vilyrd.init) to `/etc/init.d/vilyrd`, `chmod 0755 /etc/init.d/vilyrd`, then run `/etc/init.d/vilyrd enable && /etc/init.d/vilyrd start`.
4. Open `http://<router-ip>:18443` and create your admin account.

> **OpenWrt `dnsmasq` integration**: If you want router LAN DNS on port 53 forwarded into Vilyr without nftables `dns_prerouting` or using `https-dns-proxy` on `127.0.0.1:5053`, configure `upstream_dns` in **Engine** (Vilyr auto-selects `127.0.0.1:5053` when active on first run, else `1.1.1.1:53`).

## Installation on Keenetic / Netcraze (`KeeneticOS 4.x + Entware`)

Requires **Entware (`/opt/bin/opkg`)** on USB storage or internal flash, plus **Netfilter kernel modules** OS component in Keenetic Web UI for full TPROXY UDP/QUIC support (otherwise Vilyr runs safely in `Redirect` mode).

### One-Line Entware Installer

```sh
curl -fsSL https://github.com/Vim-01/vilyr/releases/latest/download/vilyr-keenetic-install.sh | sh
```

The installer sets up:
- Entware dependencies (`iptables`, `ipset`, `ip-full`, `ca-bundle`, `curl`, optional `xray-core`)
- `/opt/sbin/vilyrd` & symlink `/opt/sbin/vilyrctl`
- State directory `/opt/etc/vilyr` (auto-detected by `vilyrd`/`vilyrctl`)
- Init script `/opt/etc/init.d/S99vilyrd`
- Keenetic NDM netfilter hook [`deploy/keenetic/100-vilyr.sh`](deploy/keenetic/100-vilyr.sh) at `/opt/etc/ndm/netfilter.d/100-vilyr.sh`, calling `vilyrctl reload-firewall` (`SIGUSR1` debounced reapply) whenever KeeneticOS NDM rebuilds firewall chains.

## CLI & Development

```sh
vilyrctl status
vilyrctl bypass on|off
vilyrctl reload-firewall
vilyrctl trace youtube.com
vilyrctl diag
vilyrd --firewall-backend auto|nftables|iptables --state-dir /etc/vilyr
```

Build locally:

```sh
./scripts/build-release.sh host        # native binary -> dist/
./scripts/build-release.sh all         # x86_64, aarch64, armv7 static musl binaries (uses cross)
```
