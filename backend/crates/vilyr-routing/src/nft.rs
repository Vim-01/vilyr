use crate::cidr::CidrSet;
use crate::error::RoutingError;
use std::collections::HashSet;
use std::fs;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use vilyr_core::{AppConfig, DeviceMode, RoutingPreset, RuleAction, RuleKind, TproxyMode};

/// Validates a canonical lowercase 6-octet colon-separated MAC address (`aa:bb:cc:dd:ee:ff`).
pub fn is_valid_mac(mac: &str) -> bool {
    let bytes = mac.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    bytes.chunks(3).enumerate().all(|(idx, chunk)| {
        let hex_ok = chunk[0].is_ascii_hexdigit() && chunk[1].is_ascii_hexdigit();
        if idx < 5 {
            hex_ok && chunk[2] == b':'
        } else {
            hex_ok && chunk.len() == 2
        }
    })
}

/// Kernel nftables module capability probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub has_nft_core: bool,
    pub has_nft_redir: bool,
    pub has_nft_tproxy: bool,
    pub has_nft_socket: bool,
}

impl KernelCapabilities {
    /// Probes loaded modules from `/proc/modules` and `/sys/module/*`.
    pub fn probe_host() -> Self {
        let proc_modules = fs::read_to_string("/proc/modules").unwrap_or_default();
        let has_sys = |name: &str| Path::new("/sys/module").join(name).exists();
        Self::from_modules_and_probes(
            &proc_modules,
            has_sys("nf_tables"),
            has_sys("nft_redir"),
            has_sys("nft_tproxy"),
            has_sys("nft_socket"),
        )
    }

    /// Parses module capabilities from `/proc/modules` text and sysfs existence booleans.
    pub fn from_modules_and_probes(
        proc_modules: &str,
        sys_nf_tables: bool,
        sys_nft_redir: bool,
        sys_nft_tproxy: bool,
        sys_nft_socket: bool,
    ) -> Self {
        let loaded: HashSet<&str> = proc_modules
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        Self {
            has_nft_core: sys_nf_tables || loaded.contains("nf_tables"),
            has_nft_redir: sys_nft_redir
                || loaded.contains("nft_redir")
                || loaded.contains("nft_nat"),
            has_nft_tproxy: sys_nft_tproxy || loaded.contains("nft_tproxy"),
            has_nft_socket: sys_nft_socket || loaded.contains("nft_socket"),
        }
    }

    /// Resolves `Auto` into `Tproxy` when both `nft_tproxy` and `nft_socket` are present,
    /// falling back to `Redirect` otherwise (e.g., stock OpenWrt 25.12 AX3000T).
    pub fn resolve_mode(&self, requested: TproxyMode) -> TproxyMode {
        match requested {
            TproxyMode::Auto => {
                if self.has_nft_tproxy && self.has_nft_socket {
                    TproxyMode::Tproxy
                } else {
                    TproxyMode::Redirect
                }
            }
            explicit => explicit,
        }
    }
}

/// Parameters required to render standalone `table inet vilyr`.
#[derive(Debug, Clone)]
pub struct NftRenderParams {
    pub bypass_enabled: bool,
    pub mode: TproxyMode,
    pub preset: RoutingPreset,
    pub redir_port: u16,
    pub dns_listen_port: u16,
    pub dns_intercept: bool,
    pub vps_endpoints: Vec<IpAddr>,
    pub static_proxy_v4_cidrs: Vec<String>,
    pub static_proxy_v6_cidrs: Vec<String>,
    pub direct_v4_cidrs: Vec<String>,
    pub direct_v6_cidrs: Vec<String>,
    pub block_v4_cidrs: Vec<String>,
    pub block_v6_cidrs: Vec<String>,
    pub bypass_macs: Vec<String>,
    pub proxy_all_macs: Vec<String>,
}

/// Shared builder constructing [`NftRenderParams`] consistently for both daemon and `vilyrctl`.
pub fn build_nft_params(
    cfg: &AppConfig,
    effective_mode: TproxyMode,
    refilter_cidrs_txt: &str,
) -> Result<NftRenderParams, RoutingError> {
    let mut vps_endpoints = Vec::new();
    for node in &cfg.nodes {
        if let Ok(ip) = node.address.parse::<IpAddr>() {
            vps_endpoints.push(ip);
        }
    }

    let mut proxy_v4 = Vec::new();
    let mut proxy_v6 = Vec::new();
    let mut direct_v4 = Vec::new();
    let mut direct_v6 = Vec::new();
    let mut block_v4 = Vec::new();
    let mut block_v6 = Vec::new();

    if !refilter_cidrs_txt.trim().is_empty() {
        let (set, _) = CidrSet::from_list_lenient(refilter_cidrs_txt);
        proxy_v4.extend(set.to_v4_cidrs());
        proxy_v6.extend(set.to_v6_cidrs());
    }

    for rule in &cfg.routing.custom_rules {
        if rule.kind == RuleKind::Cidr {
            // Canonicalize single CIDR strictly before putting it into nftables script
            let mut single = CidrSet::new();
            single.insert(&rule.pattern)?;
            let v4s = single.to_v4_cidrs();
            let v6s = single.to_v6_cidrs();
            match rule.action {
                RuleAction::Proxy => {
                    proxy_v4.extend(v4s);
                    proxy_v6.extend(v6s);
                }
                RuleAction::Direct => {
                    direct_v4.extend(v4s);
                    direct_v6.extend(v6s);
                }
                RuleAction::Block => {
                    block_v4.extend(v4s);
                    block_v6.extend(v6s);
                }
            }
        }
    }

    let mut bypass_macs = Vec::new();
    let mut proxy_all_macs = Vec::new();
    for dev in cfg.routing.devices.values() {
        let norm_mac = dev.mac.trim().to_ascii_lowercase();
        if !is_valid_mac(&norm_mac) {
            return Err(RoutingError::InvalidPattern(format!(
                "invalid MAC address '{}'",
                dev.mac
            )));
        }
        match dev.mode {
            DeviceMode::DirectAll => bypass_macs.push(norm_mac),
            DeviceMode::ProxyAll => proxy_all_macs.push(norm_mac),
            DeviceMode::Default => {}
        }
    }

    Ok(NftRenderParams {
        bypass_enabled: cfg.bypass_enabled,
        mode: effective_mode,
        preset: cfg.routing.preset,
        redir_port: cfg.tuning.redir_port,
        dns_listen_port: cfg.tuning.dns_listen_port,
        dns_intercept: cfg.tuning.dns_listen_port > 0,
        vps_endpoints,
        static_proxy_v4_cidrs: proxy_v4,
        static_proxy_v6_cidrs: proxy_v6,
        direct_v4_cidrs: direct_v4,
        direct_v6_cidrs: direct_v6,
        block_v4_cidrs: block_v4,
        block_v6_cidrs: block_v6,
        bypass_macs,
        proxy_all_macs,
    })
}

/// Renders an idempotent, atomic standalone `table inet vilyr` nftables script.
pub fn render_vilyr_ruleset(params: &NftRenderParams) -> Result<String, RoutingError> {
    for mac in params
        .bypass_macs
        .iter()
        .chain(params.proxy_all_macs.iter())
    {
        if !is_valid_mac(mac) {
            return Err(RoutingError::InvalidPattern(format!(
                "refusing invalid MAC address '{mac}' in nft ruleset"
            )));
        }
    }

    if params.bypass_enabled || params.preset == RoutingPreset::DirectOnly {
        return Ok("table inet vilyr\nflush table inet vilyr\n".to_string());
    }

    let mut out = String::with_capacity(3072);
    out.push_str("table inet vilyr\nflush table inet vilyr\ntable inet vilyr {\n");

    // Dynamic DNS-populated proxy IP sets (entries auto-expire by TTL)
    out.push_str("    set proxy_v4 {\n        type ipv4_addr\n        flags timeout\n        timeout 1h\n    }\n");
    out.push_str("    set proxy_v6 {\n        type ipv6_addr\n        flags timeout\n        timeout 1h\n    }\n");

    let emit_interval_set = |buf: &mut String, name: &str, family: &str, elems: &[String]| {
        buf.push_str(&format!(
            "    set {name} {{\n        type {family}\n        flags interval\n        auto-merge\n"
        ));
        if !elems.is_empty() {
            buf.push_str(&format!("        elements = {{ {} }}\n", elems.join(", ")));
        }
        buf.push_str("    }\n");
    };

    emit_interval_set(
        &mut out,
        "static_cidr_v4",
        "ipv4_addr",
        &params.static_proxy_v4_cidrs,
    );
    emit_interval_set(
        &mut out,
        "static_cidr_v6",
        "ipv6_addr",
        &params.static_proxy_v6_cidrs,
    );
    emit_interval_set(&mut out, "direct_v4", "ipv4_addr", &params.direct_v4_cidrs);
    emit_interval_set(&mut out, "direct_v6", "ipv6_addr", &params.direct_v6_cidrs);
    emit_interval_set(&mut out, "block_v4", "ipv4_addr", &params.block_v4_cidrs);
    emit_interval_set(&mut out, "block_v6", "ipv6_addr", &params.block_v6_cidrs);

    let (vps_v4, vps_v6): (Vec<String>, Vec<String>) =
        params
            .vps_endpoints
            .iter()
            .fold((Vec::new(), Vec::new()), |(mut a, mut b), ip| {
                match ip {
                    IpAddr::V4(v4) => a.push(v4.to_string()),
                    IpAddr::V6(v6) => b.push(v6.to_string()),
                }
                (a, b)
            });

    out.push_str("    set vps_endpoints_v4 {\n        type ipv4_addr\n");
    if !vps_v4.is_empty() {
        out.push_str(&format!("        elements = {{ {} }}\n", vps_v4.join(", ")));
    }
    out.push_str("    }\n");

    out.push_str("    set vps_endpoints_v6 {\n        type ipv6_addr\n");
    if !vps_v6.is_empty() {
        out.push_str(&format!("        elements = {{ {} }}\n", vps_v6.join(", ")));
    }
    out.push_str("    }\n");

    out.push_str("    set bypass_macs {\n        type ether_addr\n");
    if !params.bypass_macs.is_empty() {
        out.push_str(&format!(
            "        elements = {{ {} }}\n",
            params.bypass_macs.join(", ")
        ));
    }
    out.push_str("    }\n");

    out.push_str("    set proxy_all_macs {\n        type ether_addr\n");
    if !params.proxy_all_macs.is_empty() {
        out.push_str(&format!(
            "        elements = {{ {} }}\n",
            params.proxy_all_macs.join(", ")
        ));
    }
    out.push_str("    }\n");

    let use_tproxy = params.mode == TproxyMode::Tproxy;
    let need_udp_guard = !use_tproxy
        && (params.preset != RoutingPreset::DirectOnly || !params.proxy_all_macs.is_empty());

    // Prerouting blocklist chain only drops explicitly blocked CIDRs (never use `reject` in prerouting,
    // because Linux kernels without skb_dst before routing lookup can panic inside nf_send_unreach).
    if !params.block_v4_cidrs.is_empty() || !params.block_v6_cidrs.is_empty() {
        out.push_str(
            "    chain block_filter {\n        type filter hook prerouting priority -155; policy accept;\n",
        );
        out.push_str("        ip daddr @block_v4 drop\n");
        out.push_str("        ip6 daddr @block_v6 drop\n");
        out.push_str("    }\n");
    }

    // Redirect-mode UDP/QUIC leak guard MUST live in `hook forward` (after ip_route_input allocates skb_dst),
    // safely rejecting proxied non-DNS UDP with ICMP Port Unreachable so HTTP/3 & WebRTC fall back to proxied TCP.
    if need_udp_guard {
        out.push_str(
            "    chain redirect_udp_guard {\n        type filter hook forward priority filter - 5; policy accept;\n",
        );
        out.push_str("        meta mark 0xff return\n");
        out.push_str("        meta l4proto != udp return\n");
        out.push_str("        udp dport 53 return\n");
        out.push_str("        ip daddr @vps_endpoints_v4 return\n");
        out.push_str("        ip6 daddr @vps_endpoints_v6 return\n");
        out.push_str("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n");
        out.push_str("        ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return\n");
        out.push_str("        ether saddr @bypass_macs return\n");
        out.push_str("        ip daddr @direct_v4 return\n");
        out.push_str("        ip6 daddr @direct_v6 return\n");
        out.push_str("        ether saddr @proxy_all_macs reject\n");
        match params.preset {
            RoutingPreset::AllProxy => {
                out.push_str("        reject\n");
            }
            RoutingPreset::SelectiveRefilter | RoutingPreset::BypassRu => {
                out.push_str("        ip daddr @proxy_v4 reject\n");
                out.push_str("        ip6 daddr @proxy_v6 reject\n");
                out.push_str("        ip daddr @static_cidr_v4 reject\n");
                out.push_str("        ip6 daddr @static_cidr_v6 reject\n");
            }
            RoutingPreset::DirectOnly => {}
        }
        out.push_str("    }\n");
    }

    // DNS interception runs in nat prerouting BEFORE RFC1918 return so LAN->router:53 queries are captured
    if params.dns_intercept {
        out.push_str(
            "    chain dns_prerouting {\n        type nat hook prerouting priority dstnat - 10; policy accept;\n",
        );
        out.push_str("        meta mark 0xff return\n");
        out.push_str("        ip daddr 127.0.0.0/8 return\n");
        out.push_str("        ip6 daddr ::1/128 return\n");
        out.push_str("        ether saddr @bypass_macs return\n");
        out.push_str(&format!(
            "        udp dport 53 redirect to :{}\n",
            params.dns_listen_port
        ));
        out.push_str(&format!(
            "        tcp dport 53 redirect to :{}\n",
            params.dns_listen_port
        ));
        out.push_str("    }\n");
    }

    let chain_type = if use_tproxy { "filter" } else { "nat" };
    let hook_priority = if use_tproxy { "mangle" } else { "dstnat - 5" };

    out.push_str(&format!(
        "    chain prerouting {{\n        type {chain_type} hook prerouting priority {hook_priority}; policy accept;\n"
    ));
    out.push_str("        meta mark 0xff return\n");
    if use_tproxy && params.dns_intercept {
        // Let port 53 traffic fall through from mangle (-150) to dns_prerouting (dstnat - 10)
        out.push_str("        meta l4proto { tcp, udp } th dport 53 return\n");
    }
    out.push_str("        ip daddr @vps_endpoints_v4 return\n");
    out.push_str("        ip6 daddr @vps_endpoints_v6 return\n");
    out.push_str("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n");
    out.push_str("        ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return\n");
    out.push_str("        ether saddr @bypass_macs return\n");
    out.push_str("        ip daddr @direct_v4 return\n");
    out.push_str("        ip6 daddr @direct_v6 return\n");

    if use_tproxy {
        out.push_str(
            "        meta l4proto { tcp, udp } socket transparent 1 meta mark set 0x1 accept\n",
        );
        let port = params.redir_port;
        out.push_str(&format!(
            "        ether saddr @proxy_all_macs meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{port} meta mark set 0x1 accept\n"
        ));
        out.push_str(&format!(
            "        ether saddr @proxy_all_macs meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{port} meta mark set 0x1 accept\n"
        ));
        match params.preset {
            RoutingPreset::AllProxy => {
                out.push_str(&format!(
                    "        meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{port} meta mark set 0x1 accept\n"
                ));
                out.push_str(&format!(
                    "        meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{port} meta mark set 0x1 accept\n"
                ));
            }
            RoutingPreset::SelectiveRefilter | RoutingPreset::BypassRu => {
                out.push_str(&format!(
                    "        ip daddr @proxy_v4 meta l4proto {{ tcp, udp }} tproxy ip to :{port} meta mark set 0x1 accept\n"
                ));
                out.push_str(&format!(
                    "        ip6 daddr @proxy_v6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{port} meta mark set 0x1 accept\n"
                ));
                out.push_str(&format!(
                    "        ip daddr @static_cidr_v4 meta l4proto {{ tcp, udp }} tproxy ip to :{port} meta mark set 0x1 accept\n"
                ));
                out.push_str(&format!(
                    "        ip6 daddr @static_cidr_v6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{port} meta mark set 0x1 accept\n"
                ));
            }
            RoutingPreset::DirectOnly => {}
        }
    } else {
        let port = params.redir_port;
        out.push_str(&format!(
            "        ether saddr @proxy_all_macs meta l4proto tcp redirect to :{port}\n"
        ));
        match params.preset {
            RoutingPreset::AllProxy => {
                out.push_str(&format!("        meta l4proto tcp redirect to :{port}\n"));
            }
            RoutingPreset::SelectiveRefilter | RoutingPreset::BypassRu => {
                out.push_str(&format!(
                    "        ip daddr @proxy_v4 meta l4proto tcp redirect to :{port}\n"
                ));
                out.push_str(&format!(
                    "        ip6 daddr @proxy_v6 meta l4proto tcp redirect to :{port}\n"
                ));
                out.push_str(&format!(
                    "        ip daddr @static_cidr_v4 meta l4proto tcp redirect to :{port}\n"
                ));
                out.push_str(&format!(
                    "        ip6 daddr @static_cidr_v6 meta l4proto tcp redirect to :{port}\n"
                ));
            }
            RoutingPreset::DirectOnly => {}
        }
    }

    out.push_str("    }\n}\n");
    Ok(out)
}

/// Renders an incremental `nft add element` command for dynamically resolved DNS answers.
pub fn render_add_proxy_ips_script(v4: &[IpAddr], v6: &[IpAddr], ttl_secs: u32) -> Option<String> {
    let clamped_ttl = ttl_secs.clamp(1800, 7200);
    let mut cmds = String::new();

    let v4_elems: Vec<String> = v4
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(addr) => Some(format!("{addr} timeout {clamped_ttl}s")),
            IpAddr::V6(_) => None,
        })
        .collect();
    if !v4_elems.is_empty() {
        cmds.push_str(&format!(
            "add element inet vilyr proxy_v4 {{ {} }}\n",
            v4_elems.join(", ")
        ));
    }

    let v6_elems: Vec<String> = v6
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(addr) => Some(format!("{addr} timeout {clamped_ttl}s")),
            IpAddr::V4(_) => None,
        })
        .collect();
    if !v6_elems.is_empty() {
        cmds.push_str(&format!(
            "add element inet vilyr proxy_v6 {{ {} }}\n",
            v6_elems.join(", ")
        ));
    }

    if cmds.is_empty() {
        None
    } else {
        Some(cmds)
    }
}

pub type NftFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RoutingError>> + Send + 'a>>;

/// Abstraction over nftables execution (`SystemNftDriver` in production, `DryRunNftDriver` in tests).
pub trait NftDriver: Send + Sync {
    fn check_syntax<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()>;
    fn apply_script<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()>;
    fn configure_tproxy_policy_routing<'a>(&'a self, enable: bool) -> NftFuture<'a, ()>;
    fn teardown<'a>(&'a self) -> NftFuture<'a, ()>;
}

/// Real `nft` binary driver invoking `/usr/sbin/nft` or `nft` on stdin (`-f -`).
#[derive(Debug, Clone)]
pub struct SystemNftDriver {
    nft_bin: String,
}

impl SystemNftDriver {
    pub fn new(nft_bin: impl Into<String>) -> Self {
        Self {
            nft_bin: nft_bin.into(),
        }
    }

    async fn run_nft(&self, check_only: bool, script: &str) -> Result<(), RoutingError> {
        let mut cmd = Command::new(&self.nft_bin);
        if check_only {
            cmd.arg("-c");
        }
        cmd.arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| RoutingError::Nft(format!("failed to spawn '{}': {e}", self.nft_bin)))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).await?;
            stdin.shutdown().await?;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(RoutingError::Nft(format!("nft failed: {}", err.trim())));
        }
        Ok(())
    }
}

impl Default for SystemNftDriver {
    fn default() -> Self {
        Self::new("nft")
    }
}

impl NftDriver for SystemNftDriver {
    fn check_syntax<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()> {
        Box::pin(self.run_nft(true, script))
    }

    fn apply_script<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()> {
        Box::pin(self.run_nft(false, script))
    }

    fn configure_tproxy_policy_routing<'a>(&'a self, enable: bool) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let cmds: &[&[&str]] = if enable {
                &[
                    &["rule", "del", "fwmark", "0x1", "lookup", "100"],
                    &["rule", "add", "fwmark", "0x1", "lookup", "100"],
                    &[
                        "route",
                        "replace",
                        "local",
                        "0.0.0.0/0",
                        "dev",
                        "lo",
                        "table",
                        "100",
                    ],
                    &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
                    &["-6", "rule", "add", "fwmark", "0x1", "lookup", "100"],
                    &[
                        "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", "100",
                    ],
                ]
            } else {
                &[
                    &["rule", "del", "fwmark", "0x1", "lookup", "100"],
                    &["route", "flush", "table", "100"],
                    &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
                    &["-6", "route", "flush", "table", "100"],
                ]
            };
            for args in cmds {
                let is_cleanup = args.contains(&"del") || args.contains(&"flush");
                match Command::new("ip").args(*args).output().await {
                    Ok(out) if !out.status.success() && !is_cleanup => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        tracing::warn!(
                            "ip {} failed ({}): {}",
                            args.join(" "),
                            out.status,
                            stderr.trim()
                        );
                    }
                    Err(e) if !is_cleanup => {
                        tracing::warn!("failed to run 'ip {}': {e}", args.join(" "));
                    }
                    _ => {}
                }
            }
            Ok(())
        })
    }

    fn teardown<'a>(&'a self) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let script = "table inet vilyr\ndelete table inet vilyr\n";
            self.run_nft(false, script).await
        })
    }
}

/// In-memory nftables mock driver capturing all rendered scripts & incremental element additions.
#[derive(Debug, Default)]
pub struct DryRunNftDriver {
    scripts: Arc<Mutex<Vec<String>>>,
}

impl DryRunNftDriver {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn recorded_scripts(&self) -> Vec<String> {
        self.scripts.lock().await.clone()
    }
}

impl NftDriver for DryRunNftDriver {
    fn check_syntax<'a>(&'a self, _script: &'a str) -> NftFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn apply_script<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()> {
        Box::pin(async move {
            self.scripts.lock().await.push(script.to_string());
            Ok(())
        })
    }

    fn configure_tproxy_policy_routing<'a>(&'a self, enable: bool) -> NftFuture<'a, ()> {
        Box::pin(async move {
            self.scripts
                .lock()
                .await
                .push(format!("policy_routing={enable}"));
            Ok(())
        })
    }

    fn teardown<'a>(&'a self) -> NftFuture<'a, ()> {
        Box::pin(async move {
            self.scripts
                .lock()
                .await
                .push("delete table inet vilyr".to_string());
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_mode_falls_back_to_redirect_without_nft_tproxy() {
        let stock_ax3000t =
            "nf_tables 262144 12 nft_nat,nft_redir,nft_fib\nnft_redir 16384 1\nnft_nat 16384 1\n";
        let caps =
            KernelCapabilities::from_modules_and_probes(stock_ax3000t, true, true, false, false);
        assert_eq!(caps.resolve_mode(TproxyMode::Auto), TproxyMode::Redirect);

        let with_tproxy = KernelCapabilities::from_modules_and_probes("", true, true, true, true);
        assert_eq!(
            with_tproxy.resolve_mode(TproxyMode::Auto),
            TproxyMode::Tproxy
        );
    }

    #[test]
    fn renders_standalone_table_inet_vilyr_and_bypass() {
        let params = NftRenderParams {
            bypass_enabled: false,
            mode: TproxyMode::Redirect,
            preset: RoutingPreset::SelectiveRefilter,
            redir_port: 12345,
            dns_listen_port: 5353,
            dns_intercept: true,
            vps_endpoints: vec!["203.0.113.10".parse().expect("ip")],
            static_proxy_v4_cidrs: vec!["198.51.100.0/24".into()],
            static_proxy_v6_cidrs: vec!["2001:db8::/32".into()],
            direct_v4_cidrs: Vec::new(),
            direct_v6_cidrs: Vec::new(),
            block_v4_cidrs: vec!["203.0.113.99/32".into()],
            block_v6_cidrs: Vec::new(),
            bypass_macs: vec!["aa:bb:cc:dd:ee:01".into()],
            proxy_all_macs: Vec::new(),
        };

        let script = render_vilyr_ruleset(&params).expect("render redirect");
        assert!(script.contains("table inet vilyr"));
        assert!(script.contains("chain dns_prerouting"));
        assert!(script.contains("chain block_filter"));
        assert!(script.contains("meta mark 0xff return"));
        assert!(script.contains("203.0.113.10"));
        assert!(script.contains("redirect to :12345"));
        assert!(script.contains("redirect to :5353"));
        assert!(!script.contains("fw4"));

        let tproxy_params = NftRenderParams {
            mode: TproxyMode::Tproxy,
            ..params.clone()
        };
        let tproxy_script = render_vilyr_ruleset(&tproxy_params).expect("render tproxy");
        assert!(tproxy_script.contains("tproxy ip to :12345"));
        assert!(tproxy_script.contains("tproxy ip6 to :12345"));
        assert!(tproxy_script.contains("socket transparent 1"));

        let bad_mac = NftRenderParams {
            bypass_macs: vec!["aa:bb:cc:dd:ee:01 }; flush ruleset; #".into()],
            ..params.clone()
        };
        assert!(render_vilyr_ruleset(&bad_mac).is_err());

        let bypass_params = NftRenderParams {
            bypass_enabled: true,
            ..params
        };
        assert_eq!(
            render_vilyr_ruleset(&bypass_params).expect("bypass"),
            "table inet vilyr\nflush table inet vilyr\n"
        );
    }

    #[test]
    fn redirect_rejects_udp_quic_leaks_and_build_params_blocks_injected_cidr() {
        let mut cfg = AppConfig::default();
        cfg.routing.preset = RoutingPreset::AllProxy;
        cfg.routing.custom_rules.push(vilyr_core::CustomRule {
            id: "r1".into(),
            kind: RuleKind::Cidr,
            pattern: "1.2.3.4/32 }; flush ruleset; #".into(),
            action: RuleAction::Proxy,
            comment: None,
        });
        assert!(build_nft_params(&cfg, TproxyMode::Redirect, "").is_err());

        cfg.routing.custom_rules.clear();
        let params = build_nft_params(&cfg, TproxyMode::Redirect, "").expect("params");
        let script = render_vilyr_ruleset(&params).expect("render");
        assert!(script.contains("chain redirect_udp_guard"));
        assert!(script.contains("type filter hook forward priority filter - 5"));
        assert!(!script.contains("chain block_filter"));
        assert!(script.contains("meta l4proto != udp return"));
        assert!(script.contains("udp dport 53 return"));
        assert!(script.contains("reject\n"));
    }
}
