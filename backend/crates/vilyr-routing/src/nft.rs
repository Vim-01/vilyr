use crate::cidr::CidrSet;
use crate::error::RoutingError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use vilyr_core::{AppConfig, DeviceMode, RoutingPreset, RuleAction, RuleKind, TproxyMode};

/// Active kernel firewall backend driving packet capture and routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallBackend {
    Nftables,
    Iptables,
}

impl FirewallBackend {
    /// Stable lowercase identifier exposed in telemetry, CLI flags, and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
        }
    }
}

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

/// Searches standard Unix `$PATH` plus sbin/Entware directories for an executable binary.
pub fn find_executable(names: &[&str]) -> Option<String> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    let entware_first =
        Path::new("/opt/etc").exists() && !Path::new("/etc/openwrt_release").exists();
    if entware_first {
        for p in ["/opt/sbin", "/opt/bin"] {
            dirs.push(Path::new(p).to_path_buf());
        }
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for p in std::env::split_paths(&path_os) {
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    for fallback in [
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/bin",
        "/opt/sbin",
        "/opt/bin",
    ] {
        let p = Path::new(fallback).to_path_buf();
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    for name in names {
        for dir in &dirs {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn normalize_module_name(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let stem = base.split(".ko").next().unwrap_or(base);
    stem.trim().replace('-', "_").to_ascii_lowercase()
}

fn parse_module_list(content: &str, dep_style: bool) -> HashSet<String> {
    content
        .lines()
        .filter_map(|line| {
            let token = if dep_style {
                line.split(':').next()
            } else {
                line.split_whitespace().next()
            }?;
            let trimmed = token.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                None
            } else {
                Some(normalize_module_name(trimmed))
            }
        })
        .collect()
}

/// Input snapshot used to compute [`KernelCapabilities`] deterministically.
#[derive(Debug, Default, Clone)]
pub struct KernelProbeInputs {
    pub proc_modules: String,
    pub modules_builtin: String,
    pub modules_dep: String,
    pub ip_tables_targets: String,
    pub ip_tables_matches: String,
    pub sys_modules: HashSet<String>,
    pub flat_ko_modules: HashSet<String>,
    pub has_nft_bin: bool,
    pub preferred_iptables_bin: Option<String>,
    pub has_ipset_bin: bool,
}

/// Kernel nftables & iptables/ipset module capability probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub has_nft_core: bool,
    pub has_nft_redir: bool,
    pub has_nft_tproxy: bool,
    pub has_nft_socket: bool,
    pub has_nft_fib: bool,
    pub has_iptables: bool,
    pub has_ipset: bool,
    pub has_xt_tproxy: bool,
    pub has_xt_socket: bool,
    pub has_xt_addrtype: bool,
    pub preferred_iptables_bin: Option<String>,
}

impl KernelCapabilities {
    /// Probes kernel modules, built-ins, `modules.dep`, flat `/lib/modules/<kver>/*.ko`,
    /// xtables targets/matches, and firewall binaries.
    pub fn probe_host() -> Self {
        let proc_modules = fs::read_to_string("/proc/modules").unwrap_or_default();
        let kver = fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        let (modules_builtin, modules_dep, flat_ko_modules) = if kver.is_empty() {
            (String::new(), String::new(), HashSet::new())
        } else {
            let mod_dir = Path::new("/lib/modules").join(&kver);
            let mut flat = HashSet::new();
            if let Ok(entries) = fs::read_dir(&mod_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.contains(".ko") {
                            flat.insert(normalize_module_name(name));
                        }
                    }
                }
            }
            (
                fs::read_to_string(mod_dir.join("modules.builtin")).unwrap_or_default(),
                fs::read_to_string(mod_dir.join("modules.dep")).unwrap_or_default(),
                flat,
            )
        };
        let ip_tables_targets =
            fs::read_to_string("/proc/net/ip_tables_targets").unwrap_or_default();
        let ip_tables_matches =
            fs::read_to_string("/proc/net/ip_tables_matches").unwrap_or_default();

        let mut sys_modules = HashSet::new();
        for name in [
            "nf_tables",
            "nft_redir",
            "nft_nat",
            "nft_tproxy",
            "nft_socket",
            "nft_fib_inet",
            "xt_TPROXY",
            "xt_socket",
            "xt_addrtype",
            "ip_set",
        ] {
            if Path::new("/sys/module").join(name).exists() {
                sys_modules.insert(normalize_module_name(name));
            }
        }

        let has_nft_bin = find_executable(&["nft"]).is_some();
        let preferred_iptables_bin = find_executable(&["iptables-legacy", "iptables"]);
        let has_ipset_bin = find_executable(&["ipset"]).is_some();

        Self::from_probe_inputs(&KernelProbeInputs {
            proc_modules,
            modules_builtin,
            modules_dep,
            ip_tables_targets,
            ip_tables_matches,
            sys_modules,
            flat_ko_modules,
            has_nft_bin,
            preferred_iptables_bin,
            has_ipset_bin,
        })
    }

    /// Computes capabilities deterministically from raw proc/sysfs/module-index snapshots.
    pub fn from_probe_inputs(input: &KernelProbeInputs) -> Self {
        let loaded = parse_module_list(&input.proc_modules, false);
        let builtin = parse_module_list(&input.modules_builtin, false);
        let dep = parse_module_list(&input.modules_dep, true);

        let has_mod = |name: &str| {
            let norm = normalize_module_name(name);
            input.sys_modules.contains(&norm)
                || input.flat_ko_modules.contains(&norm)
                || loaded.contains(&norm)
                || builtin.contains(&norm)
                || dep.contains(&norm)
        };

        let targets: HashSet<&str> = input.ip_tables_targets.lines().map(str::trim).collect();
        let matches: HashSet<&str> = input.ip_tables_matches.lines().map(str::trim).collect();

        Self {
            has_nft_core: has_mod("nf_tables") && input.has_nft_bin,
            has_nft_redir: has_mod("nft_redir") || has_mod("nft_nat"),
            has_nft_tproxy: has_mod("nft_tproxy"),
            has_nft_socket: has_mod("nft_socket"),
            has_nft_fib: has_mod("nft_fib_inet"),
            has_iptables: input.preferred_iptables_bin.is_some(),
            has_ipset: input.has_ipset_bin,
            has_xt_tproxy: targets.contains("TPROXY") || has_mod("xt_TPROXY"),
            has_xt_socket: matches.contains("socket") || has_mod("xt_socket"),
            has_xt_addrtype: matches.contains("addrtype") || has_mod("xt_addrtype"),
            preferred_iptables_bin: input.preferred_iptables_bin.clone(),
        }
    }

    /// Parses module capabilities from `/proc/modules` text and sysfs existence booleans.
    pub fn from_modules_and_probes(
        proc_modules: &str,
        sys_nf_tables: bool,
        sys_nft_redir: bool,
        sys_nft_tproxy: bool,
        sys_nft_socket: bool,
    ) -> Self {
        let mut sys_modules = HashSet::new();
        if sys_nf_tables {
            sys_modules.insert("nf_tables".into());
        }
        if sys_nft_redir {
            sys_modules.insert("nft_redir".into());
        }
        if sys_nft_tproxy {
            sys_modules.insert("nft_tproxy".into());
        }
        if sys_nft_socket {
            sys_modules.insert("nft_socket".into());
        }
        Self::from_probe_inputs(&KernelProbeInputs {
            proc_modules: proc_modules.to_string(),
            sys_modules,
            has_nft_bin: true,
            ..KernelProbeInputs::default()
        })
    }

    /// Chooses the active firewall backend: honors explicit override, else prefers `Nftables`,
    /// falling back to `Iptables` when nftables is unavailable and both `iptables` + `ipset` exist.
    pub fn select_backend(&self, requested: Option<FirewallBackend>) -> FirewallBackend {
        if let Some(explicit) = requested {
            return explicit;
        }
        if self.has_nft_core {
            FirewallBackend::Nftables
        } else if self.has_iptables && self.has_ipset {
            FirewallBackend::Iptables
        } else {
            FirewallBackend::Nftables
        }
    }

    /// Resolves `Auto` into `Tproxy` or `Redirect` for the chosen firewall backend.
    pub fn resolve_mode_for(&self, backend: FirewallBackend, requested: TproxyMode) -> TproxyMode {
        match requested {
            TproxyMode::Auto => match backend {
                FirewallBackend::Nftables => {
                    if self.has_nft_tproxy && self.has_nft_socket {
                        TproxyMode::Tproxy
                    } else {
                        TproxyMode::Redirect
                    }
                }
                FirewallBackend::Iptables => {
                    if self.has_xt_tproxy && self.has_xt_socket {
                        TproxyMode::Tproxy
                    } else {
                        TproxyMode::Redirect
                    }
                }
            },
            explicit => explicit,
        }
    }

    /// Resolves `Auto` under `Nftables` into `Tproxy` when both `nft_tproxy` and `nft_socket`
    /// are present, falling back to `Redirect` otherwise (e.g., stock OpenWrt AX3000T).
    pub fn resolve_mode(&self, requested: TproxyMode) -> TproxyMode {
        self.resolve_mode_for(FirewallBackend::Nftables, requested)
    }
}

pub(crate) const PROXY_IP_TTL_MIN_SECS: u32 = 1800;
pub(crate) const PROXY_IP_TTL_MAX_SECS: u32 = 43_200;

pub(crate) const DOH_RESOLVER_V4: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "104.16.248.249",
    "104.16.249.249",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
    "45.90.28.0",
    "45.90.30.0",
];

pub(crate) const DOH_RESOLVER_V6: &[&str] = &[
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2606:4700::6810:f8f9",
    "2606:4700::6810:f9f9",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2620:119:35::35",
    "2620:119:53::53",
    "2a07:a8c0::",
    "2a07:a8c1::",
];

/// Parameters required to render standalone `table inet vilyr` or iptables/ipset rules.
#[derive(Debug, Clone)]
pub struct NftRenderParams {
    pub bypass_enabled: bool,
    pub mode: TproxyMode,
    pub preset: RoutingPreset,
    pub redir_port: u16,
    pub dns_listen_port: u16,
    pub dns_intercept: bool,
    pub use_fib_guard: bool,
    pub flush_dynamic_sets: bool,
    pub block_client_doh_dot: bool,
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
        use_fib_guard: true,
        flush_dynamic_sets: true,
        block_client_doh_dot: cfg.tuning.block_client_doh_dot,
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

    if params.block_client_doh_dot {
        out.push_str(&format!(
            "    set doh_v4 {{\n        type ipv4_addr\n        elements = {{ {} }}\n    }}\n",
            DOH_RESOLVER_V4.join(", ")
        ));
        out.push_str(&format!(
            "    set doh_v6 {{\n        type ipv6_addr\n        elements = {{ {} }}\n    }}\n",
            DOH_RESOLVER_V6.join(", ")
        ));
    }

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

    // LAN client DoT/DoH anti-bypass guard MUST live in `hook forward` (never `prerouting`, avoiding null
    // skb_dst in nf_send_unreach, and leaving router-originated OUTPUT queries unaffected).
    if params.block_client_doh_dot {
        out.push_str(
            "    chain doh_dot_guard {\n        type filter hook forward priority filter - 6; policy accept;\n",
        );
        out.push_str("        meta mark 0xff return\n");
        out.push_str("        iifname \"lo\" return\n");
        out.push_str("        ip daddr @vps_endpoints_v4 return\n");
        out.push_str("        ip6 daddr @vps_endpoints_v6 return\n");
        out.push_str("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n");
        out.push_str("        ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return\n");
        out.push_str("        ether saddr @bypass_macs return\n");
        out.push_str("        ip daddr @direct_v4 return\n");
        out.push_str("        ip6 daddr @direct_v6 return\n");
        out.push_str("        meta l4proto { tcp, udp } th dport 853 reject\n");
        out.push_str("        ip daddr @doh_v4 meta l4proto { tcp, udp } th dport 443 reject\n");
        out.push_str("        ip6 daddr @doh_v6 meta l4proto { tcp, udp } th dport 443 reject\n");
        out.push_str("    }\n");
    }

    // DNS interception runs in nat prerouting BEFORE RFC1918 return so LAN->router:53 queries are captured
    if params.dns_intercept {
        out.push_str(
            "    chain dns_prerouting {\n        type nat hook prerouting priority dstnat - 10; policy accept;\n",
        );
        out.push_str("        meta mark 0xff return\n");
        out.push_str("        iifname \"lo\" return\n");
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
    out.push_str("        iifname \"lo\" return\n");
    if use_tproxy && params.dns_intercept {
        // Let port 53 traffic fall through from mangle (-150) to dns_prerouting (dstnat - 10)
        out.push_str("        meta l4proto { tcp, udp } th dport 53 return\n");
    }
    if params.use_fib_guard {
        // Never proxy router-terminated traffic (Web UI, SSH, WAN return flows matching router IP)
        out.push_str("        fib daddr type { local, broadcast, multicast } return\n");
    }
    out.push_str("        ip daddr @vps_endpoints_v4 return\n");
    out.push_str("        ip6 daddr @vps_endpoints_v6 return\n");
    out.push_str("        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n");
    out.push_str("        ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return\n");
    out.push_str("        ether saddr @bypass_macs return\n");
    out.push_str("        ip daddr @direct_v4 return\n");
    out.push_str("        ip6 daddr @direct_v6 return\n");
    if params.block_client_doh_dot {
        // Let LAN client DoT (:853) and public DoH (:443) fall through to `doh_dot_guard` in forward
        // before `socket transparent 1` or TPROXY/Redirect steals them (especially in AllProxy/BypassRu).
        out.push_str("        meta l4proto { tcp, udp } th dport 853 return\n");
        out.push_str("        ip daddr @doh_v4 meta l4proto { tcp, udp } th dport 443 return\n");
        out.push_str("        ip6 daddr @doh_v6 meta l4proto { tcp, udp } th dport 443 return\n");
    }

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
    let clamped_ttl = ttl_secs.clamp(PROXY_IP_TTL_MIN_SECS, PROXY_IP_TTL_MAX_SECS);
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

const NETLINK_BATCH_MAX_ELEMS: usize = 128;

const NFNL_SUBSYS_NFTABLES_U16: u16 = 10;
const NFNL_MSG_BATCH_BEGIN_U16: u16 = 0x10;
const NFNL_MSG_BATCH_END_U16: u16 = 0x11;
const NFT_MSG_NEWSETELEM_U16: u16 = (NFNL_SUBSYS_NFTABLES_U16 << 8) | 12;

const NFPROTO_INET_U8: u8 = 1;
const NFNETLINK_V0_U8: u8 = 0;

const NLM_F_REQUEST_U16: u16 = 0x01;
const NLM_F_ACK_U16: u16 = 0x04;
const NLM_F_CREATE_U16: u16 = 0x400;
const NLA_F_NESTED_U16: u16 = 1 << 15;

const NFTA_LIST_ELEM_U16: u16 = 1;
const NFTA_SET_ELEM_KEY_U16: u16 = 1;
const NFTA_SET_ELEM_TIMEOUT_U16: u16 = 4;
const NFTA_SET_ELEM_LIST_TABLE_U16: u16 = 1;
const NFTA_SET_ELEM_LIST_SET_U16: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS_U16: u16 = 3;
const NFTA_DATA_VALUE_U16: u16 = 1;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn nl_begin_msg(
    buf: &mut Vec<u8>,
    msg_type: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id_be: u16,
) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len placeholder
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
                                                // struct nfgenmsg
    buf.push(family);
    buf.push(NFNETLINK_V0_U8);
    buf.extend_from_slice(&res_id_be.to_ne_bytes());
    start
}

fn nl_end_msg(buf: &mut Vec<u8>, start: usize) {
    let padded = align4(buf.len() - start);
    buf.resize(start + padded, 0);
    let len_u32 = padded as u32;
    buf[start..start + 4].copy_from_slice(&len_u32.to_ne_bytes());
}

fn nl_put_attr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

fn nl_nest_start(buf: &mut Vec<u8>, attr_type: u16) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes()); // nla_len placeholder
    buf.extend_from_slice(&(attr_type | NLA_F_NESTED_U16).to_ne_bytes());
    start
}

fn nl_nest_end(buf: &mut [u8], start: usize) {
    let nla_len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&nla_len.to_ne_bytes());
}

/// Builds an atomic `NFNL_MSG_BATCH_BEGIN` -> `NFT_MSG_NEWSETELEM`... -> `NFNL_MSG_BATCH_END`
/// netlink buffer for `table inet vilyr`, returning `(batch_bytes, ack_seqs)`.
pub fn build_newsetelem_batch(
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
    ttl_secs: u32,
) -> Option<(Vec<u8>, Vec<u32>)> {
    if v4.is_empty() && v6.is_empty() {
        return None;
    }

    let clamped_ttl = ttl_secs.clamp(PROXY_IP_TTL_MIN_SECS, PROXY_IP_TTL_MAX_SECS);
    let timeout_ms_be = (u64::from(clamped_ttl) * 1000).to_be_bytes();

    let mut buf = Vec::with_capacity(512 + (v4.len() + v6.len()) * 40);
    let mut ack_seqs = Vec::new();
    let mut seq: u32 = 1;

    let res_nft_be = NFNL_SUBSYS_NFTABLES_U16.to_be();
    let batch_begin = nl_begin_msg(
        &mut buf,
        NFNL_MSG_BATCH_BEGIN_U16,
        NLM_F_REQUEST_U16,
        seq,
        0,
        res_nft_be,
    );
    nl_end_msg(&mut buf, batch_begin);
    seq = seq.wrapping_add(1);

    let mut emit_chunk = |set_name: &[u8], keys: &[&[u8]]| {
        let msg_start = nl_begin_msg(
            &mut buf,
            NFT_MSG_NEWSETELEM_U16,
            NLM_F_REQUEST_U16 | NLM_F_CREATE_U16 | NLM_F_ACK_U16,
            seq,
            NFPROTO_INET_U8,
            0,
        );
        ack_seqs.push(seq);
        seq = seq.wrapping_add(1);

        nl_put_attr(&mut buf, NFTA_SET_ELEM_LIST_TABLE_U16, b"vilyr\0");
        nl_put_attr(&mut buf, NFTA_SET_ELEM_LIST_SET_U16, set_name);
        let elems_nest = nl_nest_start(&mut buf, NFTA_SET_ELEM_LIST_ELEMENTS_U16);
        for key in keys {
            let elem_nest = nl_nest_start(&mut buf, NFTA_LIST_ELEM_U16);
            let key_nest = nl_nest_start(&mut buf, NFTA_SET_ELEM_KEY_U16);
            nl_put_attr(&mut buf, NFTA_DATA_VALUE_U16, key);
            nl_nest_end(&mut buf, key_nest);
            nl_put_attr(&mut buf, NFTA_SET_ELEM_TIMEOUT_U16, &timeout_ms_be);
            nl_nest_end(&mut buf, elem_nest);
        }
        nl_nest_end(&mut buf, elems_nest);
        nl_end_msg(&mut buf, msg_start);
    };

    for chunk in v4.chunks(NETLINK_BATCH_MAX_ELEMS) {
        let octets: Vec<[u8; 4]> = chunk.iter().map(|ip| ip.octets()).collect();
        let refs: Vec<&[u8]> = octets.iter().map(|o| o.as_slice()).collect();
        emit_chunk(b"proxy_v4\0", &refs);
    }

    for chunk in v6.chunks(NETLINK_BATCH_MAX_ELEMS) {
        let octets: Vec<[u8; 16]> = chunk.iter().map(|ip| ip.octets()).collect();
        let refs: Vec<&[u8]> = octets.iter().map(|o| o.as_slice()).collect();
        emit_chunk(b"proxy_v6\0", &refs);
    }

    let batch_end = nl_begin_msg(
        &mut buf,
        NFNL_MSG_BATCH_END_U16,
        NLM_F_REQUEST_U16,
        seq,
        0,
        res_nft_be,
    );
    nl_end_msg(&mut buf, batch_end);

    Some((buf, ack_seqs))
}

#[cfg(target_os = "linux")]
fn netlink_add_proxy_ips_sync(
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
    ttl_secs: u32,
) -> Result<(), RoutingError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const NETLINK_NETFILTER_PROTO: libc::c_int = 12;
    const NLMSG_ERROR_U16: u16 = 2;

    if v4.is_empty() && v6.is_empty() {
        return Ok(());
    }

    let fd_raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER_PROTO,
        )
    };
    if fd_raw < 0 {
        return Err(RoutingError::Nft(format!(
            "socket(AF_NETLINK) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd_raw) };

    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        if libc::bind(
            fd.as_raw_fd(),
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        ) < 0
        {
            return Err(RoutingError::Nft(format!(
                "bind(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    // Split large slices into bounded batches so each kernel netlink message stays well under socket limits.
    let v4_batches: Vec<&[Ipv4Addr]> = if v4.is_empty() {
        Vec::new()
    } else {
        v4.chunks(NETLINK_BATCH_MAX_ELEMS).collect()
    };
    let v6_batches: Vec<&[Ipv6Addr]> = if v6.is_empty() {
        Vec::new()
    } else {
        v6.chunks(NETLINK_BATCH_MAX_ELEMS).collect()
    };

    let mut pairs: Vec<(&[Ipv4Addr], &[Ipv6Addr])> = Vec::new();
    let max_len = v4_batches.len().max(v6_batches.len());
    for idx in 0..max_len {
        let b4 = v4_batches.get(idx).copied().unwrap_or(&[]);
        let b6 = v6_batches.get(idx).copied().unwrap_or(&[]);
        pairs.push((b4, b6));
    }

    let mut recv_buf = vec![0u8; 8192];
    for (b4, b6) in pairs {
        let Some((batch, ack_seqs)) = build_newsetelem_batch(b4, b6, ttl_secs) else {
            continue;
        };
        let mut pending: HashSet<u32> = ack_seqs.into_iter().collect();

        let sent = unsafe { libc::send(fd.as_raw_fd(), batch.as_ptr().cast(), batch.len(), 0) };
        if sent < 0 {
            return Err(RoutingError::Nft(format!(
                "send(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if (sent as usize) != batch.len() {
            return Err(RoutingError::Nft(format!(
                "short netlink send: {sent} of {} bytes",
                batch.len()
            )));
        }

        while !pending.is_empty() {
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    recv_buf.as_mut_ptr().cast(),
                    recv_buf.len(),
                    0,
                )
            };
            if n < 0 {
                return Err(RoutingError::Nft(format!(
                    "recv(AF_NETLINK) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let total = n as usize;
            let mut off = 0usize;
            while off + 16 <= total {
                let nlmsg_len =
                    u32::from_ne_bytes(recv_buf[off..off + 4].try_into().unwrap()) as usize;
                if nlmsg_len < 16 || off + nlmsg_len > total {
                    break;
                }
                let nlmsg_type = u16::from_ne_bytes(recv_buf[off + 4..off + 6].try_into().unwrap());
                let nlmsg_seq = u32::from_ne_bytes(recv_buf[off + 8..off + 12].try_into().unwrap());

                if nlmsg_type == NLMSG_ERROR_U16 && nlmsg_len >= 20 {
                    let err_code =
                        i32::from_ne_bytes(recv_buf[off + 16..off + 20].try_into().unwrap());
                    let ack_seq = if nlmsg_len >= 36 {
                        u32::from_ne_bytes(recv_buf[off + 28..off + 32].try_into().unwrap())
                    } else {
                        nlmsg_seq
                    };
                    if err_code != 0 {
                        let errno = -err_code;
                        let os_err = std::io::Error::from_raw_os_error(errno);
                        return Err(RoutingError::Nft(format!(
                            "netlink NFT_MSG_NEWSETELEM rejected (seq={ack_seq}): {os_err}"
                        )));
                    }
                    pending.remove(&ack_seq);
                }
                off += align4(nlmsg_len);
            }
        }
    }

    Ok(())
}

pub type NftFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RoutingError>> + Send + 'a>>;

/// Abstraction over nftables execution (`SystemNftDriver` in production, `DryRunNftDriver` in tests).
/// Firewall control plane abstraction implemented by nftables, iptables/ipset, and dry-run mocks.
pub trait NftDriver: Send + Sync {
    fn backend(&self) -> FirewallBackend {
        FirewallBackend::Nftables
    }
    fn check_syntax<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()>;
    fn apply_script<'a>(&'a self, script: &'a str) -> NftFuture<'a, ()>;
    fn apply_rules<'a>(&'a self, params: &'a NftRenderParams) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let script = render_vilyr_ruleset(params)?;
            self.check_syntax(&script).await?;
            self.apply_script(&script).await
        })
    }
    fn add_proxy_ips<'a>(
        &'a self,
        v4: &'a [IpAddr],
        v6: &'a [IpAddr],
        ttl_secs: u32,
    ) -> NftFuture<'a, ()> {
        Box::pin(async move {
            if let Some(script) = render_add_proxy_ips_script(v4, v6, ttl_secs) {
                self.apply_script(&script).await
            } else {
                Ok(())
            }
        })
    }
    fn configure_tproxy_policy_routing<'a>(&'a self, enable: bool) -> NftFuture<'a, ()>;
    fn teardown<'a>(&'a self) -> NftFuture<'a, ()>;
}

/// Real `nft` binary driver invoking `/usr/sbin/nft` or `nft` on stdin (`-f -`),
/// serialized via `exec_lock` with zero-fork Linux Netlink batching for DNS IP updates.
#[derive(Debug, Clone)]
pub struct SystemNftDriver {
    nft_bin: String,
    exec_lock: Arc<Mutex<()>>,
}

impl SystemNftDriver {
    pub fn new(nft_bin: impl Into<String>) -> Self {
        Self {
            nft_bin: nft_bin.into(),
            exec_lock: Arc::new(Mutex::new(())),
        }
    }

    async fn run_nft(&self, check_only: bool, script: &str) -> Result<(), RoutingError> {
        let _guard = self.exec_lock.lock().await;
        self.run_nft_unlocked(check_only, script).await
    }

    async fn run_nft_unlocked(&self, check_only: bool, script: &str) -> Result<(), RoutingError> {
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

    fn add_proxy_ips<'a>(
        &'a self,
        v4: &'a [IpAddr],
        v6: &'a [IpAddr],
        ttl_secs: u32,
    ) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let v4_addrs: Vec<Ipv4Addr> = v4
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(a) => Some(*a),
                    IpAddr::V6(_) => None,
                })
                .collect();
            let v6_addrs: Vec<Ipv6Addr> = v6
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V6(a) => Some(*a),
                    IpAddr::V4(_) => None,
                })
                .collect();
            if v4_addrs.is_empty() && v6_addrs.is_empty() {
                return Ok(());
            }

            let _guard = self.exec_lock.lock().await;

            #[cfg(target_os = "linux")]
            {
                let v4_c = v4_addrs;
                let v6_c = v6_addrs;
                let nl_res = tokio::task::spawn_blocking(move || {
                    netlink_add_proxy_ips_sync(&v4_c, &v6_c, ttl_secs)
                })
                .await
                .map_err(|e| RoutingError::Nft(format!("netlink task join failed: {e}")))?;

                match nl_res {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        tracing::warn!(
                            "netlink add_proxy_ips failed ({e}); falling back to nft CLI"
                        );
                    }
                }
            }

            if let Some(script) = render_add_proxy_ips_script(v4, v6, ttl_secs) {
                self.run_nft_unlocked(false, &script).await?;
            }
            Ok(())
        })
    }

    fn configure_tproxy_policy_routing<'a>(&'a self, enable: bool) -> NftFuture<'a, ()> {
        Box::pin(configure_tproxy_policy_routing_ip("ip", enable))
    }

    fn teardown<'a>(&'a self) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let script = "table inet vilyr\ndelete table inet vilyr\n";
            self.run_nft(false, script).await
        })
    }
}

/// Configures Linux policy routing for TPROXY (`fwmark 0x1` -> table `100`, `pref 100`).
/// IMPORTANT: Matches exact 32-bit `fwmark 0x1` (NOT masked `0x1/0x1`) because Xray sets `mark 255` (`0xff`).
pub async fn configure_tproxy_policy_routing_ip(
    ip_bin: &str,
    enable: bool,
) -> Result<(), RoutingError> {
    let resolved_ip = if ip_bin == "ip" {
        find_executable(&["ip"]).unwrap_or_else(|| "ip".into())
    } else {
        ip_bin.to_string()
    };
    let cmds: &[&[&str]] = if enable {
        &[
            &["rule", "del", "fwmark", "0x1", "lookup", "100"],
            &[
                "rule", "add", "fwmark", "0x1", "lookup", "100", "pref", "100",
            ],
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
            &[
                "-6", "rule", "add", "fwmark", "0x1", "lookup", "100", "pref", "100",
            ],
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
        match Command::new(&resolved_ip).args(*args).output().await {
            Ok(out) if !out.status.success() && !is_cleanup => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                tracing::warn!(
                    "{resolved_ip} {} failed ({}): {}",
                    args.join(" "),
                    out.status,
                    stderr.trim()
                );
            }
            Err(e) if !is_cleanup => {
                tracing::warn!("failed to run '{resolved_ip} {}': {e}", args.join(" "));
            }
            _ => {}
        }
    }
    Ok(())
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
            block_client_doh_dot: false,
            use_fib_guard: true,
            flush_dynamic_sets: true,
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

        let no_fib_params = NftRenderParams {
            use_fib_guard: false,
            ..params.clone()
        };
        let no_fib_script = render_vilyr_ruleset(&no_fib_params).expect("render without fib");
        assert!(!no_fib_script.contains("fib daddr type"));

        let script = render_vilyr_ruleset(&params).expect("render redirect");
        assert!(script.contains("table inet vilyr"));
        assert!(script.contains("chain dns_prerouting"));
        assert!(script.contains("chain block_filter"));
        assert!(script.contains("meta mark 0xff return"));
        assert!(script.contains("iifname \"lo\" return"));
        assert!(script.contains("fib daddr type { local, broadcast, multicast } return"));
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

    #[test]
    fn probes_builtin_dep_fib_and_keenetic_iptables_capabilities() {
        let minimal_openwrt = KernelCapabilities::from_probe_inputs(&KernelProbeInputs {
            modules_builtin:
                "kernel/net/netfilter/nf_tables.ko\nkernel/net/netfilter/nft_redir.ko\n".into(),
            modules_dep:
                "kernel/net/netfilter/nft-fib-inet.ko.xz: kernel/net/netfilter/nf_tables.ko\n"
                    .into(),
            has_nft_bin: true,
            ..KernelProbeInputs::default()
        });
        assert!(minimal_openwrt.has_nft_core);
        assert!(minimal_openwrt.has_nft_redir);
        assert!(minimal_openwrt.has_nft_fib);
        assert_eq!(
            minimal_openwrt.select_backend(None),
            FirewallBackend::Nftables
        );

        let keenetic = KernelCapabilities::from_probe_inputs(&KernelProbeInputs {
            ip_tables_targets: "REDIRECT\nTPROXY\nMARK\n".into(),
            ip_tables_matches: "socket\nset\n".into(),
            preferred_iptables_bin: Some("/opt/sbin/iptables-legacy".into()),
            has_ipset_bin: true,
            ..KernelProbeInputs::default()
        });
        assert!(!keenetic.has_nft_core);
        assert!(keenetic.has_iptables);
        assert!(keenetic.has_ipset);
        assert!(keenetic.has_xt_tproxy);
        assert!(keenetic.has_xt_socket);
        assert_eq!(keenetic.select_backend(None), FirewallBackend::Iptables);
        assert_eq!(
            keenetic.resolve_mode_for(FirewallBackend::Iptables, TproxyMode::Auto),
            TproxyMode::Tproxy
        );

        let dep_without_nft_bin = KernelCapabilities::from_probe_inputs(&KernelProbeInputs {
            modules_dep: "kernel/net/netfilter/nf_tables.ko:\n".into(),
            has_nft_bin: false,
            preferred_iptables_bin: Some("/sbin/iptables".into()),
            has_ipset_bin: true,
            ..KernelProbeInputs::default()
        });
        assert!(!dep_without_nft_bin.has_nft_core);
        assert_eq!(
            dep_without_nft_bin.select_backend(None),
            FirewallBackend::Iptables
        );

        let mut flat = HashSet::new();
        for fname in [
            "xt_TPROXY.ko",
            "xt_socket.ko",
            "xt_addrtype.ko",
            "nft_fib_inet.ko.xz",
        ] {
            flat.insert(normalize_module_name(fname));
        }
        let flat_caps = KernelCapabilities::from_probe_inputs(&KernelProbeInputs {
            flat_ko_modules: flat,
            preferred_iptables_bin: Some("/opt/sbin/iptables".into()),
            has_ipset_bin: true,
            ..KernelProbeInputs::default()
        });
        assert!(flat_caps.has_xt_tproxy);
        assert!(flat_caps.has_xt_socket);
        assert!(flat_caps.has_xt_addrtype);
        assert!(flat_caps.has_nft_fib);
        assert_eq!(
            flat_caps.resolve_mode_for(FirewallBackend::Iptables, TproxyMode::Auto),
            TproxyMode::Tproxy
        );
    }

    #[test]
    fn builds_aligned_netlink_newsetelem_batch() {
        assert!(build_newsetelem_batch(&[], &[], 60).is_none());

        let v4 = vec![Ipv4Addr::new(142, 250, 74, 14)];
        let v6 = vec!["2606:4700:7::1".parse::<Ipv6Addr>().expect("v6")];
        // Low TTL should clamp to 1800s -> 1_800_000 ms
        let (buf, acks) = build_newsetelem_batch(&v4, &v6, 30).expect("batch");
        assert_eq!(acks, vec![2, 3]);
        assert_eq!(buf.len() % 4, 0);

        // Parse top-level netlink message headers to confirm BATCH_BEGIN -> 2x NEWSETELEM -> BATCH_END
        let mut off = 0usize;
        let mut msg_types = Vec::new();
        while off < buf.len() {
            let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            assert_eq!(nlmsg_len % 4, 0);
            assert!(off + nlmsg_len <= buf.len());
            let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            msg_types.push(nlmsg_type);
            off += nlmsg_len;
        }
        assert_eq!(
            msg_types,
            vec![
                NFNL_MSG_BATCH_BEGIN_U16,
                NFT_MSG_NEWSETELEM_U16,
                NFT_MSG_NEWSETELEM_U16,
                NFNL_MSG_BATCH_END_U16
            ]
        );

        let expected_ms_be = (1800u64 * 1000).to_be_bytes();
        assert!(buf.windows(8).any(|w| w == expected_ms_be));
        assert!(buf.windows(4).any(|w| w == [142, 250, 74, 14]));
        assert!(buf.windows(16).any(|w| w == v6[0].octets()));
        assert!(buf.windows(b"proxy_v4\0".len()).any(|w| w == b"proxy_v4\0"));
        assert!(buf.windows(b"proxy_v6\0".len()).any(|w| w == b"proxy_v6\0"));

        // >128 IPs split into multiple NFT_MSG_NEWSETELEM messages, and high TTL clamps to 43200s
        let many: Vec<Ipv4Addr> = (0..130u8).map(|i| Ipv4Addr::new(198, 51, 100, i)).collect();
        let (max_buf, many_acks) = build_newsetelem_batch(&many, &[], 999_999).expect("many");
        assert_eq!(many_acks, vec![2, 3]);
        let max_ms_be = (43_200u64 * 1000).to_be_bytes();
        assert!(max_buf.windows(8).any(|w| w == max_ms_be));
        let cli_max =
            render_add_proxy_ips_script(&[IpAddr::V4(many[0])], &[], 999_999).expect("cli max");
        assert!(cli_max.contains("timeout 43200s"));
    }

    #[test]
    fn renders_doh_dot_forward_guard_when_enabled_and_preserves_order() {
        let mut cfg = AppConfig::default();
        cfg.routing.preset = RoutingPreset::AllProxy;
        cfg.tuning.block_client_doh_dot = true;

        let params = build_nft_params(&cfg, TproxyMode::Tproxy, "").expect("params");
        assert!(params.block_client_doh_dot);

        let script = render_vilyr_ruleset(&params).expect("render");
        assert!(script.contains("set doh_v4"));
        assert!(script.contains("set doh_v6"));
        assert!(script.contains("1.1.1.1"));
        assert!(script.contains("2606:4700:4700::1111"));
        assert!(script.contains("chain doh_dot_guard"));
        assert!(script.contains("meta l4proto { tcp, udp } th dport 853 reject"));
        assert!(script.contains("ip daddr @doh_v4 meta l4proto { tcp, udp } th dport 443 reject"));

        // Early return in prerouting must precede `socket transparent 1` so AllProxy does not hijack DoT/DoH
        let ret_pos = script
            .find("meta l4proto { tcp, udp } th dport 853 return")
            .expect("prerouting dot return");
        let transp_pos = script
            .find("socket transparent 1")
            .expect("socket transparent");
        assert!(ret_pos < transp_pos);
    }
}
