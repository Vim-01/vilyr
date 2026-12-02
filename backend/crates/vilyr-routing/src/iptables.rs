use crate::error::RoutingError;
use crate::nft::{
    configure_tproxy_policy_routing_ip, find_executable, is_valid_mac, FirewallBackend, NftDriver,
    NftFuture, NftRenderParams, DOH_RESOLVER_V4, DOH_RESOLVER_V6, PROXY_IP_TTL_MAX_SECS,
    PROXY_IP_TTL_MIN_SECS,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use vilyr_core::{RoutingPreset, TproxyMode};

const SET_PROXY_V4: &str = "vilyr_proxy_v4";
const SET_PROXY_V6: &str = "vilyr_proxy_v6";
const SET_STATIC_V4: &str = "vilyr_static_cidr_v4";
const SET_STATIC_V6: &str = "vilyr_static_cidr_v6";
const SET_DIRECT_V4: &str = "vilyr_direct_v4";
const SET_DIRECT_V6: &str = "vilyr_direct_v6";
const SET_BLOCK_V4: &str = "vilyr_block_v4";
const SET_BLOCK_V6: &str = "vilyr_block_v6";
const SET_VPS_V4: &str = "vilyr_vps_v4";
const SET_VPS_V6: &str = "vilyr_vps_v6";
const SET_DOH_V4: &str = "vilyr_doh_v4";
const SET_DOH_V6: &str = "vilyr_doh_v6";

const V4_DIRECT_NETS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

const V6_DIRECT_NETS: &[&str] = &["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

const OWNED_HOOKS: &[(&str, &str, &str)] = &[
    ("mangle", "PREROUTING", "VILYR_BLOCK"),
    ("mangle", "PREROUTING", "VILYR_TPROXY"),
    ("nat", "PREROUTING", "VILYR_DNS"),
    ("nat", "PREROUTING", "VILYR_REDIR"),
    ("filter", "FORWARD", "VILYR_UDP_GUARD"),
    ("filter", "FORWARD", "VILYR_DOH_GUARD"),
];

const OWNED_CHAINS: &[(&str, &str)] = &[
    ("mangle", "VILYR_BLOCK"),
    ("mangle", "VILYR_TPROXY"),
    ("mangle", "VILYR_DIVERT"),
    ("nat", "VILYR_DNS"),
    ("nat", "VILYR_REDIR"),
    ("filter", "VILYR_UDP_GUARD"),
    ("filter", "VILYR_DOH_GUARD"),
];

/// Output of executing a subprocess command.
#[derive(Debug, Clone, Default)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Abstract subprocess runner enabling deterministic unit tests without kernel netfilter calls.
pub trait CommandRunner: Send + Sync {
    fn run<'a>(
        &'a self,
        bin: &'a str,
        args: &'a [&'a str],
        stdin_data: Option<&'a str>,
    ) -> NftFuture<'a, CmdOutput>;
}

/// Real Tokio subprocess command runner.
#[derive(Debug, Default, Clone)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run<'a>(
        &'a self,
        bin: &'a str,
        args: &'a [&'a str],
        stdin_data: Option<&'a str>,
    ) -> NftFuture<'a, CmdOutput> {
        Box::pin(async move {
            let mut cmd = Command::new(bin);
            cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
            if stdin_data.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }

            let mut child = cmd
                .spawn()
                .map_err(|e| RoutingError::Nft(format!("failed to spawn '{bin}': {e}")))?;

            if let Some(data) = stdin_data {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(data.as_bytes()).await?;
                    stdin.shutdown().await?;
                }
            }

            let out = child.wait_with_output().await?;
            Ok(CmdOutput {
                success: out.status.success(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            })
        })
    }
}

/// Resolves preferred `iptables` + `ipset` binary paths (`iptables-legacy` before `iptables`).
#[derive(Debug, Clone)]
pub struct IptablesBins {
    pub iptables: String,
    pub iptables_restore: String,
    pub ip6tables: Option<String>,
    pub ip6tables_restore: Option<String>,
    pub ipset: String,
}

impl Default for IptablesBins {
    fn default() -> Self {
        let legacy = find_executable(&["iptables-legacy"]);
        if let Some(ipt) = legacy {
            let ipt_restore = find_executable(&["iptables-legacy-restore"])
                .unwrap_or_else(|| "iptables-legacy-restore".into());
            let ip6 = find_executable(&["ip6tables-legacy", "ip6tables"]);
            let ip6_restore = find_executable(&["ip6tables-legacy-restore", "ip6tables-restore"]);
            let ipset = find_executable(&["ipset"]).unwrap_or_else(|| "ipset".into());
            Self {
                iptables: ipt,
                iptables_restore: ipt_restore,
                ip6tables: ip6,
                ip6tables_restore: ip6_restore,
                ipset,
            }
        } else {
            Self {
                iptables: find_executable(&["iptables"]).unwrap_or_else(|| "iptables".into()),
                iptables_restore: find_executable(&["iptables-restore"])
                    .unwrap_or_else(|| "iptables-restore".into()),
                ip6tables: find_executable(&["ip6tables"]),
                ip6tables_restore: find_executable(&["ip6tables-restore"]),
                ipset: find_executable(&["ipset"]).unwrap_or_else(|| "ipset".into()),
            }
        }
    }
}

/// Splits `/0` default CIDRs into two `/1` halves because Linux `ipset hash:net` rejects `/0`.
pub fn expand_zero_prefix(cidr: &str) -> Vec<String> {
    let trimmed = cidr.trim();
    if trimmed == "0.0.0.0/0" {
        vec!["0.0.0.0/1".into(), "128.0.0.0/1".into()]
    } else if trimmed == "::/0" {
        vec!["::/1".into(), "8000::/1".into()]
    } else {
        vec![trimmed.to_string()]
    }
}

fn split_vps_ips(vps: &[IpAddr]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in vps {
        match ip {
            IpAddr::V4(a) => v4.push(*a),
            IpAddr::V6(a) => v6.push(*a),
        }
    }
    (v4, v6)
}

/// Renders `(ipv4_ipset_script, ipv6_ipset_script)` so IPv4 succeeds even if IPv6 kernel family is absent.
pub fn render_ipset_restore_scripts(params: &NftRenderParams) -> (String, String) {
    let mut s4 = String::with_capacity(2048);
    let mut s6 = String::with_capacity(1024);

    // Dynamic proxy sets (populated by DNS proxy at runtime)
    s4.push_str(&format!(
        "create {SET_PROXY_V4} hash:ip family inet timeout 3600 maxelem 65536\n"
    ));
    s6.push_str(&format!(
        "create {SET_PROXY_V6} hash:ip family inet6 timeout 3600 maxelem 65536\n"
    ));
    if params.flush_dynamic_sets {
        s4.push_str(&format!("flush {SET_PROXY_V4}\n"));
        s6.push_str(&format!("flush {SET_PROXY_V6}\n"));
    }

    let emit_net_set = |buf: &mut String, name: &str, family: &str, cidrs: &[String]| {
        buf.push_str(&format!(
            "create {name} hash:net family {family} maxelem 131072\n"
        ));
        buf.push_str(&format!("flush {name}\n"));
        for c in cidrs {
            for part in expand_zero_prefix(c) {
                buf.push_str(&format!("add {name} {part}\n"));
            }
        }
    };

    emit_net_set(
        &mut s4,
        SET_STATIC_V4,
        "inet",
        &params.static_proxy_v4_cidrs,
    );
    emit_net_set(
        &mut s6,
        SET_STATIC_V6,
        "inet6",
        &params.static_proxy_v6_cidrs,
    );
    emit_net_set(&mut s4, SET_DIRECT_V4, "inet", &params.direct_v4_cidrs);
    emit_net_set(&mut s6, SET_DIRECT_V6, "inet6", &params.direct_v6_cidrs);
    emit_net_set(&mut s4, SET_BLOCK_V4, "inet", &params.block_v4_cidrs);
    emit_net_set(&mut s6, SET_BLOCK_V6, "inet6", &params.block_v6_cidrs);

    let (vps_v4, vps_v6) = split_vps_ips(&params.vps_endpoints);
    s4.push_str(&format!(
        "create {SET_VPS_V4} hash:ip family inet\nflush {SET_VPS_V4}\n"
    ));
    for ip in vps_v4 {
        s4.push_str(&format!("add {SET_VPS_V4} {ip}\n"));
    }
    s6.push_str(&format!(
        "create {SET_VPS_V6} hash:ip family inet6\nflush {SET_VPS_V6}\n"
    ));
    for ip in vps_v6 {
        s6.push_str(&format!("add {SET_VPS_V6} {ip}\n"));
    }

    if params.block_client_doh_dot {
        s4.push_str(&format!(
            "create {SET_DOH_V4} hash:ip family inet\nflush {SET_DOH_V4}\n"
        ));
        for ip in DOH_RESOLVER_V4 {
            s4.push_str(&format!("add {SET_DOH_V4} {ip}\n"));
        }
        s6.push_str(&format!(
            "create {SET_DOH_V6} hash:ip family inet6\nflush {SET_DOH_V6}\n"
        ));
        for ip in DOH_RESOLVER_V6 {
            s6.push_str(&format!("add {SET_DOH_V6} {ip}\n"));
        }
    }

    (s4, s6)
}

/// Renders `(ipv4_script, ipv6_script)` for incremental `ipset -exist restore` calls.
pub fn render_ipset_add_ips_scripts(
    v4: &[IpAddr],
    v6: &[IpAddr],
    ttl_secs: u32,
) -> (Option<String>, Option<String>) {
    let clamped_ttl = ttl_secs.clamp(PROXY_IP_TTL_MIN_SECS, PROXY_IP_TTL_MAX_SECS);
    let mut s4 = String::new();
    let mut s6 = String::new();
    for ip in v4 {
        if let IpAddr::V4(a) = ip {
            s4.push_str(&format!("add {SET_PROXY_V4} {a} timeout {clamped_ttl}\n"));
        }
    }
    for ip in v6 {
        if let IpAddr::V6(a) = ip {
            s6.push_str(&format!("add {SET_PROXY_V6} {a} timeout {clamped_ttl}\n"));
        }
    }
    (
        (!s4.is_empty()).then_some(s4),
        (!s6.is_empty()).then_some(s6),
    )
}

/// Renders `iptables-restore --noflush` or `ip6tables-restore --noflush` table/chain payload.
/// Built-in hook jumps are managed separately so repeated applies never stack duplicate jumps.
pub fn render_iptables_restore(
    params: &NftRenderParams,
    ipv6: bool,
) -> Result<String, RoutingError> {
    for mac in params
        .bypass_macs
        .iter()
        .chain(params.proxy_all_macs.iter())
    {
        if !is_valid_mac(mac) {
            return Err(RoutingError::InvalidPattern(format!(
                "refusing invalid MAC address '{mac}' in iptables ruleset"
            )));
        }
    }

    let (set_proxy, set_static, set_direct, set_block, set_vps, set_doh, direct_nets, loopback_net) =
        if ipv6 {
            (
                SET_PROXY_V6,
                SET_STATIC_V6,
                SET_DIRECT_V6,
                SET_BLOCK_V6,
                SET_VPS_V6,
                SET_DOH_V6,
                V6_DIRECT_NETS,
                "::1/128",
            )
        } else {
            (
                SET_PROXY_V4,
                SET_STATIC_V4,
                SET_DIRECT_V4,
                SET_BLOCK_V4,
                SET_VPS_V4,
                SET_DOH_V4,
                V4_DIRECT_NETS,
                "127.0.0.0/8",
            )
        };

    let use_tproxy = params.mode == TproxyMode::Tproxy;
    let need_udp_guard = !use_tproxy
        && (params.preset != RoutingPreset::DirectOnly || !params.proxy_all_macs.is_empty());
    let has_blocks = if ipv6 {
        !params.block_v6_cidrs.is_empty()
    } else {
        !params.block_v4_cidrs.is_empty()
    };

    let addrtype_dst_types = if ipv6 {
        "LOCAL,MULTICAST"
    } else {
        "LOCAL,BROADCAST,MULTICAST"
    };

    let mut out = String::with_capacity(2048);

    // 1. *mangle (VILYR_BLOCK, VILYR_DIVERT, VILYR_TPROXY)
    if has_blocks || use_tproxy {
        out.push_str("*mangle\n");
        if has_blocks {
            out.push_str(":VILYR_BLOCK - [0:0]\n");
        }
        if use_tproxy {
            out.push_str(":VILYR_DIVERT - [0:0]\n");
            out.push_str(":VILYR_TPROXY - [0:0]\n");
        }

        if has_blocks {
            out.push_str("-F VILYR_BLOCK\n");
            out.push_str(&format!(
                "-A VILYR_BLOCK -m set --match-set {set_block} dst -j DROP\n"
            ));
        }

        if use_tproxy {
            out.push_str("-F VILYR_DIVERT\n");
            out.push_str("-A VILYR_DIVERT -j MARK --set-xmark 0x1/0xffffffff\n");
            out.push_str("-A VILYR_DIVERT -j ACCEPT\n");

            out.push_str("-F VILYR_TPROXY\n");
            out.push_str("-A VILYR_TPROXY -m mark --mark 0xff/0xffffffff -j RETURN\n");
            out.push_str("-A VILYR_TPROXY -i lo -j RETURN\n");
            if params.dns_intercept {
                out.push_str("-A VILYR_TPROXY -p tcp --dport 53 -j RETURN\n");
                out.push_str("-A VILYR_TPROXY -p udp --dport 53 -j RETURN\n");
            }
            if params.use_fib_guard {
                out.push_str(&format!(
                    "-A VILYR_TPROXY -m addrtype --dst-type {addrtype_dst_types} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_TPROXY -m set --match-set {set_vps} dst -j RETURN\n"
            ));
            for net in direct_nets {
                out.push_str(&format!("-A VILYR_TPROXY -d {net} -j RETURN\n"));
            }
            for mac in &params.bypass_macs {
                out.push_str(&format!(
                    "-A VILYR_TPROXY -m mac --mac-source {mac} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_TPROXY -m set --match-set {set_direct} dst -j RETURN\n"
            ));
            if params.block_client_doh_dot {
                out.push_str("-A VILYR_TPROXY -p tcp --dport 853 -j RETURN\n");
                out.push_str("-A VILYR_TPROXY -p udp --dport 853 -j RETURN\n");
                out.push_str(&format!(
                    "-A VILYR_TPROXY -p tcp --dport 443 -m set --match-set {set_doh} dst -j RETURN\n"
                ));
                out.push_str(&format!(
                    "-A VILYR_TPROXY -p udp --dport 443 -m set --match-set {set_doh} dst -j RETURN\n"
                ));
            }
            out.push_str("-A VILYR_TPROXY -p tcp -m socket --transparent -j VILYR_DIVERT\n");
            out.push_str("-A VILYR_TPROXY -p udp -m socket --transparent -j VILYR_DIVERT\n");

            let port = params.redir_port;
            for mac in &params.proxy_all_macs {
                out.push_str(&format!(
                    "-A VILYR_TPROXY -p tcp -m mac --mac-source {mac} -j TPROXY --on-port {port} --tproxy-mark 0x1/0xffffffff\n"
                ));
                out.push_str(&format!(
                    "-A VILYR_TPROXY -p udp -m mac --mac-source {mac} -j TPROXY --on-port {port} --tproxy-mark 0x1/0xffffffff\n"
                ));
            }
            match params.preset {
                RoutingPreset::AllProxy => {
                    out.push_str(&format!(
                        "-A VILYR_TPROXY -p tcp -j TPROXY --on-port {port} --tproxy-mark 0x1/0xffffffff\n"
                    ));
                    out.push_str(&format!(
                        "-A VILYR_TPROXY -p udp -j TPROXY --on-port {port} --tproxy-mark 0x1/0xffffffff\n"
                    ));
                }
                RoutingPreset::SelectiveRefilter | RoutingPreset::BypassRu => {
                    for set_name in [set_proxy, set_static] {
                        out.push_str(&format!(
                            "-A VILYR_TPROXY -p tcp -m set --match-set {set_name} dst -j TPROXY --on-port {port} --tproxy-mark 0x1/0xffffffff\n"
                        ));
                        out.push_str(&format!(
                            "-A VILYR_TPROXY -p udp -m set --match-set {set_name} dst -j TPROXY --on-port {port} --tproxy-mark 0x1/0xffffffff\n"
                        ));
                    }
                }
                RoutingPreset::DirectOnly => {}
            }
        }
        out.push_str("COMMIT\n");
    }

    // 2. *nat (VILYR_DNS, VILYR_REDIR)
    if params.dns_intercept || !use_tproxy {
        out.push_str("*nat\n");
        if params.dns_intercept {
            out.push_str(":VILYR_DNS - [0:0]\n");
        }
        if !use_tproxy {
            out.push_str(":VILYR_REDIR - [0:0]\n");
        }

        if params.dns_intercept {
            out.push_str("-F VILYR_DNS\n");
            out.push_str("-A VILYR_DNS -m mark --mark 0xff/0xffffffff -j RETURN\n");
            out.push_str("-A VILYR_DNS -i lo -j RETURN\n");
            out.push_str(&format!("-A VILYR_DNS -d {loopback_net} -j RETURN\n"));
            for mac in &params.bypass_macs {
                out.push_str(&format!(
                    "-A VILYR_DNS -m mac --mac-source {mac} -j RETURN\n"
                ));
            }
            let dport = params.dns_listen_port;
            out.push_str(&format!(
                "-A VILYR_DNS -p udp --dport 53 -j REDIRECT --to-ports {dport}\n"
            ));
            out.push_str(&format!(
                "-A VILYR_DNS -p tcp --dport 53 -j REDIRECT --to-ports {dport}\n"
            ));
        }

        if !use_tproxy {
            let port = params.redir_port;
            out.push_str("-F VILYR_REDIR\n");
            out.push_str("-A VILYR_REDIR -m mark --mark 0xff/0xffffffff -j RETURN\n");
            out.push_str("-A VILYR_REDIR -i lo -j RETURN\n");
            if params.use_fib_guard {
                out.push_str(&format!(
                    "-A VILYR_REDIR -m addrtype --dst-type {addrtype_dst_types} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_REDIR -m set --match-set {set_vps} dst -j RETURN\n"
            ));
            for net in direct_nets {
                out.push_str(&format!("-A VILYR_REDIR -d {net} -j RETURN\n"));
            }
            for mac in &params.bypass_macs {
                out.push_str(&format!(
                    "-A VILYR_REDIR -m mac --mac-source {mac} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_REDIR -m set --match-set {set_direct} dst -j RETURN\n"
            ));
            if params.block_client_doh_dot {
                out.push_str("-A VILYR_REDIR -p tcp --dport 853 -j RETURN\n");
                out.push_str(&format!(
                    "-A VILYR_REDIR -p tcp --dport 443 -m set --match-set {set_doh} dst -j RETURN\n"
                ));
            }
            for mac in &params.proxy_all_macs {
                out.push_str(&format!(
                    "-A VILYR_REDIR -p tcp -m mac --mac-source {mac} -j REDIRECT --to-ports {port}\n"
                ));
            }
            match params.preset {
                RoutingPreset::AllProxy => {
                    out.push_str(&format!(
                        "-A VILYR_REDIR -p tcp -j REDIRECT --to-ports {port}\n"
                    ));
                }
                RoutingPreset::SelectiveRefilter | RoutingPreset::BypassRu => {
                    for set_name in [set_proxy, set_static] {
                        out.push_str(&format!(
                            "-A VILYR_REDIR -p tcp -m set --match-set {set_name} dst -j REDIRECT --to-ports {port}\n"
                        ));
                    }
                }
                RoutingPreset::DirectOnly => {}
            }
        }
        out.push_str("COMMIT\n");
    }

    // 3. *filter (VILYR_UDP_GUARD for Redirect mode + VILYR_DOH_GUARD when blocking client DoT/DoH;
    // bare `-j REJECT` works on both IPv4 and IPv6)
    if need_udp_guard || params.block_client_doh_dot {
        out.push_str("*filter\n");
        if need_udp_guard {
            out.push_str(":VILYR_UDP_GUARD - [0:0]\n");
        }
        if params.block_client_doh_dot {
            out.push_str(":VILYR_DOH_GUARD - [0:0]\n");
        }
        if need_udp_guard {
            out.push_str("-F VILYR_UDP_GUARD\n");
            out.push_str("-A VILYR_UDP_GUARD ! -p udp -j RETURN\n");
            out.push_str("-A VILYR_UDP_GUARD -p udp --dport 53 -j RETURN\n");
            out.push_str("-A VILYR_UDP_GUARD -m mark --mark 0xff/0xffffffff -j RETURN\n");
            if params.use_fib_guard {
                out.push_str(&format!(
                    "-A VILYR_UDP_GUARD -m addrtype --dst-type {addrtype_dst_types} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_UDP_GUARD -m set --match-set {set_vps} dst -j RETURN\n"
            ));
            for net in direct_nets {
                out.push_str(&format!("-A VILYR_UDP_GUARD -d {net} -j RETURN\n"));
            }
            for mac in &params.bypass_macs {
                out.push_str(&format!(
                    "-A VILYR_UDP_GUARD -m mac --mac-source {mac} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_UDP_GUARD -m set --match-set {set_direct} dst -j RETURN\n"
            ));
            for mac in &params.proxy_all_macs {
                out.push_str(&format!(
                    "-A VILYR_UDP_GUARD -m mac --mac-source {mac} -j REJECT\n"
                ));
            }
            match params.preset {
                RoutingPreset::AllProxy => {
                    out.push_str("-A VILYR_UDP_GUARD -j REJECT\n");
                }
                RoutingPreset::SelectiveRefilter | RoutingPreset::BypassRu => {
                    for set_name in [set_proxy, set_static] {
                        out.push_str(&format!(
                            "-A VILYR_UDP_GUARD -m set --match-set {set_name} dst -j REJECT\n"
                        ));
                    }
                }
                RoutingPreset::DirectOnly => {}
            }
        }
        if params.block_client_doh_dot {
            out.push_str("-F VILYR_DOH_GUARD\n");
            out.push_str("-A VILYR_DOH_GUARD -m mark --mark 0xff/0xffffffff -j RETURN\n");
            out.push_str("-A VILYR_DOH_GUARD -i lo -j RETURN\n");
            if params.use_fib_guard {
                out.push_str(&format!(
                    "-A VILYR_DOH_GUARD -m addrtype --dst-type {addrtype_dst_types} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_DOH_GUARD -m set --match-set {set_vps} dst -j RETURN\n"
            ));
            for net in direct_nets {
                out.push_str(&format!("-A VILYR_DOH_GUARD -d {net} -j RETURN\n"));
            }
            for mac in &params.bypass_macs {
                out.push_str(&format!(
                    "-A VILYR_DOH_GUARD -m mac --mac-source {mac} -j RETURN\n"
                ));
            }
            out.push_str(&format!(
                "-A VILYR_DOH_GUARD -m set --match-set {set_direct} dst -j RETURN\n"
            ));
            out.push_str("-A VILYR_DOH_GUARD -p tcp --dport 853 -j REJECT\n");
            out.push_str("-A VILYR_DOH_GUARD -p udp --dport 853 -j REJECT\n");
            out.push_str(&format!(
                "-A VILYR_DOH_GUARD -p tcp --dport 443 -m set --match-set {set_doh} dst -j REJECT\n"
            ));
            out.push_str(&format!(
                "-A VILYR_DOH_GUARD -p udp --dport 443 -m set --match-set {set_doh} dst -j REJECT\n"
            ));
        }
        out.push_str("COMMIT\n");
    }

    Ok(out)
}

/// Real or mocked `iptables`/`ip6tables` + `ipset` firewall driver (Keenetic/Netcraze, legacy Linux).
#[derive(Clone)]
pub struct IptablesIpsetDriver<R: CommandRunner = SystemCommandRunner> {
    bins: IptablesBins,
    runner: Arc<R>,
    exec_lock: Arc<Mutex<()>>,
    ipset_v6_supported: Arc<Mutex<bool>>,
}

impl Default for IptablesIpsetDriver<SystemCommandRunner> {
    fn default() -> Self {
        Self::new(IptablesBins::default(), SystemCommandRunner)
    }
}

impl<R: CommandRunner> std::fmt::Debug for IptablesIpsetDriver<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IptablesIpsetDriver")
            .field("bins", &self.bins)
            .finish()
    }
}

impl<R: CommandRunner> IptablesIpsetDriver<R> {
    pub fn new(bins: IptablesBins, runner: R) -> Self {
        Self {
            bins,
            runner: Arc::new(runner),
            exec_lock: Arc::new(Mutex::new(())),
            ipset_v6_supported: Arc::new(Mutex::new(false)),
        }
    }

    async fn detach_all_jumps_for(&self, bin: &str) {
        for &(table, hook, chain) in OWNED_HOOKS {
            for _ in 0..8 {
                let check = self
                    .runner
                    .run(bin, &["-w", "-t", table, "-C", hook, "-j", chain], None)
                    .await;
                if !matches!(check, Ok(ref o) if o.success) {
                    break;
                }
                let _ = self
                    .runner
                    .run(bin, &["-w", "-t", table, "-D", hook, "-j", chain], None)
                    .await;
            }
        }
    }

    async fn flush_and_delete_chains_for(&self, bin: &str) {
        for &(table, chain) in OWNED_CHAINS {
            let _ = self
                .runner
                .run(bin, &["-w", "-t", table, "-F", chain], None)
                .await;
            let _ = self
                .runner
                .run(bin, &["-w", "-t", table, "-X", chain], None)
                .await;
        }
    }

    async fn insert_active_jumps_for(
        &self,
        bin: &str,
        params: &NftRenderParams,
        has_blocks: bool,
    ) -> Result<(), RoutingError> {
        let use_tproxy = params.mode == TproxyMode::Tproxy;
        let need_udp_guard = !use_tproxy
            && (params.preset != RoutingPreset::DirectOnly || !params.proxy_all_macs.is_empty());

        // Insert in reverse priority order at index 1 so desired chain order stays deterministic.
        if use_tproxy {
            let res = self
                .runner
                .run(
                    bin,
                    &[
                        "-w",
                        "-t",
                        "mangle",
                        "-I",
                        "PREROUTING",
                        "1",
                        "-j",
                        "VILYR_TPROXY",
                    ],
                    None,
                )
                .await?;
            if !res.success {
                return Err(RoutingError::Nft(format!(
                    "{bin} insert VILYR_TPROXY failed: {}",
                    res.stderr.trim()
                )));
            }
        }
        if has_blocks {
            let res = self
                .runner
                .run(
                    bin,
                    &[
                        "-w",
                        "-t",
                        "mangle",
                        "-I",
                        "PREROUTING",
                        "1",
                        "-j",
                        "VILYR_BLOCK",
                    ],
                    None,
                )
                .await?;
            if !res.success {
                return Err(RoutingError::Nft(format!(
                    "{bin} insert VILYR_BLOCK failed: {}",
                    res.stderr.trim()
                )));
            }
        }

        if !use_tproxy {
            let res = self
                .runner
                .run(
                    bin,
                    &[
                        "-w",
                        "-t",
                        "nat",
                        "-I",
                        "PREROUTING",
                        "1",
                        "-j",
                        "VILYR_REDIR",
                    ],
                    None,
                )
                .await?;
            if !res.success {
                return Err(RoutingError::Nft(format!(
                    "{bin} insert VILYR_REDIR failed: {}",
                    res.stderr.trim()
                )));
            }
        }
        if params.dns_intercept {
            let res = self
                .runner
                .run(
                    bin,
                    &[
                        "-w",
                        "-t",
                        "nat",
                        "-I",
                        "PREROUTING",
                        "1",
                        "-j",
                        "VILYR_DNS",
                    ],
                    None,
                )
                .await?;
            if !res.success {
                return Err(RoutingError::Nft(format!(
                    "{bin} insert VILYR_DNS failed: {}",
                    res.stderr.trim()
                )));
            }
        }
        if need_udp_guard {
            let res = self
                .runner
                .run(
                    bin,
                    &[
                        "-w",
                        "-t",
                        "filter",
                        "-I",
                        "FORWARD",
                        "1",
                        "-j",
                        "VILYR_UDP_GUARD",
                    ],
                    None,
                )
                .await?;
            if !res.success {
                return Err(RoutingError::Nft(format!(
                    "{bin} insert VILYR_UDP_GUARD failed: {}",
                    res.stderr.trim()
                )));
            }
        }
        if params.block_client_doh_dot {
            let res = self
                .runner
                .run(
                    bin,
                    &[
                        "-w",
                        "-t",
                        "filter",
                        "-I",
                        "FORWARD",
                        "1",
                        "-j",
                        "VILYR_DOH_GUARD",
                    ],
                    None,
                )
                .await?;
            if !res.success {
                return Err(RoutingError::Nft(format!(
                    "{bin} insert VILYR_DOH_GUARD failed: {}",
                    res.stderr.trim()
                )));
            }
        }
        Ok(())
    }
}

impl<R: CommandRunner + 'static> NftDriver for IptablesIpsetDriver<R> {
    fn backend(&self) -> FirewallBackend {
        FirewallBackend::Iptables
    }

    fn check_syntax<'a>(&'a self, _script: &'a str) -> NftFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn apply_script<'a>(&'a self, _script: &'a str) -> NftFuture<'a, ()> {
        Box::pin(async {
            Err(RoutingError::Nft(
                "raw nft script cannot be applied via iptables driver; use apply_rules()".into(),
            ))
        })
    }

    fn apply_rules<'a>(&'a self, params: &'a NftRenderParams) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let _guard = self.exec_lock.lock().await;

            self.detach_all_jumps_for(&self.bins.iptables).await;
            self.flush_and_delete_chains_for(&self.bins.iptables).await;
            if let Some(ref ip6) = self.bins.ip6tables {
                self.detach_all_jumps_for(ip6).await;
                self.flush_and_delete_chains_for(ip6).await;
            }

            if params.bypass_enabled || params.preset == RoutingPreset::DirectOnly {
                return Ok(());
            }

            let (s4_set, s6_set) = render_ipset_restore_scripts(params);
            let v4_set_out = self
                .runner
                .run(&self.bins.ipset, &["-exist", "restore"], Some(&s4_set))
                .await?;
            if !v4_set_out.success {
                return Err(RoutingError::Nft(format!(
                    "ipset IPv4 restore failed: {}",
                    v4_set_out.stderr.trim()
                )));
            }

            let v6_sets_ok = match self
                .runner
                .run(&self.bins.ipset, &["-exist", "restore"], Some(&s6_set))
                .await
            {
                Ok(out) if out.success => true,
                Ok(out) => {
                    tracing::debug!(
                        "ipset IPv6 sets skipped (IPv6 unavailable or disabled): {}",
                        out.stderr.trim()
                    );
                    false
                }
                Err(e) => {
                    tracing::debug!("ipset IPv6 sets skipped: {e}");
                    false
                }
            };
            *self.ipset_v6_supported.lock().await = v6_sets_ok;

            let v4_ipt = render_iptables_restore(params, false)?;
            let v4_restore = self
                .runner
                .run(
                    &self.bins.iptables_restore,
                    &["--noflush", "-w"],
                    Some(&v4_ipt),
                )
                .await?;
            if !v4_restore.success {
                return Err(RoutingError::Nft(format!(
                    "{} failed: {}",
                    self.bins.iptables_restore,
                    v4_restore.stderr.trim()
                )));
            }
            self.insert_active_jumps_for(
                &self.bins.iptables,
                params,
                !params.block_v4_cidrs.is_empty(),
            )
            .await?;

            if v6_sets_ok {
                if let (Some(ref ip6), Some(ref ip6_restore)) =
                    (&self.bins.ip6tables, &self.bins.ip6tables_restore)
                {
                    let v6_ipt = render_iptables_restore(params, true)?;
                    match self
                        .runner
                        .run(ip6_restore, &["--noflush", "-w"], Some(&v6_ipt))
                        .await
                    {
                        Ok(out) if out.success => {
                            if let Err(e) = self
                                .insert_active_jumps_for(
                                    ip6,
                                    params,
                                    !params.block_v6_cidrs.is_empty(),
                                )
                                .await
                            {
                                tracing::warn!("ip6tables jump setup skipped ({e})");
                            }
                        }
                        Ok(out) => {
                            tracing::debug!(
                                "ip6tables restore skipped (IPv6 rules unsupported): {}",
                                out.stderr.trim()
                            );
                        }
                        Err(e) => {
                            tracing::debug!("ip6tables restore skipped: {e}");
                        }
                    }
                }
            }

            Ok(())
        })
    }

    fn add_proxy_ips<'a>(
        &'a self,
        v4: &'a [IpAddr],
        v6: &'a [IpAddr],
        ttl_secs: u32,
    ) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let (s4, s6) = render_ipset_add_ips_scripts(v4, v6, ttl_secs);
            if s4.is_none() && s6.is_none() {
                return Ok(());
            }

            let _guard = self.exec_lock.lock().await;
            if let Some(script4) = s4 {
                let out = self
                    .runner
                    .run(&self.bins.ipset, &["-exist", "restore"], Some(&script4))
                    .await?;
                if !out.success {
                    return Err(RoutingError::Nft(format!(
                        "ipset add v4 IPs failed: {}",
                        out.stderr.trim()
                    )));
                }
            }
            if *self.ipset_v6_supported.lock().await {
                if let Some(script6) = s6 {
                    if let Ok(out) = self
                        .runner
                        .run(&self.bins.ipset, &["-exist", "restore"], Some(&script6))
                        .await
                    {
                        if !out.success {
                            tracing::debug!("ipset add v6 IPs skipped: {}", out.stderr.trim());
                        }
                    }
                }
            }
            Ok(())
        })
    }

    fn configure_tproxy_policy_routing<'a>(&'a self, enable: bool) -> NftFuture<'a, ()> {
        Box::pin(configure_tproxy_policy_routing_ip("ip", enable))
    }

    fn teardown<'a>(&'a self) -> NftFuture<'a, ()> {
        Box::pin(async move {
            let _guard = self.exec_lock.lock().await;
            self.detach_all_jumps_for(&self.bins.iptables).await;
            self.flush_and_delete_chains_for(&self.bins.iptables).await;
            if let Some(ref ip6) = self.bins.ip6tables {
                self.detach_all_jumps_for(ip6).await;
                self.flush_and_delete_chains_for(ip6).await;
            }
            for set_name in [
                SET_PROXY_V4,
                SET_PROXY_V6,
                SET_STATIC_V4,
                SET_STATIC_V6,
                SET_DIRECT_V4,
                SET_DIRECT_V6,
                SET_BLOCK_V4,
                SET_BLOCK_V6,
                SET_VPS_V4,
                SET_VPS_V6,
                SET_DOH_V4,
                SET_DOH_V6,
            ] {
                let _ = self
                    .runner
                    .run(&self.bins.ipset, &["destroy", set_name], None)
                    .await;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type RecordedCall = (String, Vec<String>, Option<String>);

    #[derive(Default)]
    struct MockRunner {
        calls: Mutex<Vec<RecordedCall>>,
        fail_v6_ipset: bool,
    }

    impl CommandRunner for MockRunner {
        fn run<'a>(
            &'a self,
            bin: &'a str,
            args: &'a [&'a str],
            stdin_data: Option<&'a str>,
        ) -> NftFuture<'a, CmdOutput> {
            let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            let stdin_owned = stdin_data.map(|s| s.to_string());
            let bin_owned = bin.to_string();
            Box::pin(async move {
                let is_check = args_vec.contains(&"-C".to_string());
                let is_v6_ipset = bin_owned == "ipset"
                    && stdin_owned
                        .as_deref()
                        .map(|s| s.contains("family inet6"))
                        .unwrap_or(false);
                self.calls
                    .lock()
                    .await
                    .push((bin_owned, args_vec, stdin_owned));
                if is_check || (self.fail_v6_ipset && is_v6_ipset) {
                    Ok(CmdOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "mock non-match".into(),
                    })
                } else {
                    Ok(CmdOutput {
                        success: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
            })
        }
    }

    fn sample_params(mode: TproxyMode) -> NftRenderParams {
        NftRenderParams {
            bypass_enabled: false,
            mode,
            preset: RoutingPreset::SelectiveRefilter,
            redir_port: 12345,
            dns_listen_port: 5353,
            dns_intercept: true,
            block_client_doh_dot: false,
            use_fib_guard: true,
            flush_dynamic_sets: true,
            vps_endpoints: vec!["203.0.113.10".parse().expect("v4")],
            static_proxy_v4_cidrs: vec!["0.0.0.0/0".into(), "198.51.100.0/24".into()],
            static_proxy_v6_cidrs: vec!["::/0".into()],
            direct_v4_cidrs: vec!["93.184.216.0/24".into()],
            direct_v6_cidrs: Vec::new(),
            block_v4_cidrs: vec!["203.0.113.99/32".into()],
            block_v6_cidrs: Vec::new(),
            bypass_macs: vec!["aa:bb:cc:dd:ee:01".into()],
            proxy_all_macs: vec!["aa:bb:cc:dd:ee:02".into()],
        }
    }

    #[test]
    fn renders_ipset_zero_prefix_split_and_preserves_dynamic_when_requested() {
        let mut params = sample_params(TproxyMode::Tproxy);
        let (s4, s6) = render_ipset_restore_scripts(&params);
        assert!(s4.contains("flush vilyr_proxy_v4"));
        assert!(s4.contains("add vilyr_static_cidr_v4 0.0.0.0/1\n"));
        assert!(s4.contains("add vilyr_static_cidr_v4 128.0.0.0/1\n"));
        assert!(!s4.contains("0.0.0.0/0"));
        assert!(s6.contains("add vilyr_static_cidr_v6 ::/1\n"));
        assert!(s6.contains("add vilyr_static_cidr_v6 8000::/1\n"));

        params.flush_dynamic_sets = false;
        let (s4_preserve, _) = render_ipset_restore_scripts(&params);
        assert!(!s4_preserve.contains("flush vilyr_proxy_v4"));
        assert!(s4_preserve.contains("create vilyr_proxy_v4 hash:ip family inet timeout 3600"));

        let (add_max, _) =
            render_ipset_add_ips_scripts(&["1.1.1.1".parse().unwrap()], &[], 999_999);
        assert!(add_max
            .expect("add_max")
            .contains("add vilyr_proxy_v4 1.1.1.1 timeout 43200\n"));
    }

    #[test]
    fn renders_doh_dot_guard_when_enabled_for_iptables() {
        let mut params = sample_params(TproxyMode::Tproxy);
        params.block_client_doh_dot = true;

        let (s4, s6) = render_ipset_restore_scripts(&params);
        assert!(s4.contains("create vilyr_doh_v4 hash:ip family inet"));
        assert!(s4.contains("add vilyr_doh_v4 1.1.1.1\n"));
        assert!(s6.contains("create vilyr_doh_v6 hash:ip family inet6"));
        assert!(s6.contains("add vilyr_doh_v6 2606:4700:4700::1111\n"));

        let tproxy_v4 = render_iptables_restore(&params, false).expect("tproxy doh v4");
        assert!(tproxy_v4.contains("-A VILYR_TPROXY -p tcp --dport 853 -j RETURN\n"));
        assert!(tproxy_v4.contains(
            "-A VILYR_TPROXY -p tcp --dport 443 -m set --match-set vilyr_doh_v4 dst -j RETURN\n"
        ));
        assert!(tproxy_v4.contains(":VILYR_DOH_GUARD - [0:0]\n"));
        assert!(tproxy_v4.contains("-A VILYR_DOH_GUARD -p tcp --dport 853 -j REJECT\n"));
        assert!(tproxy_v4.contains(
            "-A VILYR_DOH_GUARD -p udp --dport 443 -m set --match-set vilyr_doh_v4 dst -j REJECT\n"
        ));

        let redir_v4 = render_iptables_restore(
            &NftRenderParams {
                mode: TproxyMode::Redirect,
                ..params
            },
            false,
        )
        .expect("redir doh v4");
        assert!(redir_v4.contains("-A VILYR_REDIR -p tcp --dport 853 -j RETURN\n"));
        assert!(redir_v4.contains(
            "-A VILYR_REDIR -p tcp --dport 443 -m set --match-set vilyr_doh_v4 dst -j RETURN\n"
        ));
        assert!(redir_v4.contains(":VILYR_DOH_GUARD - [0:0]\n"));
    }

    #[test]
    fn renders_iptables_tproxy_and_redirect_without_invalid_v6_reject_flags() {
        let tproxy_v4 =
            render_iptables_restore(&sample_params(TproxyMode::Tproxy), false).expect("tproxy v4");
        assert!(tproxy_v4.contains("-A VILYR_DIVERT -j MARK --set-xmark 0x1/0xffffffff"));
        assert!(tproxy_v4.contains("-m mark --mark 0xff/0xffffffff -j RETURN"));
        assert!(tproxy_v4.contains("--dst-type LOCAL,BROADCAST,MULTICAST"));
        assert!(tproxy_v4.contains("-m socket --transparent -j VILYR_DIVERT"));
        assert!(tproxy_v4.contains("--tproxy-mark 0x1/0xffffffff"));
        assert!(tproxy_v4.contains("VILYR_DNS"));
        assert!(!tproxy_v4.contains("VILYR_UDP_GUARD"));

        let tproxy_v6 =
            render_iptables_restore(&sample_params(TproxyMode::Tproxy), true).expect("tproxy v6");
        assert!(tproxy_v6.contains("--dst-type LOCAL,MULTICAST"));
        assert!(!tproxy_v6.contains("BROADCAST"));

        let redir_v6 =
            render_iptables_restore(&sample_params(TproxyMode::Redirect), true).expect("redir v6");
        assert!(redir_v6.contains("VILYR_REDIR"));
        assert!(redir_v6.contains("VILYR_UDP_GUARD"));
        assert!(redir_v6.contains("--dst-type LOCAL,MULTICAST"));
        assert!(!redir_v6.contains("BROADCAST"));
        assert!(redir_v6.contains("-j REJECT\n"));
        assert!(!redir_v6.contains("--reject-with icmp-port-unreachable"));

        let mut no_addrtype = sample_params(TproxyMode::Tproxy);
        no_addrtype.use_fib_guard = false;
        let rendered_no_addrtype =
            render_iptables_restore(&no_addrtype, false).expect("no addrtype");
        assert!(!rendered_no_addrtype.contains("-m addrtype"));
    }

    #[tokio::test]
    async fn driver_isolates_ipv4_from_ipv6_failure_and_adds_proxy_ips() {
        let bins = IptablesBins {
            iptables: "iptables-legacy".into(),
            iptables_restore: "iptables-legacy-restore".into(),
            ip6tables: Some("ip6tables-legacy".into()),
            ip6tables_restore: Some("ip6tables-legacy-restore".into()),
            ipset: "ipset".into(),
        };
        let runner = MockRunner {
            fail_v6_ipset: true,
            ..MockRunner::default()
        };
        let driver = IptablesIpsetDriver::new(bins, runner);
        assert_eq!(driver.backend(), FirewallBackend::Iptables);

        let params = sample_params(TproxyMode::Tproxy);
        driver
            .apply_rules(&params)
            .await
            .expect("IPv4 must succeed even when IPv6 ipset fails");

        driver
            .add_proxy_ips(
                &["142.250.74.14".parse().unwrap()],
                &["2606:4700:7::1".parse().unwrap()],
                60,
            )
            .await
            .expect("add_proxy_ips");

        let calls = driver.runner.calls.lock().await;
        assert!(calls.iter().any(|(bin, args, _)| {
            bin == "iptables-legacy-restore" && args == &["--noflush", "-w"]
        }));
        // Orphaned chains are deleted before rebuild
        assert!(calls.iter().any(|(bin, args, _)| {
            bin == "iptables-legacy" && args == &["-w", "-t", "nat", "-X", "VILYR_REDIR"]
        }));
        // IPv6 restore must NOT run when ipset IPv6 failed
        assert!(!calls
            .iter()
            .any(|(bin, _, _)| bin == "ip6tables-legacy-restore"));
        // Canonical ipset -exist restore and clamped TTL 1800
        assert!(calls.iter().any(|(bin, args, stdin)| {
            bin == "ipset"
                && args == &["-exist", "restore"]
                && stdin
                    .as_deref()
                    .map(|s| s.contains("add vilyr_proxy_v4 142.250.74.14 timeout 1800\n"))
                    .unwrap_or(false)
        }));
    }
}
