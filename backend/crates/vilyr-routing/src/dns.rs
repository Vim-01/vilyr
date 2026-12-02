use crate::cidr::{is_bogon_or_lan, CidrSet};
use crate::error::RoutingError;
use crate::nft::{is_valid_mac, NftDriver};
use crate::trie::{normalize_domain, DomainTrie};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Mutex, RwLock, Semaphore};
use tracing::warn;
use vilyr_core::{AppConfig, DeviceMode, DeviceRule, RoutingPreset, RuleAction, RuleKind};

const MAX_DNS_PACKET: usize = 4096;
const MAX_POINTER_JUMPS: usize = 16;
const MAX_CACHE_ENTRIES: usize = 8192;
const MAX_CONCURRENT_DNS: usize = 64;
const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(2500);

/// Single stage record in a 4-stage `trace_route` diagnostic query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceStage {
    pub stage: String,
    pub matched: bool,
    pub detail: String,
}

/// Complete trace result explaining how Vilyr routes a domain or IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteTraceResult {
    pub query: String,
    pub decision: RuleAction,
    pub matched_rule: Option<String>,
    pub stages: Vec<TraceStage>,
    pub duration_us: u64,
}

/// Live in-memory routing policy shared between DNS forwarder and web trace API.
#[derive(Debug, Clone)]
pub struct RoutingState {
    pub bypass_enabled: bool,
    pub block_client_doh_dot: bool,
    pub preset: RoutingPreset,
    pub upstream_primary: String,
    pub upstream_fallback: String,
    pub custom_domains: DomainTrie,
    pub custom_proxy_cidrs: CidrSet,
    pub custom_direct_cidrs: CidrSet,
    pub custom_block_cidrs: CidrSet,
    pub refilter_domains: DomainTrie,
    pub refilter_cidrs: CidrSet,
    pub devices: BTreeMap<String, DeviceRule>,
}

impl Default for RoutingState {
    fn default() -> Self {
        Self {
            bypass_enabled: false,
            block_client_doh_dot: false,
            preset: RoutingPreset::SelectiveRefilter,
            upstream_primary: "127.0.0.1:5053".into(),
            upstream_fallback: "1.1.1.1:53".into(),
            custom_domains: DomainTrie::new(),
            custom_proxy_cidrs: CidrSet::new(),
            custom_direct_cidrs: CidrSet::new(),
            custom_block_cidrs: CidrSet::new(),
            refilter_domains: DomainTrie::new(),
            refilter_cidrs: CidrSet::new(),
            devices: BTreeMap::new(),
        }
    }
}

impl RoutingState {
    /// Builds compiled routing structures from [`AppConfig`] and cached re:filter text lists.
    pub fn from_config(
        cfg: &AppConfig,
        refilter_domains_txt: &str,
        refilter_cidr_txt: &str,
    ) -> Result<Self, RoutingError> {
        let mut custom_domains = DomainTrie::new();
        let mut custom_proxy_cidrs = CidrSet::new();
        let mut custom_direct_cidrs = CidrSet::new();
        let mut custom_block_cidrs = CidrSet::new();

        for rule in &cfg.routing.custom_rules {
            match rule.kind {
                RuleKind::DomainExact | RuleKind::DomainSuffix => {
                    custom_domains.insert_custom_rule(rule.kind, &rule.pattern, rule.action)?;
                }
                RuleKind::Cidr => match rule.action {
                    RuleAction::Proxy => custom_proxy_cidrs.insert(&rule.pattern)?,
                    RuleAction::Direct => custom_direct_cidrs.insert(&rule.pattern)?,
                    RuleAction::Block => custom_block_cidrs.insert(&rule.pattern)?,
                },
            }
        }

        for mac in cfg.routing.devices.keys() {
            if !is_valid_mac(mac) {
                return Err(RoutingError::InvalidPattern(format!(
                    "invalid device MAC '{mac}'"
                )));
            }
        }

        let (refilter_domains, skipped_doms) = if refilter_domains_txt.trim().is_empty() {
            (DomainTrie::new(), 0)
        } else {
            DomainTrie::from_refilter_list_lenient(refilter_domains_txt)
        };
        if skipped_doms > 0 {
            warn!("skipped {skipped_doms} malformed domain lines in re:filter list");
        }

        let (refilter_cidrs, skipped_cidrs) = if refilter_cidr_txt.trim().is_empty() {
            (CidrSet::new(), 0)
        } else {
            CidrSet::from_list_lenient(refilter_cidr_txt)
        };
        if skipped_cidrs > 0 {
            warn!("skipped {skipped_cidrs} malformed CIDR lines in re:filter list");
        }

        Ok(Self {
            bypass_enabled: cfg.bypass_enabled,
            block_client_doh_dot: cfg.tuning.block_client_doh_dot,
            preset: cfg.routing.preset,
            upstream_primary: cfg.tuning.upstream_dns.clone(),
            upstream_fallback: cfg.tuning.upstream_dns_fallback.clone(),
            custom_domains,
            custom_proxy_cidrs,
            custom_direct_cidrs,
            custom_block_cidrs,
            refilter_domains,
            refilter_cidrs,
            devices: cfg.routing.devices.clone(),
        })
    }

    /// Evaluates DNS query policy for a hostname.
    pub fn classify_domain(&self, domain: &str) -> (RuleAction, Option<String>) {
        if self.bypass_enabled || self.preset == RoutingPreset::DirectOnly {
            return (RuleAction::Direct, Some("bypass_or_direct_only".into()));
        }

        let norm = normalize_domain(domain).unwrap_or_else(|_| domain.trim().to_ascii_lowercase());

        if let Some((action, pat)) = self.custom_domains.lookup(&norm) {
            return (action, Some(format!("custom:{pat}")));
        }

        match self.preset {
            RoutingPreset::SelectiveRefilter => {
                if let Some((action, pat)) = self.refilter_domains.lookup(&norm) {
                    (action, Some(format!("refilter:{pat}")))
                } else {
                    (RuleAction::Direct, None)
                }
            }
            RoutingPreset::AllProxy => (RuleAction::Proxy, Some("preset:all_proxy".into())),
            RoutingPreset::BypassRu => {
                if norm == "ru"
                    || norm == "xn--p1ai"
                    || norm.ends_with(".ru")
                    || norm.ends_with(".xn--p1ai")
                {
                    (RuleAction::Direct, Some("preset:bypass_ru".into()))
                } else if let Some((action, pat)) = self.refilter_domains.lookup(&norm) {
                    (action, Some(format!("refilter:{pat}")))
                } else {
                    (RuleAction::Proxy, Some("preset:bypass_ru_global".into()))
                }
            }
            RoutingPreset::DirectOnly => (RuleAction::Direct, None),
        }
    }

    /// Evaluates whether a resolved IP should be pushed into `nft` proxy sets.
    pub fn should_proxy_resolved_ip(
        &self,
        ip: IpAddr,
        domain_action: RuleAction,
        explicit_domain_rule: bool,
    ) -> bool {
        if self.bypass_enabled || self.preset == RoutingPreset::DirectOnly || is_bogon_or_lan(ip) {
            return false;
        }
        if self.custom_block_cidrs.contains(ip) || self.custom_direct_cidrs.contains(ip) {
            return false;
        }
        if domain_action == RuleAction::Proxy {
            return true;
        }
        if explicit_domain_rule && domain_action == RuleAction::Direct {
            return false;
        }
        self.custom_proxy_cidrs.contains(ip) || self.refilter_cidrs.contains(ip)
    }

    /// Runs the 4-stage diagnostic trace for a domain name or IP address.
    pub fn trace_route(&self, query: &str, device_mac: Option<&str>) -> RouteTraceResult {
        let start = Instant::now();
        let trimmed = query.trim();
        let mut stages = Vec::with_capacity(4);

        // Stage 1: Device override / global bypass
        if self.bypass_enabled {
            stages.push(TraceStage {
                stage: "device_and_bypass".into(),
                matched: true,
                detail: "Global emergency bypass is active".into(),
            });
            return RouteTraceResult {
                query: trimmed.to_string(),
                decision: RuleAction::Direct,
                matched_rule: Some("bypass_enabled".into()),
                stages,
                duration_us: start.elapsed().as_micros() as u64,
            };
        }

        if let Some(mac) = device_mac.filter(|m| !m.trim().is_empty()) {
            let norm_mac = mac.trim().to_ascii_lowercase();
            if let Some(dev) = self.devices.get(&norm_mac) {
                match dev.mode {
                    DeviceMode::ProxyAll => {
                        stages.push(TraceStage {
                            stage: "device_override".into(),
                            matched: true,
                            detail: format!("Device {norm_mac} policy: proxy_all"),
                        });
                        return RouteTraceResult {
                            query: trimmed.to_string(),
                            decision: RuleAction::Proxy,
                            matched_rule: Some(format!("device:{norm_mac}:proxy_all")),
                            stages,
                            duration_us: start.elapsed().as_micros() as u64,
                        };
                    }
                    DeviceMode::DirectAll => {
                        stages.push(TraceStage {
                            stage: "device_override".into(),
                            matched: true,
                            detail: format!("Device {norm_mac} policy: direct_all"),
                        });
                        return RouteTraceResult {
                            query: trimmed.to_string(),
                            decision: RuleAction::Direct,
                            matched_rule: Some(format!("device:{norm_mac}:direct_all")),
                            stages,
                            duration_us: start.elapsed().as_micros() as u64,
                        };
                    }
                    DeviceMode::Default => {}
                }
            }
        }
        stages.push(TraceStage {
            stage: "device_override".into(),
            matched: false,
            detail: "No per-device override matched".into(),
        });

        // If IP literal
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            stages.push(TraceStage {
                stage: "custom_domain_rules".into(),
                matched: false,
                detail: "Query is an IP address".into(),
            });
            stages.push(TraceStage {
                stage: "refilter_domain_trie".into(),
                matched: false,
                detail: "Skipped for IP literal".into(),
            });

            if is_bogon_or_lan(ip) {
                stages.push(TraceStage {
                    stage: "cidr_lookup".into(),
                    matched: true,
                    detail: "LAN / Bogon IP bypassed directly".into(),
                });
                return RouteTraceResult {
                    query: trimmed.to_string(),
                    decision: RuleAction::Direct,
                    matched_rule: Some("lan_bogon".into()),
                    stages,
                    duration_us: start.elapsed().as_micros() as u64,
                };
            }
            if self.custom_block_cidrs.contains(ip) {
                stages.push(TraceStage {
                    stage: "cidr_lookup".into(),
                    matched: true,
                    detail: "Matched custom block CIDR".into(),
                });
                return RouteTraceResult {
                    query: trimmed.to_string(),
                    decision: RuleAction::Block,
                    matched_rule: Some("custom_block_cidr".into()),
                    stages,
                    duration_us: start.elapsed().as_micros() as u64,
                };
            }
            if self.custom_direct_cidrs.contains(ip) {
                stages.push(TraceStage {
                    stage: "cidr_lookup".into(),
                    matched: true,
                    detail: "Matched custom direct CIDR".into(),
                });
                return RouteTraceResult {
                    query: trimmed.to_string(),
                    decision: RuleAction::Direct,
                    matched_rule: Some("custom_direct_cidr".into()),
                    stages,
                    duration_us: start.elapsed().as_micros() as u64,
                };
            }
            if self.custom_proxy_cidrs.contains(ip) || self.refilter_cidrs.contains(ip) {
                let src = if self.custom_proxy_cidrs.contains(ip) {
                    "custom_proxy_cidr"
                } else {
                    "refilter_cidr"
                };
                stages.push(TraceStage {
                    stage: "cidr_lookup".into(),
                    matched: true,
                    detail: format!("Matched {src}"),
                });
                return RouteTraceResult {
                    query: trimmed.to_string(),
                    decision: RuleAction::Proxy,
                    matched_rule: Some(src.into()),
                    stages,
                    duration_us: start.elapsed().as_micros() as u64,
                };
            }
            let default_act = if self.preset == RoutingPreset::AllProxy {
                RuleAction::Proxy
            } else {
                RuleAction::Direct
            };
            stages.push(TraceStage {
                stage: "cidr_lookup".into(),
                matched: false,
                detail: format!("No CIDR match; preset default = {default_act:?}"),
            });
            return RouteTraceResult {
                query: trimmed.to_string(),
                decision: default_act,
                matched_rule: None,
                stages,
                duration_us: start.elapsed().as_micros() as u64,
            };
        }

        // Stage 2: Custom Domain Rules
        if let Some((action, pat)) = self.custom_domains.lookup(trimmed) {
            stages.push(TraceStage {
                stage: "custom_domain_rules".into(),
                matched: true,
                detail: format!("Matched custom domain '{pat}' -> {action:?}"),
            });
            return RouteTraceResult {
                query: trimmed.to_string(),
                decision: action,
                matched_rule: Some(format!("custom:{pat}")),
                stages,
                duration_us: start.elapsed().as_micros() as u64,
            };
        }
        stages.push(TraceStage {
            stage: "custom_domain_rules".into(),
            matched: false,
            detail: "No custom domain rule matched".into(),
        });

        // Stage 3 & 4: Domain Trie + Preset
        let (decision, matched_rule) = self.classify_domain(trimmed);
        let refilter_hit = matched_rule
            .as_deref()
            .is_some_and(|r| r.starts_with("refilter:"));
        stages.push(TraceStage {
            stage: "refilter_domain_trie".into(),
            matched: refilter_hit,
            detail: matched_rule
                .clone()
                .unwrap_or_else(|| "Not present in re:filter trie".into()),
        });
        stages.push(TraceStage {
            stage: "cidr_lookup".into(),
            matched: false,
            detail: format!("Final preset resolution: {decision:?}"),
        });

        RouteTraceResult {
            query: trimmed.to_string(),
            decision,
            matched_rule,
            stages,
            duration_us: start.elapsed().as_micros() as u64,
        }
    }
}

/// Shared bounded in-memory deduplication cache avoiding redundant `nft add element` invocations.
#[derive(Debug, Default)]
pub struct DnsIpCache {
    entries: Mutex<HashMap<IpAddr, Instant>>,
}

impl DnsIpCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all cached IP entries (must be called after `flush table inet vilyr`).
    pub async fn clear(&self) {
        self.entries.lock().await.clear();
    }

    /// Returns IPs that are not currently active in the cache without inserting them yet.
    async fn unseen(&self, ips: &[IpAddr]) -> Vec<IpAddr> {
        let now = Instant::now();
        let guard = self.entries.lock().await;
        ips.iter()
            .copied()
            .filter(|ip| match guard.get(ip) {
                Some(&expires_at) => expires_at <= now,
                None => true,
            })
            .collect()
    }

    /// Records inserted IPs after `nft add element` succeeded.
    async fn mark_inserted(&self, ips: &[IpAddr], ttl_secs: u32) {
        let now = Instant::now();
        let half_ttl = Duration::from_secs(u64::from((ttl_secs / 2).clamp(60, 600)));
        let mut entries = self.entries.lock().await;
        if entries.len() >= MAX_CACHE_ENTRIES {
            entries.retain(|_, exp| *exp > now);
            if entries.len() >= MAX_CACHE_ENTRIES {
                let to_drop = entries.len() / 4;
                let keys: Vec<IpAddr> = entries.keys().take(to_drop).copied().collect();
                for k in keys {
                    entries.remove(&k);
                }
            }
        }
        for &ip in ips {
            entries.insert(ip, now + half_ttl);
        }
    }
}

/// Parsed question metadata from an RFC 1035 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Decodes a DNS domain name starting at `offset` with jump-loop protection.
pub fn read_dns_name(pkt: &[u8], start_offset: usize) -> Result<(String, usize), RoutingError> {
    let mut labels = Vec::new();
    let mut offset = start_offset;
    let mut next_offset_after_name = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        let len_byte = *pkt
            .get(offset)
            .ok_or_else(|| RoutingError::Dns("DNS name truncated".into()))?;

        if len_byte == 0 {
            if next_offset_after_name.is_none() {
                next_offset_after_name = Some(offset + 1);
            }
            break;
        }

        if (len_byte & 0xC0) == 0xC0 {
            let second = *pkt
                .get(offset + 1)
                .ok_or_else(|| RoutingError::Dns("truncated DNS pointer".into()))?;
            let ptr = ((usize::from(len_byte & 0x3F)) << 8) | usize::from(second);
            if ptr >= pkt.len() || ptr == offset {
                return Err(RoutingError::Dns(
                    "out-of-bounds DNS compression pointer".into(),
                ));
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(RoutingError::Dns(
                    "DNS compression pointer loop detected".into(),
                ));
            }
            if next_offset_after_name.is_none() {
                next_offset_after_name = Some(offset + 2);
            }
            offset = ptr;
            continue;
        }

        if (len_byte & 0xC0) != 0 {
            return Err(RoutingError::Dns("invalid DNS label flag bits".into()));
        }

        let label_len = usize::from(len_byte);
        let label_start = offset + 1;
        let label_end = label_start + label_len;
        let label_bytes = pkt
            .get(label_start..label_end)
            .ok_or_else(|| RoutingError::Dns("DNS label exceeds packet bounds".into()))?;
        total_len += label_len + 1;
        if total_len > 255 {
            return Err(RoutingError::Dns("DNS name exceeds 255 octets".into()));
        }
        let label_str = std::str::from_utf8(label_bytes)
            .map_err(|_| RoutingError::Dns("non-UTF8 DNS label".into()))?;
        labels.push(label_str.to_ascii_lowercase());
        offset = label_end;
    }

    Ok((
        labels.join("."),
        next_offset_after_name.unwrap_or(offset + 1),
    ))
}

/// Parses the DNS header and first question of an RFC 1035 packet.
pub fn parse_dns_question(pkt: &[u8]) -> Result<DnsQuestion, RoutingError> {
    if pkt.len() < 12 {
        return Err(RoutingError::Dns(
            "DNS packet shorter than 12-byte header".into(),
        ));
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return Err(RoutingError::Dns("DNS query has QDCOUNT=0".into()));
    }
    let (qname, after_name) = read_dns_name(pkt, 12)?;
    if after_name + 4 > pkt.len() {
        return Err(RoutingError::Dns(
            "DNS question truncated after qname".into(),
        ));
    }
    let qtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
    let qclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);

    Ok(DnsQuestion {
        id,
        flags,
        qname,
        qtype,
        qclass,
    })
}

/// Extracts resolved A (`Ipv4Addr`) and AAAA (`Ipv6Addr`) records plus minimum TTL from a DNS reply.
pub fn extract_answer_ips(pkt: &[u8]) -> Result<(Vec<IpAddr>, u32), RoutingError> {
    if pkt.len() < 12 {
        return Err(RoutingError::Dns("DNS reply shorter than 12 bytes".into()));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut offset = 12usize;

    for _ in 0..qdcount {
        let (_, next) = read_dns_name(pkt, offset)?;
        offset = next + 4;
        if offset > pkt.len() {
            return Err(RoutingError::Dns("question section overruns reply".into()));
        }
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;

    for _ in 0..ancount {
        let (_, after_name) = read_dns_name(pkt, offset)?;
        if after_name + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            pkt[after_name + 4],
            pkt[after_name + 5],
            pkt[after_name + 6],
            pkt[after_name + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([
            pkt[after_name + 8],
            pkt[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > pkt.len() {
            break;
        }
        if rclass == 1 {
            if rtype == 1 && rdlength == 4 {
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                ips.push(IpAddr::V4(ip));
                min_ttl = min_ttl.min(ttl.max(30));
            } else if rtype == 28 && rdlength == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[rdata_start..rdata_end]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = min_ttl.min(ttl.max(30));
            }
        }
        offset = rdata_end;
    }

    if min_ttl == u32::MAX {
        min_ttl = 300;
    }
    Ok((ips, min_ttl))
}

/// Synthesizes an RFC 1035 NXDOMAIN reply preserving the client query header & question.
pub fn build_nxdomain_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (_, after_qname) = read_dns_name(query, 12).ok()?;
    let question_end = (after_qname + 4).min(query.len());
    let mut reply = Vec::with_capacity(question_end);
    reply.extend_from_slice(&query[..question_end]);
    let rd = query[2] & 0x01;
    reply[2] = 0x80 | rd; // QR=1, Opcode=0, RD preserved
    reply[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
                     // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    reply[4] = 0;
    reply[5] = 1;
    reply[6..12].fill(0);
    Some(reply)
}

/// Running DNS forwarder handle supporting clean shutdown and live state access.
pub struct DnsForwarderHandle {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl DnsForwarderHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn bind_v6_dual_stack_fd(sock_type: libc::c_int, addr: SocketAddrV6) -> std::io::Result<OwnedFd> {
    unsafe {
        let fd = libc::socket(libc::AF_INET6, sock_type, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if addr.ip().is_unspecified() {
            let zero: libc::c_int = 0;
            if libc::setsockopt(
                owned.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                (&raw const zero).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        let mut sin6: libc::sockaddr_in6 = std::mem::zeroed();
        sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        sin6.sin6_port = addr.port().to_be();
        sin6.sin6_flowinfo = addr.flowinfo();
        sin6.sin6_addr = libc::in6_addr {
            s6_addr: addr.ip().octets(),
        };
        sin6.sin6_scope_id = addr.scope_id();
        if libc::bind(
            owned.as_raw_fd(),
            (&raw const sin6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if sock_type == libc::SOCK_STREAM && libc::listen(owned.as_raw_fd(), 128) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(owned)
    }
}

async fn bind_udp_dual_stack(bind_addr: SocketAddr) -> Result<UdpSocket, std::io::Error> {
    if let SocketAddr::V6(v6) = bind_addr {
        match bind_v6_dual_stack_fd(libc::SOCK_DGRAM, v6) {
            Ok(fd) => {
                let std_sock = std::net::UdpSocket::from(fd);
                std_sock.set_nonblocking(true)?;
                return UdpSocket::from_std(std_sock);
            }
            Err(e) if v6.ip().is_unspecified() => {
                warn!("IPv6 dual-stack UDP bind on {bind_addr} failed ({e}); falling back to IPv4");
                return UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, v6.port()))).await;
            }
            Err(e) => return Err(e),
        }
    }
    UdpSocket::bind(bind_addr).await
}

async fn bind_tcp_dual_stack(bind_addr: SocketAddr) -> Result<TcpListener, std::io::Error> {
    if let SocketAddr::V6(v6) = bind_addr {
        match bind_v6_dual_stack_fd(libc::SOCK_STREAM, v6) {
            Ok(fd) => {
                let std_l = std::net::TcpListener::from(fd);
                std_l.set_nonblocking(true)?;
                return TcpListener::from_std(std_l);
            }
            Err(e) if v6.ip().is_unspecified() => {
                warn!("IPv6 dual-stack TCP bind on {bind_addr} failed ({e}); falling back to IPv4");
                return TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, v6.port())))
                    .await;
            }
            Err(e) => return Err(e),
        }
    }
    TcpListener::bind(bind_addr).await
}

const BATCHER_CHANNEL_CAP: usize = 128;
const BATCH_COALESCE_WINDOW: Duration = Duration::from_millis(2);
const BATCH_WAIT_TIMEOUT: Duration = Duration::from_secs(3);

struct BatchItem {
    ips: Vec<IpAddr>,
    ttl: u32,
    done: oneshot::Sender<Result<(), String>>,
}

/// Coalesces concurrent DNS answer IP insertions into minimal batched `add_proxy_ips` calls.
#[derive(Clone)]
pub struct ProxyIpBatcher {
    tx: mpsc::Sender<BatchItem>,
}

impl ProxyIpBatcher {
    fn spawn(
        nft: Arc<dyn NftDriver>,
        cache: Arc<DnsIpCache>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<BatchItem>(BATCHER_CHANNEL_CAP);
        tokio::spawn(async move {
            loop {
                let first = tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    item = rx.recv() => match item {
                        Some(it) => it,
                        None => break,
                    }
                };
                tokio::time::sleep(BATCH_COALESCE_WINDOW).await;
                let mut batch = vec![first];
                while let Ok(more) = rx.try_recv() {
                    batch.push(more);
                }
                process_ip_batch(batch, &nft, &cache).await;
            }
        });
        Self { tx }
    }

    async fn submit(&self, ips: Vec<IpAddr>, ttl: u32) -> Result<(), String> {
        let (done_tx, done_rx) = oneshot::channel();
        let item = BatchItem {
            ips,
            ttl,
            done: done_tx,
        };
        tokio::time::timeout(BATCH_WAIT_TIMEOUT, self.tx.send(item))
            .await
            .map_err(|_| "DNS IP batcher queue timeout".to_string())?
            .map_err(|_| "DNS IP batcher shut down".to_string())?;
        tokio::time::timeout(BATCH_WAIT_TIMEOUT, done_rx)
            .await
            .map_err(|_| "DNS IP batcher commit timeout".to_string())?
            .map_err(|_| "DNS IP batcher dropped waiter".to_string())?
    }
}

async fn process_ip_batch(
    batch: Vec<BatchItem>,
    nft: &Arc<dyn NftDriver>,
    cache: &Arc<DnsIpCache>,
) {
    let mut unique_ips = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut max_ttl = 0u32;

    for item in &batch {
        max_ttl = max_ttl.max(item.ttl);
        for &ip in &item.ips {
            if seen.insert(ip) {
                unique_ips.push(ip);
            }
        }
    }

    let uncached = cache.unseen(&unique_ips).await;
    let res: Result<(), String> = if uncached.is_empty() {
        Ok(())
    } else {
        let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) =
            uncached.iter().copied().partition(IpAddr::is_ipv4);
        match nft.add_proxy_ips(&v4, &v6, max_ttl).await {
            Ok(()) => {
                cache.mark_inserted(&uncached, max_ttl).await;
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                warn!("nft add_proxy_ips failed (still replying to DNS): {msg}");
                Err(msg)
            }
        }
    };

    for item in batch {
        let _ = item.done.send(res.clone());
    }
}

/// Starts RFC 1035 UDP + TCP DNS listeners (dual-stack on `[::]`) that populate nftables proxy sets before replying.
pub async fn start_dns_forwarder(
    bind_addr: SocketAddr,
    routing: Arc<RwLock<Arc<RoutingState>>>,
    nft: Arc<dyn NftDriver>,
    cache: Arc<DnsIpCache>,
) -> Result<DnsForwarderHandle, RoutingError> {
    let udp_sock = Arc::new(bind_udp_dual_stack(bind_addr).await?);
    let actual_udp_addr = udp_sock.local_addr()?;

    let tcp_bind = SocketAddr::new(actual_udp_addr.ip(), actual_udp_addr.port());
    let tcp_listener = bind_tcp_dual_stack(tcp_bind).await?;
    let actual_tcp_addr = tcp_listener.local_addr()?;

    let (shutdown_tx, mut udp_shutdown) = watch::channel(false);
    let mut tcp_shutdown = shutdown_tx.subscribe();
    let batcher = ProxyIpBatcher::spawn(
        Arc::clone(&nft),
        Arc::clone(&cache),
        shutdown_tx.subscribe(),
    );
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS));

    // UDP task
    {
        let sock = Arc::clone(&udp_sock);
        let routing = Arc::clone(&routing);
        let nft = Arc::clone(&nft);
        let cache = Arc::clone(&cache);
        let batcher = batcher.clone();
        let sem = Arc::clone(&semaphore);
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DNS_PACKET];
            loop {
                tokio::select! {
                    _ = udp_shutdown.changed() => {
                        if *udp_shutdown.borrow() {
                            break;
                        }
                    }
                    recv = sock.recv_from(&mut buf) => {
                        if let Ok((len, peer)) = recv {
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                continue;
                            };
                            let req = buf[..len].to_vec();
                            let sock_c = Arc::clone(&sock);
                            let routing_c = Arc::clone(&routing);
                            let nft_c = Arc::clone(&nft);
                            let cache_c = Arc::clone(&cache);
                            let batcher_c = batcher.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Ok(reply) = handle_dns_packet(&req, Some(peer.ip()), &routing_c, &nft_c, &cache_c, Some(&batcher_c)).await {
                                    let _ = sock_c.send_to(&reply, peer).await;
                                }
                            });
                        }
                    }
                }
            }
        });
    }

    // TCP task
    {
        let routing = Arc::clone(&routing);
        let nft = Arc::clone(&nft);
        let cache = Arc::clone(&cache);
        let batcher = batcher.clone();
        let sem = Arc::clone(&semaphore);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tcp_shutdown.changed() => {
                        if *tcp_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = tcp_listener.accept() => {
                        if let Ok((mut stream, tcp_peer)) = accepted {
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                continue;
                            };
                            let routing_c = Arc::clone(&routing);
                            let nft_c = Arc::clone(&nft);
                            let cache_c = Arc::clone(&cache);
                            let batcher_c = batcher.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let mut len_buf = [0u8; 2];
                                if tokio::time::timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut len_buf))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                let msg_len = usize::from(u16::from_be_bytes(len_buf));
                                if msg_len == 0 || msg_len > MAX_DNS_PACKET {
                                    return;
                                }
                                let mut pkt = vec![0u8; msg_len];
                                match tokio::time::timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut pkt)).await {
                                    Ok(Ok(_)) => {}
                                    _ => return,
                                }
                                if let Ok(reply) = handle_dns_packet(&pkt, Some(tcp_peer.ip()), &routing_c, &nft_c, &cache_c, Some(&batcher_c)).await {
                                    if let Ok(len16) = u16::try_from(reply.len()) {
                                        let _ = stream.write_all(&len16.to_be_bytes()).await;
                                        let _ = stream.write_all(&reply).await;
                                    }
                                }
                            });
                        }
                    }
                }
            }
        });
    }

    Ok(DnsForwarderHandle {
        udp_addr: actual_udp_addr,
        tcp_addr: actual_tcp_addr,
        shutdown_tx,
    })
}

fn domain_matches_any(qname: &str, list: &[&str]) -> bool {
    let Ok(norm) = normalize_domain(qname) else {
        return false;
    };
    list.iter().any(|&item| {
        norm == item
            || (norm.len() > item.len()
                && norm.ends_with(item)
                && norm.as_bytes()[norm.len() - item.len() - 1] == b'.')
    })
}

fn is_doh_canary_domain(qname: &str) -> bool {
    domain_matches_any(
        qname,
        &[
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com",
        ],
    )
}

fn is_public_doh_domain(qname: &str) -> bool {
    domain_matches_any(
        qname,
        &[
            "dns.google",
            "cloudflare-dns.com",
            "one.one.one.one",
            "dns.cloudflare.com",
            "dns.quad9.net",
            "doh.opendns.com",
            "dns.adguard-dns.com",
            "dns.nextdns.io",
        ],
    )
}

fn is_loopback_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        // Dual-stack `[::]:5353` delivers local IPv4 sockets as `::ffff:127.0.0.1`
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

async fn handle_dns_packet(
    req: &[u8],
    peer_ip: Option<IpAddr>,
    routing: &Arc<RwLock<Arc<RoutingState>>>,
    nft: &Arc<dyn NftDriver>,
    cache: &Arc<DnsIpCache>,
    batcher: Option<&ProxyIpBatcher>,
) -> Result<Vec<u8>, RoutingError> {
    let question = parse_dns_question(req)?;

    let routing_snap = Arc::clone(&*routing.read().await);
    let (domain_action, matched_rule) = routing_snap.classify_domain(&question.qname);
    let explicit_domain_rule = matched_rule.is_some();

    let has_custom_domain_rule = matched_rule
        .as_deref()
        .is_some_and(|r| r.starts_with("custom:"));
    let block_doh_host = routing_snap.block_client_doh_dot
        && !routing_snap.bypass_enabled
        && routing_snap.preset != RoutingPreset::DirectOnly
        && !has_custom_domain_rule
        && !peer_ip.is_some_and(is_loopback_peer)
        && is_public_doh_domain(&question.qname);

    if domain_action == RuleAction::Block || is_doh_canary_domain(&question.qname) || block_doh_host
    {
        if let Some(nx) = build_nxdomain_reply(req) {
            return Ok(nx);
        }
    }

    let reply = forward_with_fallback(
        req,
        &routing_snap.upstream_primary,
        &routing_snap.upstream_fallback,
    )
    .await?;

    if let Ok((ips, ttl)) = extract_answer_ips(&reply) {
        let matched_ips: Vec<IpAddr> = ips
            .into_iter()
            .filter(|ip| {
                routing_snap.should_proxy_resolved_ip(*ip, domain_action, explicit_domain_rule)
            })
            .collect();

        if !matched_ips.is_empty() {
            let uncached = cache.unseen(&matched_ips).await;
            if !uncached.is_empty() {
                if let Some(batch) = batcher {
                    let _ = batch.submit(uncached, ttl).await;
                } else {
                    let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) =
                        uncached.iter().copied().partition(IpAddr::is_ipv4);
                    match nft.add_proxy_ips(&v4, &v6, ttl).await {
                        Ok(()) => cache.mark_inserted(&uncached, ttl).await,
                        Err(e) => warn!("nft add element failed (still replying to DNS): {e}"),
                    }
                }
            }
        }
    }

    Ok(reply)
}

async fn forward_with_fallback(
    req: &[u8],
    primary: &str,
    fallback: &str,
) -> Result<Vec<u8>, RoutingError> {
    match forward_udp_then_tcp(req, primary).await {
        Ok(resp) => Ok(resp),
        Err(first_err) => {
            if fallback.is_empty() || fallback == primary {
                return Err(first_err);
            }
            forward_udp_then_tcp(req, fallback).await
        }
    }
}

async fn forward_udp_then_tcp(req: &[u8], upstream: &str) -> Result<Vec<u8>, RoutingError> {
    let addr: SocketAddr = upstream
        .parse()
        .map_err(|_| RoutingError::Dns(format!("invalid upstream socket '{upstream}'")))?;
    let bind_ip = if addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };

    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    sock.connect(addr).await?;
    sock.send(req).await?;

    let mut buf = vec![0u8; MAX_DNS_PACKET];
    let n = tokio::time::timeout(UPSTREAM_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| RoutingError::Dns(format!("upstream DNS '{upstream}' timeout")))??;
    buf.truncate(n);

    // Check TC (truncated) bit; fall back to TCP if set.
    if buf.len() >= 3 && (buf[2] & 0x02) != 0 {
        return forward_tcp(req, addr).await;
    }

    Ok(buf)
}

async fn forward_tcp(req: &[u8], addr: SocketAddr) -> Result<Vec<u8>, RoutingError> {
    let mut stream = tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| RoutingError::Dns("upstream TCP DNS connect timeout".into()))??;
    let len16 = u16::try_from(req.len())
        .map_err(|_| RoutingError::Dns("DNS query exceeds 64 KiB TCP limit".into()))?;
    stream.write_all(&len16.to_be_bytes()).await?;
    stream.write_all(req).await?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| RoutingError::Dns("upstream TCP DNS read timeout".into()))??;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len > 16384 {
        return Err(RoutingError::Dns("upstream TCP DNS reply too large".into()));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut resp))
        .await
        .map_err(|_| RoutingError::Dns("upstream TCP DNS body read timeout".into()))??;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft::DryRunNftDriver;

    fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = vec![
            (id >> 8) as u8,
            (id & 0xff) as u8,
            0x01,
            0x00, // RD=1
            0x00,
            0x01, // QDCOUNT=1
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    fn build_a_reply(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6] = 0;
        reply[7] = 1; // ANCOUNT=1
                      // Name pointer 0xc00c
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        reply.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        reply.extend_from_slice(&ttl.to_be_bytes());
        reply.extend_from_slice(&4u16.to_be_bytes());
        reply.extend_from_slice(&ip.octets());
        reply
    }

    #[test]
    fn rejects_dns_pointer_loop_safely() {
        let mut bad = vec![0u8; 20];
        bad[12] = 0xc0;
        bad[13] = 0x0e; // points to offset 14
        bad[14] = 0xc0;
        bad[15] = 0x0c; // points back to offset 12
        let err = read_dns_name(&bad, 12).expect_err("loop must fail");
        assert!(err.to_string().contains("loop"));
    }

    #[tokio::test]
    async fn populates_nft_before_dns_reply_and_dedups() {
        // Fake upstream UDP DNS
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                let reply = build_a_reply(&buf[..n], Ipv4Addr::new(198, 51, 100, 77), 120);
                let _ = upstream.send_to(&reply, peer).await;
            }
        });

        let mut cfg = AppConfig::default();
        cfg.tuning.upstream_dns = upstream_addr.to_string();
        cfg.tuning.upstream_dns_fallback = String::new();
        let state =
            Arc::new(RoutingState::from_config(&cfg, "youtube.com\n", "").expect("routing state"));
        let routing = Arc::new(RwLock::new(state));
        let nft_dry = Arc::new(DryRunNftDriver::new());
        let nft_dyn: Arc<dyn NftDriver> = nft_dry.clone();
        let cache = Arc::new(DnsIpCache::new());

        let fwd = start_dns_forwarder(
            "127.0.0.1:0".parse().expect("addr"),
            routing,
            nft_dyn,
            Arc::clone(&cache),
        )
        .await
        .expect("start dns");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        let query = build_query(0x1234, "www.youtube.com", 1);

        // Query 1: must populate nft proxy_v4 before returning reply
        client.send_to(&query, fwd.udp_addr).await.expect("send1");
        let mut resp = [0u8; 512];
        let (n, _) = client.recv_from(&mut resp).await.expect("recv1");
        let (ips, ttl) = extract_answer_ips(&resp[..n]).expect("parse ips");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
        assert_eq!(ttl, 120);
        let scripts_after_first = nft_dry.recorded_scripts().await;
        assert_eq!(scripts_after_first.len(), 1);
        assert!(scripts_after_first[0]
            .contains("add element inet vilyr proxy_v4 { 198.51.100.77 timeout 1800s }"));

        // Query 2: cached IP -> zero redundant nft updates
        client.send_to(&query, fwd.udp_addr).await.expect("send2");
        let _ = client.recv_from(&mut resp).await.expect("recv2");
        assert_eq!(nft_dry.recorded_scripts().await.len(), 1);

        // Clearing cache after table flush must re-trigger nft add element on next query
        cache.clear().await;
        client.send_to(&query, fwd.udp_addr).await.expect("send3");
        let _ = client.recv_from(&mut resp).await.expect("recv3");
        assert_eq!(nft_dry.recorded_scripts().await.len(), 2);

        fwd.shutdown();
    }

    #[test]
    fn bypass_ru_handles_uppercase_and_trailing_dot() {
        let mut cfg = AppConfig::default();
        cfg.routing.preset = RoutingPreset::BypassRu;
        let state = RoutingState::from_config(&cfg, "", "").expect("state");
        assert_eq!(
            state.classify_domain("YANDEX.RU."),
            (RuleAction::Direct, Some("preset:bypass_ru".into()))
        );
        assert_eq!(
            state.classify_domain("example.com"),
            (RuleAction::Proxy, Some("preset:bypass_ru_global".into()))
        );
        let ru_ip: IpAddr = "77.88.55.242".parse().expect("ip");
        assert!(!state.should_proxy_resolved_ip(ru_ip, RuleAction::Direct, true));
    }

    #[tokio::test]
    async fn dual_stack_forwarder_serves_both_ipv4_and_ipv6() {
        let up = UdpSocket::bind("127.0.0.1:0").await.expect("up");
        let up_addr = up.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..4 {
                if let Ok((len, peer)) = up.recv_from(&mut buf).await {
                    let mut rep = buf[..len].to_vec();
                    if rep.len() >= 4 {
                        rep[2] = 0x81;
                        rep[3] = 0x80;
                    }
                    let _ = up.send_to(&rep, peer).await;
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.routing.preset = RoutingPreset::DirectOnly;
        cfg.tuning.upstream_dns = up_addr.to_string();
        cfg.tuning.upstream_dns_fallback = up_addr.to_string();
        let routing = Arc::new(RwLock::new(Arc::new(
            RoutingState::from_config(&cfg, "", "").expect("state"),
        )));
        let nft = Arc::new(crate::nft::DryRunNftDriver::new());
        let cache = Arc::new(DnsIpCache::default());
        let fwd = start_dns_forwarder(
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            routing,
            nft,
            cache,
        )
        .await
        .expect("dual-stack bind");
        let port = fwd.udp_addr.port();

        let query = build_query(0x1111, "v4.example.org", 1);
        let c4 = UdpSocket::bind("127.0.0.1:0").await.expect("c4");
        c4.send_to(&query, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .expect("send4");
        let mut buf = [0u8; 512];
        let (n4, _) = c4.recv_from(&mut buf).await.expect("recv4");
        assert!(n4 >= 12);

        if let Ok(c6) = UdpSocket::bind("[::1]:0").await {
            if fwd.udp_addr.is_ipv6() {
                c6.send_to(&query, SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
                    .await
                    .expect("send6");
                let (n6, _) = c6.recv_from(&mut buf).await.expect("recv6");
                assert!(n6 >= 12);
            }
        }
        fwd.shutdown();
    }

    #[tokio::test]
    async fn returns_nxdomain_for_doh_and_icloud_canary_domains() {
        let mut cfg = AppConfig::default();
        cfg.tuning.upstream_dns = "127.0.0.1:9".into();
        cfg.tuning.upstream_dns_fallback = String::new();
        let routing = Arc::new(RwLock::new(Arc::new(
            RoutingState::from_config(&cfg, "", "").expect("state"),
        )));
        let nft: Arc<dyn NftDriver> = Arc::new(DryRunNftDriver::new());
        let cache = Arc::new(DnsIpCache::new());

        for domain in [
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com",
        ] {
            let query = build_query(0x4242, domain, 1);
            let reply = handle_dns_packet(&query, None, &routing, &nft, &cache, None)
                .await
                .expect("nxdomain reply");
            assert!(reply.len() >= 12);
            assert_eq!(reply[3] & 0x0f, 3, "expected NXDOMAIN for {domain}");
        }
    }

    #[tokio::test]
    async fn blocks_doh_domains_for_lan_only_and_allows_ipv4_mapped_loopback() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                let reply = build_a_reply(&buf[..n], Ipv4Addr::new(8, 8, 8, 8), 300);
                let _ = upstream.send_to(&reply, peer).await;
            }
        });

        let mut cfg = AppConfig::default();
        cfg.tuning.upstream_dns = upstream_addr.to_string();
        cfg.tuning.upstream_dns_fallback = String::new();
        cfg.tuning.block_client_doh_dot = true;
        let routing = Arc::new(RwLock::new(Arc::new(
            RoutingState::from_config(&cfg, "", "").expect("state"),
        )));
        let nft: Arc<dyn NftDriver> = Arc::new(DryRunNftDriver::new());
        let cache = Arc::new(DnsIpCache::new());

        let lan_peer: IpAddr = "192.168.31.100".parse().expect("lan ip");
        for host in ["dns.google", "one.one.one.one"] {
            let q = build_query(0x5151, host, 1);
            let lan_reply = handle_dns_packet(&q, Some(lan_peer), &routing, &nft, &cache, None)
                .await
                .expect("lan reply");
            assert_eq!(
                lan_reply[3] & 0x0f,
                3,
                "LAN DoH hostname {host} must get NXDOMAIN"
            );
        }

        let q = build_query(0x5151, "dns.google", 1);
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().expect("mapped loopback");
        let router_reply =
            handle_dns_packet(&q, Some(mapped_loopback), &routing, &nft, &cache, None)
                .await
                .expect("router loopback reply");
        assert_eq!(
            router_reply[3] & 0x0f,
            0,
            "Router IPv4-mapped loopback must NOT be NXDOMAINed"
        );

        // Respect bypass_enabled
        let mut bypass_cfg = cfg.clone();
        bypass_cfg.bypass_enabled = true;
        *routing.write().await =
            Arc::new(RoutingState::from_config(&bypass_cfg, "", "").expect("bypass state"));
        let bypass_reply = handle_dns_packet(&q, Some(lan_peer), &routing, &nft, &cache, None)
            .await
            .expect("bypass reply");
        assert_eq!(bypass_reply[3] & 0x0f, 0, "Bypass must allow DoH lookups");

        // Respect DirectOnly preset
        let mut direct_cfg = cfg.clone();
        direct_cfg.routing.preset = RoutingPreset::DirectOnly;
        *routing.write().await =
            Arc::new(RoutingState::from_config(&direct_cfg, "", "").expect("direct_only state"));
        let direct_reply = handle_dns_packet(&q, Some(lan_peer), &routing, &nft, &cache, None)
            .await
            .expect("direct_only reply");
        assert_eq!(
            direct_reply[3] & 0x0f,
            0,
            "DirectOnly must allow DoH lookups"
        );

        // Respect explicit custom domain rule overriding a DoH hostname
        let mut custom_cfg = cfg;
        custom_cfg
            .routing
            .custom_rules
            .push(vilyr_core::CustomRule {
                id: "doh_allow".into(),
                kind: RuleKind::DomainExact,
                pattern: "dns.nextdns.io".into(),
                action: RuleAction::Direct,
                comment: None,
            });
        *routing.write().await =
            Arc::new(RoutingState::from_config(&custom_cfg, "", "").expect("custom state"));
        let q_nextdns = build_query(0x5152, "dns.nextdns.io", 1);
        let custom_reply =
            handle_dns_packet(&q_nextdns, Some(lan_peer), &routing, &nft, &cache, None)
                .await
                .expect("custom reply");
        assert_eq!(
            custom_reply[3] & 0x0f,
            0,
            "Explicit custom domain rule must bypass DoH NXDOMAIN block"
        );
    }

    struct DelayedCountingNftDriver {
        calls: std::sync::atomic::AtomicUsize,
        inserted: Mutex<Vec<IpAddr>>,
    }

    impl crate::nft::NftDriver for DelayedCountingNftDriver {
        fn check_syntax<'a>(&'a self, _script: &'a str) -> crate::nft::NftFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn apply_script<'a>(&'a self, _script: &'a str) -> crate::nft::NftFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn add_proxy_ips<'a>(
            &'a self,
            v4: &'a [IpAddr],
            v6: &'a [IpAddr],
            _ttl_secs: u32,
        ) -> crate::nft::NftFuture<'a, ()> {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(15)).await;
                let mut ins = self.inserted.lock().await;
                ins.extend_from_slice(v4);
                ins.extend_from_slice(v6);
                Ok(())
            })
        }

        fn configure_tproxy_policy_routing<'a>(
            &'a self,
            _enable: bool,
        ) -> crate::nft::NftFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn teardown<'a>(&'a self) -> crate::nft::NftFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn coalesces_concurrent_dns_ip_updates() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut idx = 0u8;
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                idx = idx.wrapping_add(1);
                let reply = build_a_reply(&buf[..n], Ipv4Addr::new(198, 51, 100, 10 + idx), 120);
                let _ = upstream.send_to(&reply, peer).await;
            }
        });

        let mut cfg = AppConfig::default();
        cfg.tuning.upstream_dns = upstream_addr.to_string();
        cfg.tuning.upstream_dns_fallback = String::new();
        let routing = Arc::new(RwLock::new(Arc::new(
            RoutingState::from_config(&cfg, "youtube.com\n", "").expect("state"),
        )));
        let nft_counting = Arc::new(DelayedCountingNftDriver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            inserted: Mutex::new(Vec::new()),
        });
        let nft_dyn: Arc<dyn NftDriver> = nft_counting.clone();
        let cache = Arc::new(DnsIpCache::new());

        let fwd = start_dns_forwarder(
            "127.0.0.1:0".parse().expect("addr"),
            routing,
            nft_dyn,
            cache,
        )
        .await
        .expect("start dns");

        let mut handles = Vec::new();
        for i in 0..20u16 {
            let addr = fwd.udp_addr;
            handles.push(tokio::spawn(async move {
                let c = UdpSocket::bind("127.0.0.1:0").await.expect("client");
                let q = build_query(0x2000 + i, &format!("s{i}.youtube.com"), 1);
                c.send_to(&q, addr).await.expect("send");
                let mut resp = [0u8; 512];
                let (n, _) = c.recv_from(&mut resp).await.expect("recv");
                assert!(n >= 12);
                assert_eq!(resp[3] & 0x0f, 0);
            }));
        }
        for h in handles {
            h.await.expect("join client");
        }

        let total_calls = nft_counting.calls.load(std::sync::atomic::Ordering::SeqCst);
        let inserted_count = nft_counting.inserted.lock().await.len();
        assert_eq!(inserted_count, 20);
        assert!(
            total_calls <= 4,
            "expected coalesced batches (<= 4 calls), got {total_calls}"
        );
        fwd.shutdown();
    }
}
