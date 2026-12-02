use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Instant;

pub const MAX_TELEMETRY_SAMPLES: usize = 450;

/// Live router / host hardware and daemon resource telemetry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemTelemetry {
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    pub mem_free_kib: u64,
    pub vilyrd_rss_kib: u64,
    pub core_rss_kib: u64,
    pub conntrack_count: u64,
    pub conntrack_max: u64,
    pub tcp_inuse: u64,
    pub soc_temp_mc: Option<i64>,
    pub flash_free_kib: u64,
    pub flash_total_kib: u64,
    pub loadavg_1m: String,
    pub uptime_secs: u64,
    #[serde(default)]
    pub swap_total_kib: u64,
    #[serde(default)]
    pub swap_used_kib: u64,
    #[serde(default)]
    pub slab_kib: u64,
    #[serde(default)]
    pub cpu_usage_pct: f32,
    #[serde(default)]
    pub cpu_softirq_pct: f32,
    #[serde(default)]
    pub loadavg_5m: String,
    #[serde(default)]
    pub loadavg_15m: String,
    #[serde(default)]
    pub wan_iface: Option<String>,
    #[serde(default)]
    pub wan_rx_kbps: u64,
    #[serde(default)]
    pub wan_tx_kbps: u64,
    #[serde(default)]
    pub wan_rx_pps: u64,
    #[serde(default)]
    pub wan_tx_pps: u64,
    #[serde(default)]
    pub sockets_used: u64,
    #[serde(default)]
    pub tcp_time_wait: u64,
    #[serde(default)]
    pub tcp_orphan: u64,
    #[serde(default)]
    pub udp_inuse: u64,
    #[serde(default)]
    pub vilyrd_fds: u64,
    #[serde(default)]
    pub core_fds: u64,
}

/// Aggregated telemetry metrics over a time window (`1m`, `5m`, `15m`, `all_avg`, or `peak`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TelemetryWindowStats {
    pub cpu_usage_pct: f32,
    pub cpu_softirq_pct: f32,
    pub mem_available_kib: u64,
    pub mem_used_kib: u64,
    pub vilyrd_rss_kib: u64,
    pub core_rss_kib: u64,
    pub swap_used_kib: u64,
    pub conntrack_count: u64,
    pub sockets_used: u64,
    pub core_fds: u64,
    pub vilyrd_fds: u64,
    pub wan_rx_kbps: u64,
    pub wan_tx_kbps: u64,
    pub wan_rx_pps: u64,
    pub wan_tx_pps: u64,
    pub soc_temp_mc: Option<i64>,
}

/// Compact telemetry sample point for Material 3 Expressive sparkline charts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TelemetryPoint {
    pub cpu_pct: f32,
    pub softirq_pct: f32,
    pub mem_used_pct: u8,
    pub wan_rx_kbps: u64,
    pub wan_tx_kbps: u64,
    pub conntrack: u64,
}

/// Multi-window telemetry summary exposed by `/api/v1/diagnostics/telemetry/summary`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub live: SystemTelemetry,
    pub sample_count: u64,
    pub m1: TelemetryWindowStats,
    pub m5: TelemetryWindowStats,
    pub m15: TelemetryWindowStats,
    pub all_avg: TelemetryWindowStats,
    pub peak: TelemetryWindowStats,
    #[serde(default)]
    pub series_1m: Vec<TelemetryPoint>,
    #[serde(default)]
    pub series_15m: Vec<TelemetryPoint>,
}

#[derive(Debug, Clone, Copy)]
struct TelemetrySample {
    cpu_usage_pct: f32,
    cpu_softirq_pct: f32,
    mem_available_kib: u64,
    mem_used_kib: u64,
    vilyrd_rss_kib: u64,
    core_rss_kib: u64,
    swap_used_kib: u64,
    conntrack_count: u64,
    sockets_used: u64,
    core_fds: u64,
    vilyrd_fds: u64,
    wan_rx_kbps: u64,
    wan_tx_kbps: u64,
    wan_rx_pps: u64,
    wan_tx_pps: u64,
    soc_temp_mc: Option<i64>,
}

impl TelemetrySample {
    fn from_live(t: &SystemTelemetry) -> Self {
        Self {
            cpu_usage_pct: t.cpu_usage_pct,
            cpu_softirq_pct: t.cpu_softirq_pct,
            mem_available_kib: t.mem_available_kib,
            mem_used_kib: t.mem_total_kib.saturating_sub(t.mem_available_kib),
            vilyrd_rss_kib: t.vilyrd_rss_kib,
            core_rss_kib: t.core_rss_kib,
            swap_used_kib: t.swap_used_kib,
            conntrack_count: t.conntrack_count,
            sockets_used: t.sockets_used,
            core_fds: t.core_fds,
            vilyrd_fds: t.vilyrd_fds,
            wan_rx_kbps: t.wan_rx_kbps,
            wan_tx_kbps: t.wan_tx_kbps,
            wan_rx_pps: t.wan_rx_pps,
            wan_tx_pps: t.wan_tx_pps,
            soc_temp_mc: t.soc_temp_mc,
        }
    }

    fn into_window_stats(self) -> TelemetryWindowStats {
        TelemetryWindowStats {
            cpu_usage_pct: self.cpu_usage_pct,
            cpu_softirq_pct: self.cpu_softirq_pct,
            mem_available_kib: self.mem_available_kib,
            mem_used_kib: self.mem_used_kib,
            vilyrd_rss_kib: self.vilyrd_rss_kib,
            core_rss_kib: self.core_rss_kib,
            swap_used_kib: self.swap_used_kib,
            conntrack_count: self.conntrack_count,
            sockets_used: self.sockets_used,
            core_fds: self.core_fds,
            vilyrd_fds: self.vilyrd_fds,
            wan_rx_kbps: self.wan_rx_kbps,
            wan_tx_kbps: self.wan_tx_kbps,
            wan_rx_pps: self.wan_rx_pps,
            wan_tx_pps: self.wan_tx_pps,
            soc_temp_mc: self.soc_temp_mc,
        }
    }
}

#[derive(Debug, Default)]
struct RunningAccumulator {
    count: u64,
    cpu_sum: f64,
    softirq_sum: f64,
    mem_avail_sum: u128,
    mem_used_sum: u128,
    vilyrd_rss_sum: u128,
    core_rss_sum: u128,
    swap_used_sum: u128,
    conntrack_sum: u128,
    sockets_sum: u128,
    core_fds_sum: u128,
    vilyrd_fds_sum: u128,
    rx_kbps_sum: u128,
    tx_kbps_sum: u128,
    rx_pps_sum: u128,
    tx_pps_sum: u128,
    temp_sum: i128,
    temp_count: u64,
}

impl RunningAccumulator {
    fn push(&mut self, s: TelemetrySample) {
        self.count += 1;
        self.cpu_sum += f64::from(s.cpu_usage_pct);
        self.softirq_sum += f64::from(s.cpu_softirq_pct);
        self.mem_avail_sum += u128::from(s.mem_available_kib);
        self.mem_used_sum += u128::from(s.mem_used_kib);
        self.vilyrd_rss_sum += u128::from(s.vilyrd_rss_kib);
        self.core_rss_sum += u128::from(s.core_rss_kib);
        self.swap_used_sum += u128::from(s.swap_used_kib);
        self.conntrack_sum += u128::from(s.conntrack_count);
        self.sockets_sum += u128::from(s.sockets_used);
        self.core_fds_sum += u128::from(s.core_fds);
        self.vilyrd_fds_sum += u128::from(s.vilyrd_fds);
        self.rx_kbps_sum += u128::from(s.wan_rx_kbps);
        self.tx_kbps_sum += u128::from(s.wan_tx_kbps);
        self.rx_pps_sum += u128::from(s.wan_rx_pps);
        self.tx_pps_sum += u128::from(s.wan_tx_pps);
        if let Some(t) = s.soc_temp_mc {
            self.temp_sum += i128::from(t);
            self.temp_count += 1;
        }
    }

    fn avg(&self) -> TelemetryWindowStats {
        if self.count == 0 {
            return TelemetryWindowStats::default();
        }
        let n = u128::from(self.count);
        TelemetryWindowStats {
            cpu_usage_pct: ((self.cpu_sum / self.count as f64) * 10.0).round() as f32 / 10.0,
            cpu_softirq_pct: ((self.softirq_sum / self.count as f64) * 10.0).round() as f32 / 10.0,
            mem_available_kib: (self.mem_avail_sum / n) as u64,
            mem_used_kib: (self.mem_used_sum / n) as u64,
            vilyrd_rss_kib: (self.vilyrd_rss_sum / n) as u64,
            core_rss_kib: (self.core_rss_sum / n) as u64,
            swap_used_kib: (self.swap_used_sum / n) as u64,
            conntrack_count: (self.conntrack_sum / n) as u64,
            sockets_used: (self.sockets_sum / n) as u64,
            core_fds: (self.core_fds_sum / n) as u64,
            vilyrd_fds: (self.vilyrd_fds_sum / n) as u64,
            wan_rx_kbps: (self.rx_kbps_sum / n) as u64,
            wan_tx_kbps: (self.tx_kbps_sum / n) as u64,
            wan_rx_pps: (self.rx_pps_sum / n) as u64,
            wan_tx_pps: (self.tx_pps_sum / n) as u64,
            soc_temp_mc: if self.temp_count > 0 {
                Some((self.temp_sum / i128::from(self.temp_count)) as i64)
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CpuCounters {
    total: u64,
    idle: u64,
    softirq: u64,
}

#[derive(Debug, Clone)]
struct NetCounters {
    iface: String,
    at: Instant,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_pkts: u64,
    tx_pkts: u64,
}

/// Bounded in-memory telemetry ring buffer tracking 1m/5m/15m/all-avg/peak history without flash writes.
#[derive(Debug, Default)]
pub struct TelemetryHistory {
    samples: VecDeque<TelemetrySample>,
    all_acc: RunningAccumulator,
    peak: Option<TelemetryWindowStats>,
    latest: Option<(Instant, SystemTelemetry)>,
    prev_cpu: Option<CpuCounters>,
    prev_net: Option<NetCounters>,
}

impl TelemetryHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Samples current host/router counters, computes delta CPU/WAN rates, and records into history.
    pub fn record(&mut self, core_pid: Option<u32>, state_dir: &Path) -> SystemTelemetry {
        let now = Instant::now();
        let mut tel = collect_telemetry(core_pid, state_dir);

        if let Some(cur_cpu) = read_cpu_counters() {
            if let Some(prev) = self.prev_cpu {
                let (busy, softirq) = compute_cpu_deltas(prev, cur_cpu);
                tel.cpu_usage_pct = busy;
                tel.cpu_softirq_pct = softirq;
            }
            self.prev_cpu = Some(cur_cpu);
        }

        if let Some(iface) = tel.wan_iface.as_deref() {
            if let Some(cur_net) = read_net_counters(iface, now) {
                if let Some(prev) = &self.prev_net {
                    if prev.iface == cur_net.iface {
                        let elapsed_ms =
                            cur_net.at.saturating_duration_since(prev.at).as_millis() as u64;
                        if elapsed_ms >= 100 {
                            let drx_b = cur_net.rx_bytes.saturating_sub(prev.rx_bytes);
                            let dtx_b = cur_net.tx_bytes.saturating_sub(prev.tx_bytes);
                            let drx_p = cur_net.rx_pkts.saturating_sub(prev.rx_pkts);
                            let dtx_p = cur_net.tx_pkts.saturating_sub(prev.tx_pkts);
                            tel.wan_rx_kbps = drx_b.saturating_mul(8) / elapsed_ms;
                            tel.wan_tx_kbps = dtx_b.saturating_mul(8) / elapsed_ms;
                            tel.wan_rx_pps = drx_p.saturating_mul(1000) / elapsed_ms;
                            tel.wan_tx_pps = dtx_p.saturating_mul(1000) / elapsed_ms;
                        }
                    }
                }
                self.prev_net = Some(cur_net);
            }
        }

        self.push_sample(TelemetrySample::from_live(&tel));
        self.latest = Some((now, tel.clone()));
        tel
    }

    /// Returns the latest cached telemetry if fresh (< 1.5s), otherwise samples now.
    pub fn latest_or_record(&mut self, core_pid: Option<u32>, state_dir: &Path) -> SystemTelemetry {
        if let Some((at, tel)) = &self.latest {
            if at.elapsed() < std::time::Duration::from_millis(1500) {
                return tel.clone();
            }
        }
        self.record(core_pid, state_dir)
    }

    /// Builds `TelemetrySummary` across `Live`, `1m`, `5m`, `15m`, `All Avg`, and `Peak`.
    pub fn summary(&mut self, core_pid: Option<u32>, state_dir: &Path) -> TelemetrySummary {
        let live = self.latest_or_record(core_pid, state_dir);
        self.summary_from_live(live)
    }

    /// Builds `TelemetrySummary` using a pre-collected `live` snapshot.
    pub fn summary_from_live(&self, live: SystemTelemetry) -> TelemetrySummary {
        let mem_total = live.mem_total_kib;
        let fallback_sample = TelemetrySample::from_live(&live);
        let tail_start = self.samples.len().saturating_sub(30);
        let series_1m = if self.samples.is_empty() {
            vec![sample_to_point(&[fallback_sample], mem_total)]
        } else {
            self.samples
                .iter()
                .skip(tail_start)
                .map(|s| sample_to_point(&[*s], mem_total))
                .collect()
        };
        let series_15m = downsample_points(&self.samples, fallback_sample, mem_total, 45);

        TelemetrySummary {
            m1: avg_tail(&self.samples, 30),
            m5: avg_tail(&self.samples, 150),
            m15: avg_tail(&self.samples, MAX_TELEMETRY_SAMPLES),
            all_avg: self.all_acc.avg(),
            peak: self
                .peak
                .clone()
                .unwrap_or_else(|| fallback_sample.into_window_stats()),
            sample_count: self.all_acc.count,
            series_1m,
            series_15m,
            live,
        }
    }

    fn push_sample(&mut self, s: TelemetrySample) {
        if self.samples.len() >= MAX_TELEMETRY_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(s);
        self.all_acc.push(s);
        let peak = match &mut self.peak {
            Some(p) => {
                p.cpu_usage_pct = p.cpu_usage_pct.max(s.cpu_usage_pct);
                p.cpu_softirq_pct = p.cpu_softirq_pct.max(s.cpu_softirq_pct);
                // Minimum available RAM represents peak memory pressure
                p.mem_available_kib = p.mem_available_kib.min(s.mem_available_kib);
                p.mem_used_kib = p.mem_used_kib.max(s.mem_used_kib);
                p.vilyrd_rss_kib = p.vilyrd_rss_kib.max(s.vilyrd_rss_kib);
                p.core_rss_kib = p.core_rss_kib.max(s.core_rss_kib);
                p.swap_used_kib = p.swap_used_kib.max(s.swap_used_kib);
                p.conntrack_count = p.conntrack_count.max(s.conntrack_count);
                p.sockets_used = p.sockets_used.max(s.sockets_used);
                p.core_fds = p.core_fds.max(s.core_fds);
                p.vilyrd_fds = p.vilyrd_fds.max(s.vilyrd_fds);
                p.wan_rx_kbps = p.wan_rx_kbps.max(s.wan_rx_kbps);
                p.wan_tx_kbps = p.wan_tx_kbps.max(s.wan_tx_kbps);
                p.wan_rx_pps = p.wan_rx_pps.max(s.wan_rx_pps);
                p.wan_tx_pps = p.wan_tx_pps.max(s.wan_tx_pps);
                p.soc_temp_mc = match (p.soc_temp_mc, s.soc_temp_mc) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (None, b) => b,
                    (a, None) => a,
                };
                return;
            }
            None => s.into_window_stats(),
        };
        self.peak = Some(peak);
    }
}

fn avg_tail(samples: &VecDeque<TelemetrySample>, max_count: usize) -> TelemetryWindowStats {
    let take = samples.len().min(max_count);
    if take == 0 {
        return TelemetryWindowStats::default();
    }
    let skip = samples.len() - take;
    let mut acc = RunningAccumulator::default();
    for s in samples.iter().skip(skip) {
        acc.push(*s);
    }
    acc.avg()
}

/// Discovers active/known LAN devices from `/tmp/dhcp.leases` and `/proc/net/arp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub online: bool,
}

/// Collects lightweight OS telemetry from `/proc`, `/sys`, and `statvfs`.
pub fn collect_telemetry(core_pid: Option<u32>, state_dir: &Path) -> SystemTelemetry {
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_total_kib = parse_proc_kib(&meminfo, "MemTotal:");
    let mem_available_kib = parse_proc_kib(&meminfo, "MemAvailable:");
    let mem_free_kib = parse_proc_kib(&meminfo, "MemFree:");
    let swap_total_kib = parse_proc_kib(&meminfo, "SwapTotal:");
    let swap_free_kib = parse_proc_kib(&meminfo, "SwapFree:");
    let swap_used_kib = swap_total_kib.saturating_sub(swap_free_kib);
    let slab_kib = parse_proc_kib(&meminfo, "Slab:");

    let self_status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let vilyrd_rss_kib = parse_proc_kib(&self_status, "VmRSS:");
    let vilyrd_fds = count_dir_entries(Path::new("/proc/self/fd"));

    let core_rss_kib = core_pid
        .and_then(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok())
        .map(|s| parse_proc_kib(&s, "VmRSS:"))
        .unwrap_or(0);
    let core_fds = core_pid
        .map(|pid| count_dir_entries(Path::new(&format!("/proc/{pid}/fd"))))
        .unwrap_or(0);

    let conntrack_count = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let conntrack_max = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let sockstat = fs::read_to_string("/proc/net/sockstat").unwrap_or_default();
    let sockstat6 = fs::read_to_string("/proc/net/sockstat6").unwrap_or_default();
    let sock_vals = parse_sockstat(&sockstat, &sockstat6);

    let soc_temp_mc = read_soc_temp_mc();
    let (flash_free_kib, flash_total_kib) = read_statvfs_kib(state_dir);

    let loadavg_raw = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut load_parts = loadavg_raw.split_whitespace();
    let loadavg_1m = load_parts.next().unwrap_or("0.00").to_string();
    let loadavg_5m = load_parts.next().unwrap_or("0.00").to_string();
    let loadavg_15m = load_parts.next().unwrap_or("0.00").to_string();

    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|v| v as u64)
        .unwrap_or(0);

    let route_txt = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let net_dev_txt = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let wan_iface = detect_wan_iface(&route_txt, &net_dev_txt);

    SystemTelemetry {
        mem_total_kib,
        mem_available_kib,
        mem_free_kib,
        vilyrd_rss_kib,
        core_rss_kib,
        conntrack_count,
        conntrack_max,
        tcp_inuse: sock_vals.tcp_inuse,
        soc_temp_mc,
        flash_free_kib,
        flash_total_kib,
        loadavg_1m,
        uptime_secs,
        swap_total_kib,
        swap_used_kib,
        slab_kib,
        cpu_usage_pct: 0.0,
        cpu_softirq_pct: 0.0,
        loadavg_5m,
        loadavg_15m,
        wan_iface,
        wan_rx_kbps: 0,
        wan_tx_kbps: 0,
        wan_rx_pps: 0,
        wan_tx_pps: 0,
        sockets_used: sock_vals.sockets_used,
        tcp_time_wait: sock_vals.tcp_time_wait,
        tcp_orphan: sock_vals.tcp_orphan,
        udp_inuse: sock_vals.udp_inuse,
        vilyrd_fds,
        core_fds,
    }
}

/// Discovers active/known LAN devices from DHCP lease files (OpenWrt & Entware) and `/proc/net/arp`.
pub fn discover_lan_devices() -> Vec<LanDevice> {
    let mut by_mac: HashMap<String, LanDevice> = HashMap::new();

    for lease_path in [
        "/tmp/dhcp.leases",
        "/opt/var/lib/misc/dnsmasq.leases",
        "/var/lib/misc/dnsmasq.leases",
    ] {
        if let Ok(leases) = fs::read_to_string(lease_path) {
            for line in leases.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let mac = parts[1].to_ascii_lowercase();
                    let ip = parts[2].to_string();
                    let host = if parts[3] == "*" {
                        None
                    } else {
                        Some(parts[3].to_string())
                    };
                    by_mac.insert(
                        mac.clone(),
                        LanDevice {
                            mac,
                            ip,
                            hostname: host,
                            online: false,
                        },
                    );
                }
            }
        }
    }

    if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let ip = parts[0].to_string();
                let flags = parts[2];
                let mac = parts[3].to_ascii_lowercase();
                if mac == "00:00:00:00:00:00" || mac.is_empty() {
                    continue;
                }
                let online = flags != "0x0";
                by_mac
                    .entry(mac.clone())
                    .and_modify(|d| {
                        if d.ip.is_empty() {
                            d.ip = ip.clone();
                        }
                        d.online = d.online || online;
                    })
                    .or_insert(LanDevice {
                        mac,
                        ip,
                        hostname: None,
                        online,
                    });
            }
        }
    }

    let mut list: Vec<LanDevice> = by_mac.into_values().collect();
    list.sort_by(|a, b| a.ip.cmp(&b.ip));
    list
}

fn parse_proc_kib(content: &str, key: &str) -> u64 {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(val) = num.parse::<u64>() {
                    return val;
                }
            }
        }
    }
    0
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SockStatCounters {
    sockets_used: u64,
    tcp_inuse: u64,
    tcp_orphan: u64,
    tcp_time_wait: u64,
    udp_inuse: u64,
}

fn parse_sockstat(sockstat: &str, sockstat6: &str) -> SockStatCounters {
    let mut out = SockStatCounters::default();
    for line in sockstat.lines().chain(sockstat6.lines()) {
        if let Some(rest) = line.strip_prefix("sockets:") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for pair in tokens.chunks_exact(2) {
                if pair[0] == "used" {
                    out.sockets_used = pair[1].parse::<u64>().unwrap_or(out.sockets_used);
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("TCP:")
            .or_else(|| line.strip_prefix("TCP6:"))
        {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for pair in tokens.chunks_exact(2) {
                let val = pair[1].parse::<u64>().unwrap_or(0);
                match pair[0] {
                    "inuse" => out.tcp_inuse = out.tcp_inuse.saturating_add(val),
                    "orphan" => out.tcp_orphan = out.tcp_orphan.saturating_add(val),
                    "tw" => out.tcp_time_wait = out.tcp_time_wait.saturating_add(val),
                    _ => {}
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("UDP:")
            .or_else(|| line.strip_prefix("UDP6:"))
        {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for pair in tokens.chunks_exact(2) {
                if pair[0] == "inuse" {
                    out.udp_inuse = out
                        .udp_inuse
                        .saturating_add(pair[1].parse::<u64>().unwrap_or(0));
                }
            }
        }
    }
    out
}

fn count_dir_entries(path: &Path) -> u64 {
    fs::read_dir(path).map(|rd| rd.count() as u64).unwrap_or(0)
}

fn read_cpu_counters() -> Option<CpuCounters> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    parse_cpu_counters(&raw)
}

fn parse_cpu_counters(stat_txt: &str) -> Option<CpuCounters> {
    let line = stat_txt.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if nums.len() < 7 {
        return None;
    }
    let total: u64 = nums.iter().copied().sum();
    let idle = nums[3].saturating_add(nums[4]);
    let softirq = nums[6];
    Some(CpuCounters {
        total,
        idle,
        softirq,
    })
}

fn compute_cpu_deltas(prev: CpuCounters, cur: CpuCounters) -> (f32, f32) {
    let dt = cur.total.saturating_sub(prev.total);
    if dt == 0 {
        return (0.0, 0.0);
    }
    let d_idle = cur.idle.saturating_sub(prev.idle);
    let d_soft = cur.softirq.saturating_sub(prev.softirq);
    let busy_pct = (((dt.saturating_sub(d_idle)) as f64 / dt as f64) * 100.0).clamp(0.0, 100.0);
    let soft_pct = ((d_soft as f64 / dt as f64) * 100.0).clamp(0.0, 100.0);
    (
        (busy_pct * 10.0).round() as f32 / 10.0,
        (soft_pct * 10.0).round() as f32 / 10.0,
    )
}

fn detect_wan_iface(route_txt: &str, net_dev_txt: &str) -> Option<String> {
    for line in route_txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 && cols[1] == "00000000" && cols[7] == "00000000" && cols[0] != "lo" {
            return Some(cols[0].to_string());
        }
    }
    for line in net_dev_txt.lines().skip(2) {
        if let Some((iface, _)) = line.split_once(':') {
            let name = iface.trim();
            if name == "pppoe-wan" {
                return Some(name.to_string());
            }
        }
    }
    for line in net_dev_txt.lines().skip(2) {
        if let Some((iface, rest)) = line.split_once(':') {
            let name = iface.trim();
            if name == "lo" || name.starts_with("br-") || name.starts_with("ifb") {
                continue;
            }
            let rx_bytes: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if rx_bytes > 0 {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn read_net_counters(iface: &str, at: Instant) -> Option<NetCounters> {
    let raw = fs::read_to_string("/proc/net/dev").ok()?;
    parse_net_counters(&raw, iface, at)
}

fn parse_net_counters(net_dev_txt: &str, iface: &str, at: Instant) -> Option<NetCounters> {
    for line in net_dev_txt.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != iface {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() < 10 {
            return None;
        }
        return Some(NetCounters {
            iface: iface.to_string(),
            at,
            rx_bytes: cols[0],
            rx_pkts: cols[1],
            tx_bytes: cols[8],
            tx_pkts: cols[9],
        });
    }
    None
}

fn read_soc_temp_mc() -> Option<i64> {
    for idx in 0..4 {
        let path = format!("/sys/class/thermal/thermal_zone{idx}/temp");
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(val) = raw.trim().parse::<i64>() {
                return Some(val);
            }
        }
    }
    None
}

fn read_statvfs_kib(path: &Path) -> (u64, u64) {
    let target = if path.exists() { path } else { Path::new("/") };
    let Ok(cpath) = CString::new(target.as_os_str().as_bytes()) else {
        return (0, 0);
    };
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return (0, 0);
    }
    let stat = unsafe { stat.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let total_kib = ((stat.f_blocks as u64).saturating_mul(frsize)) / 1024;
    #[allow(clippy::unnecessary_cast)]
    let avail_kib = ((stat.f_bavail as u64).saturating_mul(frsize)) / 1024;
    (avail_kib, total_kib)
}

fn sample_to_point(bucket: &[TelemetrySample], mem_total_kib: u64) -> TelemetryPoint {
    let n = bucket.len().max(1) as u64;
    let nf = bucket.len().max(1) as f32;
    let total = mem_total_kib.max(1);
    let mut cpu = 0.0f32;
    let mut soft = 0.0f32;
    let mut mem_used = 0u64;
    let mut rx = 0u64;
    let mut tx = 0u64;
    let mut ct = 0u64;
    for s in bucket {
        cpu += s.cpu_usage_pct;
        soft += s.cpu_softirq_pct;
        mem_used = mem_used.saturating_add(s.mem_used_kib);
        rx = rx.saturating_add(s.wan_rx_kbps);
        tx = tx.saturating_add(s.wan_tx_kbps);
        ct = ct.saturating_add(s.conntrack_count);
    }
    let avg_mem = mem_used / n;
    let mem_used_pct = ((avg_mem.saturating_mul(100)) / total).min(100) as u8;
    TelemetryPoint {
        cpu_pct: cpu / nf,
        softirq_pct: soft / nf,
        mem_used_pct,
        wan_rx_kbps: rx / n,
        wan_tx_kbps: tx / n,
        conntrack: ct / n,
    }
}

fn downsample_points(
    samples: &VecDeque<TelemetrySample>,
    fallback: TelemetrySample,
    mem_total_kib: u64,
    max_points: usize,
) -> Vec<TelemetryPoint> {
    let len = samples.len();
    if len == 0 {
        return vec![sample_to_point(&[fallback], mem_total_kib)];
    }
    if len <= max_points || max_points == 0 {
        return samples
            .iter()
            .map(|s| sample_to_point(&[*s], mem_total_kib))
            .collect();
    }
    let flat: Vec<TelemetrySample> = samples.iter().copied().collect();
    (0..max_points)
        .filter_map(|i| {
            let start = (i * len) / max_points;
            let end = ((i + 1) * len) / max_points;
            if start < end {
                Some(sample_to_point(&flat[start..end], mem_total_kib))
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_telemetry_on_linux_host() {
        let tel = collect_telemetry(None, Path::new("/tmp"));
        assert!(tel.mem_total_kib > 0);
        assert!(tel.flash_total_kib > 0);
        assert!(!tel.loadavg_5m.is_empty());

        let sock = parse_sockstat(
            "sockets: used 176\nTCP: inuse 18 orphan 1 tw 33 alloc 90 mem 0\nUDP: inuse 9 mem 298\n",
            "TCP6: inuse 72\nUDP6: inuse 4\n",
        );
        assert_eq!(sock.sockets_used, 176);
        assert_eq!(sock.tcp_inuse, 90);
        assert_eq!(sock.tcp_orphan, 1);
        assert_eq!(sock.tcp_time_wait, 33);
        assert_eq!(sock.udp_inuse, 13);
    }

    #[test]
    fn computes_cpu_deltas_wan_iface_and_window_peaks() {
        let c1 = parse_cpu_counters("cpu  100 0 100 700 0 0 100 0 0 0\n").expect("c1");
        let c2 = parse_cpu_counters("cpu  150 0 200 1400 0 0 250 0 0 0\n").expect("c2");
        let (busy, soft) = compute_cpu_deltas(c1, c2);
        assert!((busy - 30.0).abs() < 0.2, "busy={busy}");
        assert!((soft - 15.0).abs() < 0.2, "soft={soft}");

        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     pppoe-wan\t00000000\t01BEBF3\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(detect_wan_iface(route, "").as_deref(), Some("pppoe-wan"));

        let mut hist = TelemetryHistory::new();
        for (cpu, mem_avail, rx) in [(20.0f32, 90_000u64, 10_000u64), (50.0, 75_000, 80_000)] {
            let t = SystemTelemetry {
                mem_total_kib: 240_000,
                mem_available_kib: mem_avail,
                cpu_usage_pct: cpu,
                cpu_softirq_pct: cpu / 2.0,
                wan_rx_kbps: rx,
                conntrack_count: 1500,
                ..Default::default()
            };
            hist.push_sample(TelemetrySample::from_live(&t));
        }
        let live = SystemTelemetry {
            mem_total_kib: 240_000,
            mem_available_kib: 80_000,
            cpu_usage_pct: 40.0,
            wan_rx_kbps: 40_000,
            ..Default::default()
        };
        let sum = hist.summary_from_live(live);
        assert_eq!(sum.sample_count, 2);
        assert_eq!(sum.m1.wan_rx_kbps, 45_000);
        assert!((sum.all_avg.cpu_usage_pct - 35.0).abs() < 0.2);
        // Peak captures worst (lowest) available RAM and highest CPU/WAN
        assert_eq!(sum.peak.mem_available_kib, 75_000);
        assert!((sum.peak.cpu_usage_pct - 50.0).abs() < 0.1);
        assert_eq!(sum.peak.wan_rx_kbps, 80_000);
        assert_eq!(sum.series_1m.len(), 2);
        assert_eq!(sum.series_15m.len(), 2);
        assert_eq!(sum.series_1m[1].wan_rx_kbps, 80_000);
        assert!(sum.series_1m[1].mem_used_pct > 60);
    }
}
