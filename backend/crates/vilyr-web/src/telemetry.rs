use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Live router / host hardware and daemon resource telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

/// Discovered LAN host parsed from `/tmp/dhcp.leases` and `/proc/net/arp`.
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

    let self_status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let vilyrd_rss_kib = parse_proc_kib(&self_status, "VmRSS:");

    let core_rss_kib = core_pid
        .and_then(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok())
        .map(|s| parse_proc_kib(&s, "VmRSS:"))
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
    let tcp_inuse = parse_tcp_inuse(&sockstat);

    let soc_temp_mc = read_soc_temp_mc();
    let (flash_free_kib, flash_total_kib) = read_statvfs_kib(state_dir);

    let loadavg_1m = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(ToString::to_string))
        .unwrap_or_else(|| "0.00".into());

    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|v| v as u64)
        .unwrap_or(0);

    SystemTelemetry {
        mem_total_kib,
        mem_available_kib,
        mem_free_kib,
        vilyrd_rss_kib,
        core_rss_kib,
        conntrack_count,
        conntrack_max,
        tcp_inuse,
        soc_temp_mc,
        flash_free_kib,
        flash_total_kib,
        loadavg_1m,
        uptime_secs,
    }
}

/// Discovers active/known LAN devices from `/tmp/dhcp.leases` and `/proc/net/arp`.
pub fn discover_lan_devices() -> Vec<LanDevice> {
    let mut by_mac: HashMap<String, LanDevice> = HashMap::new();

    if let Ok(leases) = fs::read_to_string("/tmp/dhcp.leases") {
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

fn parse_tcp_inuse(sockstat: &str) -> u64 {
    for line in sockstat.lines() {
        if let Some(rest) = line.strip_prefix("TCP:") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for pair in tokens.chunks_exact(2) {
                if pair[0] == "inuse" {
                    return pair[1].parse::<u64>().unwrap_or(0);
                }
            }
        }
    }
    0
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_telemetry_on_linux_host() {
        let tel = collect_telemetry(None, Path::new("/tmp"));
        assert!(tel.mem_total_kib > 0);
        assert!(tel.flash_total_kib > 0);
        assert_eq!(
            parse_tcp_inuse("sockets: used 100\nTCP: inuse 17 orphan 0 tw 3\n"),
            17
        );
    }
}
