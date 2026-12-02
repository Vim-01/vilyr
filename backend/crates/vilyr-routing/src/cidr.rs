use crate::error::RoutingError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V4Range {
    start: u32,
    end: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V6Range {
    start: u128,
    end: u128,
}

/// Coalesced IPv4 and IPv6 CIDR interval set with O(log N) lookup.
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    v4: Vec<V4Range>,
    v6: Vec<V6Range>,
    raw_count: usize,
}

impl CidrSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn raw_count(&self) -> usize {
        self.raw_count
    }

    pub fn coalesced_len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Parses newline-delimited CIDRs/IPs and coalesces overlapping/adjacent intervals.
    pub fn from_list(text: &str) -> Result<Self, RoutingError> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut raw_count = 0usize;

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let token = line.split_whitespace().next().unwrap_or(line);
            match parse_cidr_range(token)? {
                ParsedRange::V4(r) => {
                    v4.push(r);
                    raw_count += 1;
                }
                ParsedRange::V6(r) => {
                    v6.push(r);
                    raw_count += 1;
                }
            }
        }

        coalesce_v4(&mut v4);
        coalesce_v6(&mut v6);

        Ok(Self { v4, v6, raw_count })
    }

    /// Parses a remote list leniently, skipping malformed lines rather than failing the whole feed.
    pub fn from_list_lenient(text: &str) -> (Self, usize) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut raw_count = 0usize;
        let mut skipped = 0usize;

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let token = line.split_whitespace().next().unwrap_or(line);
            match parse_cidr_range(token) {
                Ok(ParsedRange::V4(r)) => {
                    v4.push(r);
                    raw_count += 1;
                }
                Ok(ParsedRange::V6(r)) => {
                    v6.push(r);
                    raw_count += 1;
                }
                Err(_) => skipped += 1,
            }
        }

        coalesce_v4(&mut v4);
        coalesce_v6(&mut v6);

        (Self { v4, v6, raw_count }, skipped)
    }

    /// Adds a single CIDR or IP entry and re-coalesces.
    pub fn insert(&mut self, cidr: &str) -> Result<(), RoutingError> {
        match parse_cidr_range(cidr.trim())? {
            ParsedRange::V4(r) => {
                self.v4.push(r);
                coalesce_v4(&mut self.v4);
            }
            ParsedRange::V6(r) => {
                self.v6.push(r);
                coalesce_v6(&mut self.v6);
            }
        }
        self.raw_count += 1;
        Ok(())
    }

    /// Returns `true` if `ip` falls within any CIDR in this set.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                let val = u32::from(addr);
                let idx = self.v4.partition_point(|r| r.start <= val);
                idx > 0 && val <= self.v4[idx - 1].end
            }
            IpAddr::V6(addr) => {
                let val = u128::from(addr);
                let idx = self.v6.partition_point(|r| r.start <= val);
                idx > 0 && val <= self.v6[idx - 1].end
            }
        }
    }

    /// Exports coalesced IPv4 ranges back into minimal CIDR strings (handy for nftables sets).
    pub fn to_v4_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.v4 {
            let mut cur = r.start;
            loop {
                let trailing = cur.trailing_zeros();
                let remaining = r.end.saturating_sub(cur).saturating_add(1);
                let max_prefix_len_step = if cur == 0 && r.end == u32::MAX {
                    32
                } else {
                    let max_pow2_by_rem = 31 - remaining.leading_zeros();
                    trailing.min(max_pow2_by_rem)
                };
                let prefix = 32 - max_prefix_len_step;
                out.push(format!("{}/{prefix}", Ipv4Addr::from(cur)));
                let block_size = 1u64 << max_prefix_len_step;
                if u64::from(cur) + block_size > u64::from(r.end) {
                    break;
                }
                cur = (u64::from(cur) + block_size) as u32;
            }
        }
        out
    }

    /// Exports coalesced IPv6 ranges back into minimal CIDR strings for nftables sets.
    pub fn to_v6_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.v6 {
            let mut cur = r.start;
            loop {
                let trailing = cur.trailing_zeros();
                let remaining = r.end.saturating_sub(cur).saturating_add(1);
                let max_prefix_len_step = if cur == 0 && r.end == u128::MAX {
                    128
                } else {
                    let max_pow2_by_rem = 127 - remaining.leading_zeros();
                    trailing.min(max_pow2_by_rem)
                };
                let prefix = 128 - max_prefix_len_step;
                out.push(format!("{}/{prefix}", Ipv6Addr::from(cur)));
                if max_prefix_len_step == 128 {
                    break;
                }
                let block_size = 1u128 << max_prefix_len_step;
                if block_size > r.end - cur {
                    break;
                }
                cur += block_size;
            }
        }
        out
    }
}

enum ParsedRange {
    V4(V4Range),
    V6(V6Range),
}

fn parse_cidr_range(input: &str) -> Result<ParsedRange, RoutingError> {
    if let Some((ip_s, prefix_s)) = input.split_once('/') {
        let ip: IpAddr = ip_s
            .parse()
            .map_err(|_| RoutingError::InvalidPattern(format!("invalid CIDR IP '{input}'")))?;
        let prefix: u32 = prefix_s
            .parse()
            .map_err(|_| RoutingError::InvalidPattern(format!("invalid prefix '{input}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(RoutingError::InvalidPattern(format!(
                        "IPv4 prefix > 32 in '{input}'"
                    )));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                let base = u32::from(v4) & mask;
                let end = base | !mask;
                Ok(ParsedRange::V4(V4Range { start: base, end }))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(RoutingError::InvalidPattern(format!(
                        "IPv6 prefix > 128 in '{input}'"
                    )));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                let base = u128::from(v6) & mask;
                let end = base | !mask;
                Ok(ParsedRange::V6(V6Range { start: base, end }))
            }
        }
    } else {
        let ip: IpAddr = input
            .parse()
            .map_err(|_| RoutingError::InvalidPattern(format!("invalid IP '{input}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                Ok(ParsedRange::V4(V4Range { start: n, end: n }))
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                Ok(ParsedRange::V6(V6Range { start: n, end: n }))
            }
        }
    }
}

fn coalesce_v4(ranges: &mut Vec<V4Range>) {
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let next = ranges[read];
        if next.start <= ranges[write].end.saturating_add(1) {
            ranges[write].end = ranges[write].end.max(next.end);
        } else {
            write += 1;
            ranges[write] = next;
        }
    }
    ranges.truncate(write + 1);
}

fn coalesce_v6(ranges: &mut Vec<V6Range>) {
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let next = ranges[read];
        if next.start <= ranges[write].end.saturating_add(1) {
            ranges[write].end = ranges[write].end.max(next.end);
        } else {
            write += 1;
            ranges[write] = next;
        }
    }
    ranges.truncate(write + 1);
}

/// Returns `true` for RFC1918, loopback, link-local, CGNAT, multicast, or ULA addresses.
pub fn is_bogon_or_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_adjacent_and_overlapping_cidrs_for_v4_and_v6() {
        let list =
            "192.0.2.0/25\n192.0.2.128/25\n192.0.2.42/32\n2001:db8::/33\n2001:db8:8000::/33\n";
        let set = CidrSet::from_list(list).expect("parse cidrs");
        assert_eq!(set.raw_count(), 5);
        assert_eq!(set.coalesced_len(), 2);
        assert!(set.contains("192.0.2.200".parse().expect("ip")));
        assert!(!set.contains("192.0.3.1".parse().expect("ip")));
        assert!(set.contains("2001:db8:abcd::1".parse().expect("ip6")));
        assert_eq!(set.to_v4_cidrs(), vec!["192.0.2.0/24"]);
    }

    #[test]
    fn identifies_rfc1918_and_cgnat() {
        assert!(is_bogon_or_lan("192.168.31.1".parse().expect("ip")));
        assert!(is_bogon_or_lan("100.64.1.5".parse().expect("ip")));
        assert!(!is_bogon_or_lan("8.8.8.8".parse().expect("ip")));
    }
}
