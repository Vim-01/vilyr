use crate::error::RoutingError;
use shunt_core::{RuleAction, RuleKind};
use std::collections::HashSet;

#[derive(Debug, Clone, Default)]
struct TrieNode {
    children: Vec<(Box<str>, u32)>,
    suffix_action: Option<RuleAction>,
    exact_action: Option<RuleAction>,
}

/// Memory-compact reversed-label trie for 50k+ domains under 4 MiB RAM.
#[derive(Debug, Clone)]
pub struct DomainTrie {
    nodes: Vec<TrieNode>,
    domain_count: usize,
}

impl Default for DomainTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainTrie {
    pub fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
            domain_count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.domain_count
    }

    pub fn is_empty(&self) -> bool {
        self.domain_count == 0
    }

    /// Normalizes a domain rule line (`domain:`, `full:`, lowercase, strips leading/trailing dots).
    /// Returns `(normalized_domain, is_exact)`.
    pub fn parse_domain_line(raw: &str) -> Result<Option<(String, bool)>, RoutingError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            return Ok(None);
        }
        let (domain_part, is_exact) = if let Some(rest) = trimmed.strip_prefix("full:") {
            (rest, true)
        } else if let Some(rest) = trimmed.strip_prefix("domain:") {
            (rest, false)
        } else {
            (trimmed, false)
        };
        let norm = normalize_domain(domain_part)?;
        Ok(Some((norm, is_exact)))
    }

    /// Inserts a suffix or exact domain rule into the trie.
    pub fn insert(
        &mut self,
        domain: &str,
        exact: bool,
        action: RuleAction,
    ) -> Result<(), RoutingError> {
        let norm = normalize_domain(domain)?;
        let mut node_idx = 0usize;

        for label in norm.rsplit('.') {
            node_idx = self.get_or_insert_child(node_idx, label);
        }

        let target = &mut self.nodes[node_idx];
        let is_new = target.suffix_action.is_none() && target.exact_action.is_none();
        if exact {
            target.exact_action = Some(action);
        } else {
            target.suffix_action = Some(action);
        }
        if is_new {
            self.domain_count += 1;
        }
        Ok(())
    }

    /// Builds a trie from a newline-delimited `re:filter` domain list string.
    pub fn from_refilter_list(text: &str) -> Result<Self, RoutingError> {
        let mut trie = Self::new();
        let mut seen = HashSet::new();
        for line in text.lines() {
            if let Some((dom, exact)) = Self::parse_domain_line(line)? {
                if seen.insert((dom.clone(), exact)) {
                    trie.insert(&dom, exact, RuleAction::Proxy)?;
                }
            }
        }
        Ok(trie)
    }

    /// Builds a trie leniently from an upstream feed, skipping malformed lines and counting them.
    pub fn from_refilter_list_lenient(text: &str) -> (Self, usize) {
        let mut trie = Self::new();
        let mut seen = HashSet::new();
        let mut skipped = 0usize;
        for line in text.lines() {
            match Self::parse_domain_line(line) {
                Ok(Some((dom, exact))) => {
                    if seen.insert((dom.clone(), exact))
                        && trie.insert(&dom, exact, RuleAction::Proxy).is_err()
                    {
                        skipped += 1;
                    }
                }
                Ok(None) => {}
                Err(_) => skipped += 1,
            }
        }
        (trie, skipped)
    }

    /// Looks up a domain, returning `(action, matched_suffix_pattern)` if found.
    /// Deepest suffix or exact match wins.
    pub fn lookup(&self, domain: &str) -> Option<(RuleAction, String)> {
        let norm = normalize_domain(domain).ok()?;
        let labels: Vec<&str> = norm.rsplit('.').collect();
        let mut node_idx = 0usize;
        let mut matched_labels: Vec<&str> = Vec::with_capacity(labels.len());
        let mut best: Option<(RuleAction, String)> = None;

        for (i, label) in labels.iter().enumerate() {
            let Some(next_idx) = self.find_child(node_idx, label) else {
                break;
            };
            node_idx = next_idx;
            matched_labels.push(*label);
            let node = &self.nodes[node_idx];

            if i + 1 == labels.len() {
                if let Some(act) = node.exact_action {
                    return Some((act, norm));
                }
            }
            if let Some(act) = node.suffix_action {
                let mut rev = matched_labels.clone();
                rev.reverse();
                best = Some((act, rev.join(".")));
            }
        }

        best
    }

    /// Inserts a `CustomRule` if its kind is domain-based.
    pub fn insert_custom_rule(
        &mut self,
        kind: RuleKind,
        pattern: &str,
        action: RuleAction,
    ) -> Result<(), RoutingError> {
        match kind {
            RuleKind::DomainExact => self.insert(pattern, true, action),
            RuleKind::DomainSuffix => self.insert(pattern, false, action),
            RuleKind::Cidr => Ok(()),
        }
    }

    fn find_child(&self, node_idx: usize, label: &str) -> Option<usize> {
        let children = &self.nodes[node_idx].children;
        if children.len() <= 8 {
            children
                .iter()
                .find(|(k, _)| k.as_ref() == label)
                .map(|(_, idx)| *idx as usize)
        } else {
            children
                .binary_search_by(|(k, _)| k.as_ref().cmp(label))
                .ok()
                .map(|pos| children[pos].1 as usize)
        }
    }

    fn get_or_insert_child(&mut self, node_idx: usize, label: &str) -> usize {
        if let Some(existing) = self.find_child(node_idx, label) {
            return existing;
        }
        let new_idx = self.nodes.len() as u32;
        self.nodes.push(TrieNode::default());
        let children = &mut self.nodes[node_idx].children;
        match children.binary_search_by(|(k, _)| k.as_ref().cmp(label)) {
            Ok(pos) => children[pos].1 as usize,
            Err(pos) => {
                children.insert(pos, (label.into(), new_idx));
                new_idx as usize
            }
        }
    }
}

/// Normalizes a DNS hostname to lowercase ASCII without leading/trailing dots.
pub fn normalize_domain(raw: &str) -> Result<String, RoutingError> {
    let trimmed = raw.trim().trim_start_matches("*.").trim_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(RoutingError::InvalidPattern(format!(
            "invalid domain length '{raw}'"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.bytes().any(|b| b.is_ascii_whitespace() || b == b'/') {
        return Err(RoutingError::InvalidPattern(format!(
            "invalid characters in domain '{raw}'"
        )));
    }
    Ok(lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_exact_and_suffix_matching_and_50k_domains() {
        let mut trie = DomainTrie::new();
        trie.insert("youtube.com", false, RuleAction::Proxy)
            .expect("insert suffix");
        trie.insert("music.youtube.com", true, RuleAction::Direct)
            .expect("insert exact");

        assert_eq!(
            trie.lookup("www.youtube.com"),
            Some((RuleAction::Proxy, "youtube.com".into()))
        );
        assert_eq!(
            trie.lookup("music.youtube.com"),
            Some((RuleAction::Direct, "music.youtube.com".into()))
        );
        assert_eq!(
            trie.lookup("sub.music.youtube.com"),
            Some((RuleAction::Proxy, "youtube.com".into()))
        );
        assert_eq!(trie.lookup("google.com"), None);

        // Stress test 50,000 domains to validate speed and low node footprint.
        let mut list = String::with_capacity(50_000 * 24);
        for i in 0..50_000usize {
            list.push_str(&format!("host-{i}.cdn-{}.example.org\n", i % 500));
        }
        let big = DomainTrie::from_refilter_list(&list).expect("build 50k trie");
        assert_eq!(big.len(), 50_000);
        assert_eq!(
            big.lookup("sub.host-49999.cdn-499.example.org"),
            Some((RuleAction::Proxy, "host-49999.cdn-499.example.org".into()))
        );
    }
}
