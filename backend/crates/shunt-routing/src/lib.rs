pub mod cidr;
pub mod dns;
pub mod error;
pub mod nft;
pub mod sysctl;
pub mod trie;

pub use cidr::{is_bogon_or_lan, CidrSet};
pub use dns::{
    build_nxdomain_reply, extract_answer_ips, parse_dns_question, read_dns_name,
    start_dns_forwarder, DnsForwarderHandle, DnsIpCache, DnsQuestion, RouteTraceResult,
    RoutingState, TraceStage,
};
pub use error::RoutingError;
pub use nft::{
    build_nft_params, is_valid_mac, render_add_proxy_ips_script, render_shunt_ruleset,
    DryRunNftDriver, KernelCapabilities, NftDriver, NftRenderParams, SystemNftDriver,
};
pub use sysctl::{SysctlManager, SysctlState};
pub use trie::{normalize_domain, DomainTrie};
