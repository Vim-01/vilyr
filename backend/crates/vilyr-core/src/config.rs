use crate::error::CoreError;
use crate::secret::RedactedSecret;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CURRENT_SCHEMA_VERSION: u32 = 1;
const MAX_SNAPSHOTS: usize = 5;
static SNAP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Proxy engine implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    #[default]
    XrayCore,
    XrayRust,
}

/// Live engine process state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreStatus {
    #[default]
    Stopped,
    Starting,
    Running,
    SafeMode,
}

/// Packet interception backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TproxyMode {
    #[default]
    Auto,
    Redirect,
    Tproxy,
}

/// Global routing policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPreset {
    #[default]
    SelectiveRefilter,
    AllProxy,
    BypassRu,
    DirectOnly,
}

/// Per-LAN-device routing override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceMode {
    #[default]
    Default,
    ProxyAll,
    DirectAll,
}

/// Action assigned to a custom rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Proxy,
    Direct,
    Block,
}

/// Pattern classification for a custom routing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    #[default]
    DomainSuffix,
    DomainExact,
    Cidr,
}

/// Supported proxy outbound protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    #[default]
    Vless,
    Hysteria2,
}

/// Supported stream transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    #[default]
    Raw,
    Xhttp,
    Ws,
    Grpc,
}

/// XHTTP framing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    #[default]
    Auto,
    StreamOne,
    PacketUp,
    StreamUp,
}

fn deserialize_opt_string_or_int<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(serde_json::Value::Number(n)) => Ok(Some(n.to_string())),
        Some(other) => Err(serde::de::Error::custom(format!(
            "expected string or integer, got {other}"
        ))),
    }
}

fn deserialize_opt_i64_or_string<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| serde::de::Error::custom("invalid integer for hKeepAlivePeriod"))
            .map(Some),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<i64>()
                    .map(Some)
                    .map_err(|_| serde::de::Error::custom("invalid numeric string"))
            }
        }
        Some(other) => Err(serde::de::Error::custom(format!(
            "expected integer or numeric string, got {other}"
        ))),
    }
}

/// XMUX connection multiplexing settings inside XHTTP `extra`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmuxSettings {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_int"
    )]
    pub max_concurrency: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_int"
    )]
    pub max_connections: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_int"
    )]
    pub c_max_reuse_times: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_int"
    )]
    pub h_max_request_times: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_int"
    )]
    pub h_max_reusable_secs: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_i64_or_string"
    )]
    pub h_keep_alive_period: Option<i64>,
}

impl XmuxSettings {
    /// Returns true if all XMUX fields are unset.
    pub fn is_empty(&self) -> bool {
        self.max_concurrency.is_none()
            && self.max_connections.is_none()
            && self.c_max_reuse_times.is_none()
            && self.h_max_request_times.is_none()
            && self.h_max_reusable_secs.is_none()
            && self.h_keep_alive_period.is_none()
    }
}

/// Optional split-download path configuration for XHTTP `stream-up` / `packet-up`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadSettings {
    pub address: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<RedactedSecret>,
}

/// XHTTP `extra` JSON configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XhttpExtra {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_bytes: Option<String>,
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_data_placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_data_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_data_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_chunk_size: Option<u32>,
    #[serde(default, rename = "noGRPCHeader")]
    pub no_grpc_header: bool,
    #[serde(default, rename = "noSSEHeader")]
    pub no_sse_header: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_max_each_post_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_min_posts_interval_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_max_buffered_posts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_stream_up_server_secs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<XmuxSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_settings: Option<Box<DownloadSettings>>,
}

/// TLS or REALITY transport security settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSettings {
    pub security: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<RedactedSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_mldsa65_verify: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_sha256: Option<String>,
}

fn default_fingerprint() -> String {
    "chrome".to_string()
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            security: "none".to_string(),
            sni: String::new(),
            fingerprint: default_fingerprint(),
            alpn: Vec::new(),
            public_key: None,
            short_id: None,
            spider_x: None,
            flow: None,
            allow_insecure: false,
            pq_mldsa65_verify: None,
            pin_sha256: None,
        }
    }
}

/// Guardrail warning severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailSeverity {
    Info,
    Warning,
    Critical,
}

/// Hardware or compatibility warning attached to a node configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailWarning {
    pub code: String,
    pub severity: GuardrailSeverity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

/// Complete proxy server node definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub id: String,
    pub name: String,
    pub protocol: ProtocolKind,
    pub address: String,
    pub port: u16,
    pub secret: RedactedSecret,
    #[serde(default)]
    pub transport: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<XhttpMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_extra: Option<XhttpExtra>,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_obfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_obfs_password: Option<RedactedSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_down_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe_error: Option<String>,
    #[serde(default)]
    pub guardrail_warnings: Vec<GuardrailWarning>,
}

impl NodeConfig {
    /// Collects sensitive literal values belonging to this node for log redaction.
    pub fn collect_secrets(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if !self.secret.is_empty() {
            out.push(self.secret.expose());
        }
        if let Some(sid) = &self.tls.short_id {
            if !sid.is_empty() {
                out.push(sid.expose());
            }
        }
        if let Some(obfs) = &self.hy2_obfs_password {
            if !obfs.is_empty() {
                out.push(obfs.expose());
            }
        }
        if let Some(pbk) = &self.tls.public_key {
            if !pbk.is_empty() {
                out.push(pbk.as_str());
            }
        }
        if let Some(dl) = self
            .xhttp_extra
            .as_ref()
            .and_then(|e| e.download_settings.as_deref())
        {
            if let Some(sid) = &dl.short_id {
                if !sid.is_empty() {
                    out.push(sid.expose());
                }
            }
            if let Some(pbk) = &dl.public_key {
                if !pbk.is_empty() {
                    out.push(pbk.as_str());
                }
            }
        }
        out
    }

    /// Resolves `__UNCHANGED__` secret sentinels from an existing stored node.
    pub fn resolve_unchanged_secrets_from(&mut self, existing: &Self) {
        self.secret = self.secret.resolve_update(&existing.secret);
        if let (Some(incoming_sid), Some(old_sid)) =
            (&mut self.tls.short_id, &existing.tls.short_id)
        {
            *incoming_sid = incoming_sid.resolve_update(old_sid);
        }
        if let (Some(incoming_obfs), Some(old_obfs)) =
            (&mut self.hy2_obfs_password, &existing.hy2_obfs_password)
        {
            *incoming_obfs = incoming_obfs.resolve_update(old_obfs);
        }
        if let (Some(in_dl), Some(old_dl)) = (
            self.xhttp_extra
                .as_mut()
                .and_then(|e| e.download_settings.as_deref_mut()),
            existing
                .xhttp_extra
                .as_ref()
                .and_then(|e| e.download_settings.as_deref()),
        ) {
            if let (Some(in_sid), Some(old_sid)) = (&mut in_dl.short_id, &old_dl.short_id) {
                *in_sid = in_sid.resolve_update(old_sid);
            }
        }
    }
}

/// Remote subscription feed configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_ts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default = "default_auto_sync_hours")]
    pub auto_sync_hours: u32,
}

fn default_auto_sync_hours() -> u32 {
    24
}

/// Custom domain or CIDR routing override rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub kind: RuleKind,
    pub pattern: String,
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Device-specific policy bound to a LAN MAC address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRule {
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub mode: DeviceMode,
}

/// Selective routing policy and re:filter synchronization metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub preset: RoutingPreset,
    #[serde(default = "default_refilter_domains_url")]
    pub refilter_domains_url: String,
    #[serde(default = "default_refilter_cidr_url")]
    pub refilter_cidr_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refilter_last_sync_ts: Option<u64>,
    #[serde(default)]
    pub refilter_domain_count: usize,
    #[serde(default)]
    pub refilter_cidr_count: usize,
    #[serde(default = "default_refilter_auto_sync_hours")]
    pub refilter_auto_sync_hours: u32,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default)]
    pub devices: BTreeMap<String, DeviceRule>,
}

fn default_refilter_auto_sync_hours() -> u32 {
    24
}

fn default_refilter_domains_url() -> String {
    "https://github.com/1andrevich/Re-filter-lists/releases/latest/download/domains_all.lst"
        .to_string()
}

fn default_refilter_cidr_url() -> String {
    "https://github.com/1andrevich/Re-filter-lists/releases/latest/download/ipsum.lst".to_string()
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            preset: RoutingPreset::SelectiveRefilter,
            refilter_domains_url: default_refilter_domains_url(),
            refilter_cidr_url: default_refilter_cidr_url(),
            refilter_last_sync_ts: None,
            refilter_domain_count: 0,
            refilter_cidr_count: 0,
            refilter_auto_sync_hours: default_refilter_auto_sync_hours(),
            custom_rules: Vec::new(),
            devices: BTreeMap::new(),
        }
    }
}

/// Core runtime memory & network tuning settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineTuning {
    #[serde(default)]
    pub engine: EngineKind,
    #[serde(default = "default_xray_bin_path")]
    pub xray_bin_path: String,
    #[serde(default = "default_xray_rust_bin_path")]
    pub xray_rust_bin_path: String,
    #[serde(default = "default_go_mem_limit_mib")]
    pub go_mem_limit_mib: u32,
    #[serde(default = "default_go_gc_percent")]
    pub go_gc_percent: u32,
    #[serde(default = "default_go_max_procs")]
    pub go_max_procs: u32,
    #[serde(default = "default_buffer_size_kib")]
    pub buffer_size_kib: u32,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_redir_port")]
    pub redir_port: u16,
    #[serde(default = "default_dns_listen_port")]
    pub dns_listen_port: u16,
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: String,
    #[serde(default = "default_upstream_dns_fallback")]
    pub upstream_dns_fallback: String,
    #[serde(default)]
    pub tproxy_mode: TproxyMode,
    #[serde(default)]
    pub low_ram_sysctl: bool,
    #[serde(default)]
    pub block_client_doh_dot: bool,
}

fn default_xray_bin_path() -> String {
    "/usr/bin/xray".to_string()
}
fn default_xray_rust_bin_path() -> String {
    "/usr/bin/xray-rust".to_string()
}
fn default_go_mem_limit_mib() -> u32 {
    40
}
fn default_go_gc_percent() -> u32 {
    50
}
fn default_go_max_procs() -> u32 {
    2
}
fn default_buffer_size_kib() -> u32 {
    64
}
fn default_socks_port() -> u16 {
    10808
}
fn default_redir_port() -> u16 {
    12345
}
fn default_dns_listen_port() -> u16 {
    5353
}
fn default_upstream_dns() -> String {
    "127.0.0.1:5053".to_string()
}
fn default_upstream_dns_fallback() -> String {
    "1.1.1.1:53".to_string()
}

impl Default for EngineTuning {
    fn default() -> Self {
        Self {
            engine: EngineKind::XrayCore,
            xray_bin_path: default_xray_bin_path(),
            xray_rust_bin_path: default_xray_rust_bin_path(),
            go_mem_limit_mib: default_go_mem_limit_mib(),
            go_gc_percent: default_go_gc_percent(),
            go_max_procs: default_go_max_procs(),
            buffer_size_kib: default_buffer_size_kib(),
            socks_port: default_socks_port(),
            redir_port: default_redir_port(),
            dns_listen_port: default_dns_listen_port(),
            upstream_dns: default_upstream_dns(),
            upstream_dns_fallback: default_upstream_dns_fallback(),
            tproxy_mode: TproxyMode::Auto,
            low_ram_sysctl: false,
            block_client_doh_dot: false,
        }
    }
}

/// Web access, localization, and Material You UI preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSettings {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_lan_cidr")]
    pub lan_cidr: String,
    #[serde(default = "default_ui_language")]
    pub ui_language: String,
    #[serde(default = "default_theme_seed")]
    pub theme_seed: String,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
}

fn default_listen_addr() -> String {
    "0.0.0.0:18443".to_string()
}
fn default_lan_cidr() -> String {
    "192.168.0.0/16".to_string()
}
fn default_ui_language() -> String {
    "ru".to_string()
}
fn default_theme_seed() -> String {
    "system".to_string()
}
fn default_theme_mode() -> String {
    "auto".to_string()
}

impl Default for AccessSettings {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            lan_cidr: default_lan_cidr(),
            ui_language: default_ui_language(),
            theme_seed: default_theme_seed(),
            theme_mode: default_theme_mode(),
        }
    }
}

/// Root persisted configuration structure.
/// Serializing `AppConfig` directly always emits [`UNCHANGED_SENTINEL`] for secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub bypass_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node_id: Option<String>,
    #[serde(default)]
    pub nodes: Vec<NodeConfig>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub tuning: EngineTuning,
    #[serde(default)]
    pub access: AccessSettings,
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            bypass_enabled: false,
            active_node_id: None,
            nodes: Vec::new(),
            subscriptions: Vec::new(),
            routing: RoutingConfig::default(),
            tuning: EngineTuning::default(),
            access: AccessSettings::default(),
        }
    }
}

impl AppConfig {
    /// Returns the currently selected active node, if configured.
    pub fn active_node(&self) -> Option<&NodeConfig> {
        let id = self.active_node_id.as_deref()?;
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Returns all secret strings across configured nodes for log redaction.
    pub fn all_secrets(&self) -> Vec<&str> {
        self.nodes
            .iter()
            .flat_map(NodeConfig::collect_secrets)
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedDownloadSettings {
    address: String,
    port: u16,
    network: Option<String>,
    security: Option<String>,
    path: Option<String>,
    host: Option<String>,
    sni: Option<String>,
    fingerprint: Option<String>,
    public_key: Option<String>,
    short_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PersistedXhttpExtra {
    headers: BTreeMap<String, String>,
    x_padding_bytes: Option<String>,
    x_padding_obfs_mode: bool,
    #[serde(default)]
    x_padding_header: Option<String>,
    #[serde(default)]
    x_padding_key: Option<String>,
    #[serde(default)]
    x_padding_method: Option<String>,
    #[serde(default)]
    x_padding_placement: Option<String>,
    #[serde(default)]
    uplink_data_placement: Option<String>,
    #[serde(default)]
    uplink_data_key: Option<String>,
    #[serde(default)]
    uplink_data_header: Option<String>,
    #[serde(default)]
    uplink_chunk_size: Option<u32>,
    no_grpc_header: bool,
    no_sse_header: bool,
    sc_max_each_post_bytes: Option<u32>,
    sc_min_posts_interval_ms: Option<u32>,
    sc_max_buffered_posts: Option<u32>,
    sc_stream_up_server_secs: Option<String>,
    xmux: Option<XmuxSettings>,
    download_settings: Option<Box<PersistedDownloadSettings>>,
}

/// Disk-only representation storing unmasked secrets in `0600` files.
#[derive(Serialize, Deserialize)]
struct PersistedNodeConfig {
    id: String,
    name: String,
    protocol: ProtocolKind,
    address: String,
    port: u16,
    secret: String,
    transport: TransportKind,
    xhttp_mode: Option<XhttpMode>,
    path: Option<String>,
    host: Option<String>,
    xhttp_extra: Option<PersistedXhttpExtra>,
    tls: PersistedTlsSettings,
    hy2_obfs: Option<String>,
    hy2_obfs_password: Option<String>,
    hy2_up_mbps: Option<u32>,
    hy2_down_mbps: Option<u32>,
    subscription_id: Option<String>,
    latency_ms: Option<u32>,
    last_probe_ok: Option<bool>,
    last_probe_error: Option<String>,
    guardrail_warnings: Vec<GuardrailWarning>,
}

#[derive(Serialize, Deserialize)]
struct PersistedTlsSettings {
    security: String,
    sni: String,
    fingerprint: String,
    alpn: Vec<String>,
    public_key: Option<String>,
    short_id: Option<String>,
    spider_x: Option<String>,
    flow: Option<String>,
    allow_insecure: bool,
    pq_mldsa65_verify: Option<String>,
    pin_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PersistedAppConfig {
    schema_version: u32,
    bypass_enabled: bool,
    active_node_id: Option<String>,
    nodes: Vec<PersistedNodeConfig>,
    subscriptions: Vec<SubscriptionConfig>,
    routing: RoutingConfig,
    tuning: EngineTuning,
    access: AccessSettings,
}

impl From<&AppConfig> for PersistedAppConfig {
    fn from(cfg: &AppConfig) -> Self {
        Self {
            schema_version: cfg.schema_version,
            bypass_enabled: cfg.bypass_enabled,
            active_node_id: cfg.active_node_id.clone(),
            nodes: cfg
                .nodes
                .iter()
                .map(|n| PersistedNodeConfig {
                    id: n.id.clone(),
                    name: n.name.clone(),
                    protocol: n.protocol,
                    address: n.address.clone(),
                    port: n.port,
                    secret: n.secret.expose().to_string(),
                    transport: n.transport,
                    xhttp_mode: n.xhttp_mode,
                    path: n.path.clone(),
                    host: n.host.clone(),
                    xhttp_extra: n.xhttp_extra.as_ref().map(|ex| PersistedXhttpExtra {
                        headers: ex.headers.clone(),
                        x_padding_bytes: ex.x_padding_bytes.clone(),
                        x_padding_obfs_mode: ex.x_padding_obfs_mode,
                        x_padding_header: ex.x_padding_header.clone(),
                        x_padding_key: ex.x_padding_key.clone(),
                        x_padding_method: ex.x_padding_method.clone(),
                        x_padding_placement: ex.x_padding_placement.clone(),
                        uplink_data_placement: ex.uplink_data_placement.clone(),
                        uplink_data_key: ex.uplink_data_key.clone(),
                        uplink_data_header: ex.uplink_data_header.clone(),
                        uplink_chunk_size: ex.uplink_chunk_size,
                        no_grpc_header: ex.no_grpc_header,
                        no_sse_header: ex.no_sse_header,
                        sc_max_each_post_bytes: ex.sc_max_each_post_bytes,
                        sc_min_posts_interval_ms: ex.sc_min_posts_interval_ms,
                        sc_max_buffered_posts: ex.sc_max_buffered_posts,
                        sc_stream_up_server_secs: ex.sc_stream_up_server_secs.clone(),
                        xmux: ex.xmux.clone(),
                        download_settings: ex.download_settings.as_deref().map(|dl| {
                            Box::new(PersistedDownloadSettings {
                                address: dl.address.clone(),
                                port: dl.port,
                                network: dl.network.clone(),
                                security: dl.security.clone(),
                                path: dl.path.clone(),
                                host: dl.host.clone(),
                                sni: dl.sni.clone(),
                                fingerprint: dl.fingerprint.clone(),
                                public_key: dl.public_key.clone(),
                                short_id: dl.short_id.as_ref().map(|s| s.expose().to_string()),
                            })
                        }),
                    }),
                    tls: PersistedTlsSettings {
                        security: n.tls.security.clone(),
                        sni: n.tls.sni.clone(),
                        fingerprint: n.tls.fingerprint.clone(),
                        alpn: n.tls.alpn.clone(),
                        public_key: n.tls.public_key.clone(),
                        short_id: n.tls.short_id.as_ref().map(|s| s.expose().to_string()),
                        spider_x: n.tls.spider_x.clone(),
                        flow: n.tls.flow.clone(),
                        allow_insecure: n.tls.allow_insecure,
                        pq_mldsa65_verify: n.tls.pq_mldsa65_verify.clone(),
                        pin_sha256: n.tls.pin_sha256.clone(),
                    },
                    hy2_obfs: n.hy2_obfs.clone(),
                    hy2_obfs_password: n.hy2_obfs_password.as_ref().map(|s| s.expose().to_string()),
                    hy2_up_mbps: n.hy2_up_mbps,
                    hy2_down_mbps: n.hy2_down_mbps,
                    subscription_id: n.subscription_id.clone(),
                    latency_ms: n.latency_ms,
                    last_probe_ok: n.last_probe_ok,
                    last_probe_error: n.last_probe_error.clone(),
                    guardrail_warnings: n.guardrail_warnings.clone(),
                })
                .collect(),
            subscriptions: cfg.subscriptions.clone(),
            routing: cfg.routing.clone(),
            tuning: cfg.tuning.clone(),
            access: cfg.access.clone(),
        }
    }
}

impl From<PersistedAppConfig> for AppConfig {
    fn from(p: PersistedAppConfig) -> Self {
        Self {
            schema_version: p.schema_version,
            bypass_enabled: p.bypass_enabled,
            active_node_id: p.active_node_id,
            nodes: p
                .nodes
                .into_iter()
                .map(|n| NodeConfig {
                    id: n.id,
                    name: n.name,
                    protocol: n.protocol,
                    address: n.address,
                    port: n.port,
                    secret: RedactedSecret::new(n.secret),
                    transport: n.transport,
                    xhttp_mode: n.xhttp_mode,
                    path: n.path,
                    host: n.host,
                    xhttp_extra: n.xhttp_extra.map(|ex| XhttpExtra {
                        headers: ex.headers,
                        x_padding_bytes: ex.x_padding_bytes,
                        x_padding_obfs_mode: ex.x_padding_obfs_mode,
                        x_padding_header: ex.x_padding_header,
                        x_padding_key: ex.x_padding_key,
                        x_padding_method: ex.x_padding_method,
                        x_padding_placement: ex.x_padding_placement,
                        uplink_data_placement: ex.uplink_data_placement,
                        uplink_data_key: ex.uplink_data_key,
                        uplink_data_header: ex.uplink_data_header,
                        uplink_chunk_size: ex.uplink_chunk_size,
                        no_grpc_header: ex.no_grpc_header,
                        no_sse_header: ex.no_sse_header,
                        sc_max_each_post_bytes: ex.sc_max_each_post_bytes,
                        sc_min_posts_interval_ms: ex.sc_min_posts_interval_ms,
                        sc_max_buffered_posts: ex.sc_max_buffered_posts,
                        sc_stream_up_server_secs: ex.sc_stream_up_server_secs,
                        xmux: ex.xmux,
                        download_settings: ex.download_settings.map(|dl| {
                            Box::new(DownloadSettings {
                                address: dl.address,
                                port: dl.port,
                                network: dl.network,
                                security: dl.security,
                                path: dl.path,
                                host: dl.host,
                                sni: dl.sni,
                                fingerprint: dl.fingerprint,
                                public_key: dl.public_key,
                                short_id: dl.short_id.map(RedactedSecret::new),
                            })
                        }),
                    }),
                    tls: TlsSettings {
                        security: n.tls.security,
                        sni: n.tls.sni,
                        fingerprint: n.tls.fingerprint,
                        alpn: n.tls.alpn,
                        public_key: n.tls.public_key,
                        short_id: n.tls.short_id.map(RedactedSecret::new),
                        spider_x: n.tls.spider_x,
                        flow: n.tls.flow,
                        allow_insecure: n.tls.allow_insecure,
                        pq_mldsa65_verify: n.tls.pq_mldsa65_verify,
                        pin_sha256: n.tls.pin_sha256,
                    },
                    hy2_obfs: n.hy2_obfs,
                    hy2_obfs_password: n.hy2_obfs_password.map(RedactedSecret::new),
                    hy2_up_mbps: n.hy2_up_mbps,
                    hy2_down_mbps: n.hy2_down_mbps,
                    subscription_id: n.subscription_id,
                    latency_ms: n.latency_ms,
                    last_probe_ok: n.last_probe_ok,
                    last_probe_error: n.last_probe_error,
                    guardrail_warnings: n.guardrail_warnings,
                })
                .collect(),
            subscriptions: p.subscriptions,
            routing: p.routing,
            tuning: p.tuning,
            access: p.access,
        }
    }
}

/// Snapshot metadata returned by [`ConfigStore::list_snapshots`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_ts: u64,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Validates structural correctness of a node configuration.
pub fn validate_node(node: &NodeConfig) -> Result<(), CoreError> {
    if node.name.trim().is_empty() {
        return Err(CoreError::Validation("node name cannot be empty".into()));
    }
    if node.address.trim().is_empty() {
        return Err(CoreError::Validation("node address cannot be empty".into()));
    }
    if node.port == 0 {
        return Err(CoreError::Validation(
            "node port must be in 1..=65535".into(),
        ));
    }
    if node.secret.is_empty() || node.secret.is_unchanged_sentinel() {
        return Err(CoreError::Validation(
            "node secret/UUID cannot be empty or unresolved".into(),
        ));
    }
    if node
        .tls
        .short_id
        .as_ref()
        .is_some_and(RedactedSecret::is_unchanged_sentinel)
    {
        return Err(CoreError::Validation(
            "tls short_id cannot contain unresolved sentinel".into(),
        ));
    }
    if node
        .hy2_obfs_password
        .as_ref()
        .is_some_and(RedactedSecret::is_unchanged_sentinel)
    {
        return Err(CoreError::Validation(
            "hy2_obfs_password cannot contain unresolved sentinel".into(),
        ));
    }
    if node
        .xhttp_extra
        .as_ref()
        .and_then(|e| e.download_settings.as_deref())
        .and_then(|d| d.short_id.as_ref())
        .is_some_and(RedactedSecret::is_unchanged_sentinel)
    {
        return Err(CoreError::Validation(
            "download_settings.short_id cannot contain unresolved sentinel".into(),
        ));
    }
    if node.tls.security == "reality"
        && node
            .tls
            .public_key
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err(CoreError::Validation(
            "REALITY node requires a public key (pbk)".into(),
        ));
    }
    Ok(())
}

/// Atomic on-disk configuration store with `0600` file permissions and rotating snapshots.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    state_dir: PathBuf,
}

impl ConfigStore {
    /// Creates a store rooted at `state_dir`, initializing directories if needed.
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let state_dir = state_dir.into();
        let snap_dir = state_dir.join("snapshots");
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&snap_dir)?;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { state_dir })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.state_dir.join("config.json")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.state_dir.join("snapshots")
    }

    pub fn refilter_domains_path(&self) -> PathBuf {
        self.state_dir.join("refilter_domains.txt")
    }

    pub fn refilter_cidr_path(&self) -> PathBuf {
        self.state_dir.join("refilter_cidr.txt")
    }

    /// Loads `config.json`, or returns [`AppConfig::default()`] when not yet created.
    pub fn load(&self) -> Result<AppConfig, CoreError> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(AppConfig::default());
        }
        let raw = fs::read_to_string(&path)?;
        let persisted: PersistedAppConfig = serde_json::from_str(&raw)?;
        Ok(persisted.into())
    }

    /// Atomically persists `config.json` with `0600` permissions.
    pub fn save(&self, config: &AppConfig) -> Result<(), CoreError> {
        let persisted = PersistedAppConfig::from(config);
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        atomic_write_0600(&self.config_path(), &bytes)
    }

    /// Writes a new rotating snapshot of `config`, keeping at most 5 recent snapshots.
    pub fn create_snapshot(
        &self,
        config: &AppConfig,
        label: Option<&str>,
    ) -> Result<SnapshotMeta, CoreError> {
        let ts = now_unix_secs();
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let safe_label = label
            .unwrap_or("manual")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(24)
            .collect::<String>();
        let id = if safe_label.is_empty() {
            format!("snap_{ts}_{seq:04}")
        } else {
            format!("snap_{ts}_{seq:04}_{safe_label}")
        };
        let path = self.snapshots_dir().join(format!("{id}.json"));
        let persisted = PersistedAppConfig::from(config);
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        atomic_write_0600(&path, &bytes)?;

        self.prune_old_snapshots()?;

        Ok(SnapshotMeta {
            id,
            created_ts: ts,
            size_bytes: bytes.len() as u64,
            label: label.map(ToString::to_string),
        })
    }

    /// Lists available snapshots sorted newest first.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotMeta>, CoreError> {
        let mut items = Vec::new();
        for entry in fs::read_dir(self.snapshots_dir())? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let meta = entry.metadata()?;
            let parts: Vec<&str> = stem.splitn(4, '_').collect();
            let created_ts = parts
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let label = parts.get(3).map(|s| (*s).to_string());
            items.push(SnapshotMeta {
                id: stem.to_string(),
                created_ts,
                size_bytes: meta.len(),
                label,
            });
        }
        items.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(items)
    }

    /// Restores a snapshot by ID and saves it as the active configuration.
    pub fn restore_snapshot(&self, id: &str) -> Result<AppConfig, CoreError> {
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(CoreError::Validation("invalid snapshot id".into()));
        }
        let path = self.snapshots_dir().join(format!("{id}.json"));
        if !path.exists() {
            return Err(CoreError::Config(format!("snapshot '{id}' not found")));
        }
        let raw = fs::read_to_string(&path)?;
        let persisted: PersistedAppConfig = serde_json::from_str(&raw)?;
        let cfg: AppConfig = persisted.into();
        self.save(&cfg)?;
        Ok(cfg)
    }

    /// Exports a configuration JSON string with all secrets masked (`__UNCHANGED__`).
    pub fn export_masked(&self, config: &AppConfig) -> Result<String, CoreError> {
        Ok(serde_json::to_string_pretty(config)?)
    }

    /// Merges an imported configuration JSON while preserving any existing secrets where
    /// [`UNCHANGED_SENTINEL`] appears on matching node IDs.
    pub fn import_config(
        &self,
        existing: &AppConfig,
        imported_json: &str,
    ) -> Result<AppConfig, CoreError> {
        let mut incoming: AppConfig = serde_json::from_str(imported_json)?;
        for node in &mut incoming.nodes {
            if let Some(prev) = existing.nodes.iter().find(|n| n.id == node.id) {
                node.resolve_unchanged_secrets_from(prev);
            }
            validate_node(node)?;
        }
        self.save(&incoming)?;
        Ok(incoming)
    }

    fn prune_old_snapshots(&self) -> Result<(), CoreError> {
        let snaps = self.list_snapshots()?;
        for old in snaps.into_iter().skip(MAX_SNAPSHOTS) {
            let p = self.snapshots_dir().join(format!("{}.json", old.id));
            let _ = fs::remove_file(p);
        }
        Ok(())
    }
}

/// Writes `bytes` atomically to `target` with mode `0600`.
pub fn atomic_write_0600(target: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| CoreError::Config("target path has no parent".into()))?;
    fs::create_dir_all(parent)?;
    let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file"),
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> Result<(), CoreError> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::UNCHANGED_SENTINEL;
    use std::os::unix::fs::MetadataExt;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("vilyr_core_{name}_{}_{nanos}", std::process::id()))
    }

    fn sample_node(id: &str, secret: &str) -> NodeConfig {
        NodeConfig {
            id: id.into(),
            name: "RU Edge".into(),
            protocol: ProtocolKind::Vless,
            address: "203.0.113.10".into(),
            port: 443,
            secret: RedactedSecret::new(secret),
            transport: TransportKind::Xhttp,
            xhttp_mode: Some(XhttpMode::PacketUp),
            path: Some("/xhttp".into()),
            host: Some("cdn.example.com".into()),
            xhttp_extra: None,
            tls: TlsSettings {
                security: "reality".into(),
                sni: "www.google.com".into(),
                fingerprint: "chrome".into(),
                public_key: Some("pbk123".into()),
                short_id: Some(RedactedSecret::new("abcd1234")),
                ..TlsSettings::default()
            },
            hy2_obfs: None,
            hy2_obfs_password: None,
            hy2_up_mbps: None,
            hy2_down_mbps: None,
            subscription_id: None,
            latency_ms: None,
            last_probe_ok: None,
            last_probe_error: None,
            guardrail_warnings: Vec::new(),
        }
    }

    #[test]
    fn store_atomic_0600_roundtrip_and_snapshot_rotation() {
        let dir = temp_dir("store");
        let store = ConfigStore::new(&dir).expect("init store");
        let mut cfg = AppConfig {
            active_node_id: Some("n1".into()),
            nodes: vec![sample_node("n1", "11111111-1111-1111-1111-111111111111")],
            ..AppConfig::default()
        };

        store.save(&cfg).expect("save");
        let mode = fs::metadata(store.config_path()).expect("meta").mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = store.load().expect("load");
        assert_eq!(
            loaded.nodes[0].secret.expose(),
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(
            loaded.nodes[0].tls.short_id.as_ref().expect("sid").expose(),
            "abcd1234"
        );

        for i in 0..7 {
            cfg.bypass_enabled = i % 2 == 0;
            store
                .create_snapshot(&cfg, Some(&format!("step{i}")))
                .expect("snap");
        }
        let snaps = store.list_snapshots().expect("list snaps");
        assert_eq!(snaps.len(), MAX_SNAPSHOTS);

        let masked = store.export_masked(&loaded).expect("export");
        assert!(!masked.contains("11111111-1111-1111-1111-111111111111"));
        assert!(!masked.contains("abcd1234"));
        assert!(masked.contains(UNCHANGED_SENTINEL));

        let imported = store.import_config(&loaded, &masked).expect("import");
        assert_eq!(
            imported.nodes[0].secret.expose(),
            "11111111-1111-1111-1111-111111111111"
        );

        let _ = fs::remove_dir_all(dir);
    }
}
