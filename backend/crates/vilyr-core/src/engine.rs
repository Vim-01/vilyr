use crate::config::{
    atomic_write_0600, AppConfig, CoreStatus, EngineKind, NodeConfig, ProtocolKind, RoutingPreset,
    RuleAction, RuleKind, TproxyMode, TransportKind, XhttpExtra, XhttpMode,
};
use crate::error::CoreError;
use crate::secret::redact_log_line;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, Mutex};

static DRY_SEQ: AtomicU64 = AtomicU64::new(1);

const LOG_RING_MAX_BYTES: usize = 256 * 1024;
const CRASH_WINDOW: Duration = Duration::from_secs(60);
const CRASH_LIMIT: usize = 3;
const DRY_RUN_TIMEOUT: Duration = Duration::from_secs(6);

/// Fixed-capacity secret-redacted ring buffer for proxy core stderr/stdout logs.
#[derive(Debug)]
pub struct LogRing {
    lines: Mutex<LogRingInner>,
    tx: broadcast::Sender<String>,
}

#[derive(Debug, Default)]
struct LogRingInner {
    buf: VecDeque<String>,
    total_bytes: usize,
}

impl LogRing {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(128);
        Self {
            lines: Mutex::new(LogRingInner::default()),
            tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }

    pub async fn push(&self, raw_line: &str, secrets: &[&str]) {
        let clean = redact_log_line(raw_line.trim_end(), secrets);
        let mut inner = self.lines.lock().await;
        let line_len = clean.len() + 1;
        while inner.total_bytes + line_len > LOG_RING_MAX_BYTES {
            if let Some(evicted) = inner.buf.pop_front() {
                inner.total_bytes = inner.total_bytes.saturating_sub(evicted.len() + 1);
            } else {
                break;
            }
        }
        inner.total_bytes += line_len;
        inner.buf.push_back(clean.clone());
        let _ = self.tx.send(clean);
    }

    pub async fn snapshot(&self, limit: usize) -> Vec<String> {
        let inner = self.lines.lock().await;
        let len = inner.buf.len();
        let skip = len.saturating_sub(limit);
        inner.buf.iter().skip(skip).cloned().collect()
    }
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new()
    }
}

/// Snapshot of runtime supervisor state exposed to HTTP status and diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisorSnapshot {
    pub status: CoreStatus,
    pub active_engine: EngineKind,
    pub pid: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub crash_count_60s: usize,
    pub last_error: Option<String>,
}

fn normalize_sni_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_start_matches("*.").trim_matches('.');
    if s.is_empty()
        || s.len() > 253
        || s.split('.').any(str::is_empty)
        || s.contains(char::is_whitespace)
        || s.contains('/')
        || s.contains(':')
        || s.contains('*')
    {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

fn action_rank(a: RuleAction) -> u8 {
    match a {
        RuleAction::Block => 0,
        RuleAction::Proxy => 1,
        RuleAction::Direct => 2,
    }
}

fn action_outbound_tag(a: RuleAction) -> &'static str {
    match a {
        RuleAction::Block => "block",
        RuleAction::Proxy => "proxy",
        RuleAction::Direct => "direct",
    }
}

/// Builds Xray's `routing` section matching custom domain specificity (`DomainTrie` semantics)
/// and `BypassRu` `.ru` / `.xn--p1ai` SNI direct bypass, strictly scoped to `redir-in`
/// so local `socks-in` probes always traverse the proxy outbound.
pub fn build_xray_routing(config: &AppConfig) -> Value {
    struct SniCandidate {
        is_suffix: bool,
        label_count: usize,
        norm_len: usize,
        rank: u8,
        action: RuleAction,
        norm: String,
    }

    let mut dedup_map: HashMap<(bool, String), RuleAction> = HashMap::new();
    for rule in &config.routing.custom_rules {
        if !matches!(rule.kind, RuleKind::DomainExact | RuleKind::DomainSuffix) {
            continue;
        }
        let Some(norm) = normalize_sni_domain(&rule.pattern) else {
            continue;
        };
        let is_suffix = rule.kind == RuleKind::DomainSuffix;
        // Last-rule-wins matches `DomainTrie::insert` semantics for duplicate patterns.
        dedup_map.insert((is_suffix, norm), rule.action);
    }

    let mut candidates: Vec<SniCandidate> = dedup_map
        .into_iter()
        .map(|((is_suffix, norm), action)| SniCandidate {
            is_suffix,
            label_count: norm.split('.').count(),
            norm_len: norm.len(),
            rank: action_rank(action),
            action,
            norm,
        })
        .collect();

    candidates.sort_by(|a, b| {
        (
            a.is_suffix,
            std::cmp::Reverse(a.label_count),
            std::cmp::Reverse(a.norm_len),
            a.rank,
            &a.norm,
        )
            .cmp(&(
                b.is_suffix,
                std::cmp::Reverse(b.label_count),
                std::cmp::Reverse(b.norm_len),
                b.rank,
                &b.norm,
            ))
    });

    let deduped: Vec<(RuleAction, String)> = candidates
        .into_iter()
        .map(|c| {
            let entry = if c.is_suffix {
                format!("domain:{}", c.norm)
            } else {
                format!("full:{}", c.norm)
            };
            (c.action, entry)
        })
        .collect();

    let mut rules: Vec<Value> = Vec::new();
    let mut cur_group: Option<(RuleAction, Vec<String>)> = None;
    for (action, entry) in deduped {
        match cur_group {
            Some((cur_action, ref mut list)) if cur_action == action => {
                list.push(entry);
            }
            Some((cur_action, list)) => {
                rules.push(json!({
                    "type": "field",
                    "inboundTag": ["redir-in"],
                    "domain": list,
                    "outboundTag": action_outbound_tag(cur_action)
                }));
                cur_group = Some((action, vec![entry]));
            }
            None => {
                cur_group = Some((action, vec![entry]));
            }
        }
    }
    if let Some((cur_action, list)) = cur_group {
        if !list.is_empty() {
            rules.push(json!({
                "type": "field",
                "inboundTag": ["redir-in"],
                "domain": list,
                "outboundTag": action_outbound_tag(cur_action)
            }));
        }
    }

    if config.routing.preset == RoutingPreset::BypassRu {
        rules.push(json!({
            "type": "field",
            "inboundTag": ["redir-in"],
            "domain": ["domain:ru", "domain:xn--p1ai"],
            "outboundTag": "direct"
        }));
    }

    rules.push(json!({
        "type": "field",
        "inboundTag": ["redir-in", "socks-in"],
        "outboundTag": "proxy"
    }));

    json!({
        "domainStrategy": "AsIs",
        "rules": rules
    })
}

/// Renders a minimal, zero-`.dat` core JSON configuration for Xray-core or xray-rust.
pub fn render_core_config(
    config: &AppConfig,
    node: &NodeConfig,
    effective_tproxy: TproxyMode,
) -> Result<Value, CoreError> {
    if config.tuning.engine == EngineKind::XrayRust && node.protocol == ProtocolKind::Hysteria2 {
        return Err(CoreError::Engine(
            "xray-rust does not support Hysteria2 outbounds; switch to Xray-core".into(),
        ));
    }
    if config.tuning.engine == EngineKind::XrayRust && effective_tproxy == TproxyMode::Redirect {
        return Err(CoreError::Engine(
            "xray-rust only supports Linux TPROXY mode (not Redirect); ensure kernel TPROXY + socket modules are installed or use Xray-core".into(),
        ));
    }

    let tproxy_str = match effective_tproxy {
        TproxyMode::Tproxy => "tproxy",
        TproxyMode::Auto | TproxyMode::Redirect => "redirect",
    };

    let outbound_proxy = build_proxy_outbound(node)?;

    Ok(json!({
        "log": {
            "access": "none",
            "loglevel": "warning"
        },
        "policy": {
            "levels": {
                "0": {
                    "bufferSize": config.tuning.buffer_size_kib
                }
            },
            "system": {
                "statsInboundUplink": false,
                "statsInboundDownlink": false,
                "statsOutboundUplink": false,
                "statsOutboundDownlink": false
            }
        },
        "inbounds": [
            {
                "tag": "redir-in",
                "listen": "::",
                "port": config.tuning.redir_port,
                "protocol": "dokodemo-door",
                "settings": {
                    "network": "tcp,udp",
                    "followRedirect": true
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                },
                "streamSettings": {
                    "sockopt": {
                        "tproxy": tproxy_str
                    }
                }
            },
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": config.tuning.socks_port,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": true
                }
            }
        ],
        "outbounds": [
            outbound_proxy,
            {
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {
                    "sockopt": {
                        "mark": 255
                    }
                }
            },
            {
                "tag": "block",
                "protocol": "blackhole"
            }
        ],
        "routing": build_xray_routing(config)
    }))
}

fn build_proxy_outbound(node: &NodeConfig) -> Result<Value, CoreError> {
    match node.protocol {
        ProtocolKind::Vless => {
            let mut user = json!({
                "id": node.secret.expose(),
                "encryption": "none"
            });
            if let Some(flow) = &node.tls.flow {
                if !flow.is_empty() && node.transport != TransportKind::Xhttp {
                    user["flow"] = Value::String(flow.clone());
                }
            }

            let stream = build_vless_stream_settings(node);

            Ok(json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": node.address,
                        "port": node.port,
                        "users": [user]
                    }]
                },
                "streamSettings": stream
            }))
        }
        ProtocolKind::Hysteria2 => {
            let hy_settings = json!({
                "version": 2,
                "auth": node.secret.expose()
            });

            let alpn = if node.tls.alpn.is_empty() {
                vec!["h3".to_string()]
            } else {
                node.tls.alpn.clone()
            };
            let mut tls_settings = json!({
                "serverName": if node.tls.sni.is_empty() { node.address.clone() } else { node.tls.sni.clone() },
                "allowInsecure": node.tls.allow_insecure,
                "alpn": alpn
            });
            if let Some(pin) = &node.tls.pin_sha256 {
                if !pin.is_empty() {
                    tls_settings["pinnedPeerCertSha256"] = Value::String(pin.clone());
                }
            }

            let mut stream = json!({
                "network": "hysteria",
                "security": "tls",
                "hysteriaSettings": hy_settings,
                "tlsSettings": tls_settings,
                "sockopt": {
                    "mark": 255
                }
            });

            let mut finalmask = Map::new();
            if let Some(obfs) = &node.hy2_obfs {
                if !obfs.is_empty() {
                    let mut obfs_entry = json!({ "type": obfs });
                    if let Some(pw) = &node.hy2_obfs_password {
                        if !pw.is_empty() {
                            obfs_entry["settings"] = json!({ "password": pw.expose() });
                        }
                    }
                    finalmask.insert("udp".into(), json!([obfs_entry]));
                }
            }
            if node.hy2_up_mbps.is_some() || node.hy2_down_mbps.is_some() {
                let mut quic_params = Map::new();
                if let Some(up) = node.hy2_up_mbps {
                    quic_params.insert("brutalUp".into(), Value::String(format!("{up} mbps")));
                }
                if let Some(down) = node.hy2_down_mbps {
                    quic_params.insert("brutalDown".into(), Value::String(format!("{down} mbps")));
                }
                finalmask.insert("quicParams".into(), Value::Object(quic_params));
            }
            if !finalmask.is_empty() {
                stream["finalmask"] = Value::Object(finalmask);
            }

            Ok(json!({
                "tag": "proxy",
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": node.address,
                    "port": node.port
                },
                "streamSettings": stream
            }))
        }
    }
}

fn build_vless_stream_settings(node: &NodeConfig) -> Value {
    let network = match node.transport {
        TransportKind::Raw => "raw",
        TransportKind::Xhttp => "xhttp",
        TransportKind::Ws => "ws",
        TransportKind::Grpc => "grpc",
    };

    let mut stream = json!({
        "network": network,
        "security": node.tls.security,
        "sockopt": {
            "mark": 255
        }
    });

    match node.transport {
        TransportKind::Xhttp => {
            let mode = match node.xhttp_mode.unwrap_or(XhttpMode::Auto) {
                XhttpMode::Auto => "auto",
                XhttpMode::StreamOne => "stream-one",
                XhttpMode::PacketUp => "packet-up",
                XhttpMode::StreamUp => "stream-up",
            };
            let mut xhttp = json!({
                "mode": mode,
                "path": node.path.clone().unwrap_or_else(|| "/".to_string())
            });
            if let Some(host) = &node.host {
                xhttp["host"] = Value::String(host.clone());
            }
            if let Some(extra) = &node.xhttp_extra {
                xhttp["extra"] = render_xhttp_extra(extra);
            }
            stream["xhttpSettings"] = xhttp;
        }
        TransportKind::Ws => {
            let mut ws = json!({
                "path": node.path.clone().unwrap_or_else(|| "/".to_string())
            });
            if let Some(host) = &node.host {
                ws["host"] = Value::String(host.clone());
            }
            stream["wsSettings"] = ws;
        }
        TransportKind::Grpc => {
            stream["grpcSettings"] = json!({
                "serviceName": node.path.clone().unwrap_or_default()
            });
        }
        TransportKind::Raw => {}
    }

    match node.tls.security.as_str() {
        "reality" => {
            let mut reality = json!({
                "serverName": node.tls.sni,
                "fingerprint": if node.tls.fingerprint.is_empty() { "chrome" } else { node.tls.fingerprint.as_str() },
                "publicKey": node.tls.public_key.clone().unwrap_or_default(),
                "shortId": node.tls.short_id.as_ref().map(|s| s.expose().to_string()).unwrap_or_default(),
                "spiderX": node.tls.spider_x.clone().unwrap_or_default()
            });
            if let Some(pq) = &node.tls.pq_mldsa65_verify {
                reality["mldsa65Verify"] = Value::String(pq.clone());
            }
            stream["realitySettings"] = reality;
        }
        "tls" => {
            let mut tls = json!({
                "serverName": if node.tls.sni.is_empty() { node.address.clone() } else { node.tls.sni.clone() },
                "fingerprint": if node.tls.fingerprint.is_empty() { "chrome" } else { node.tls.fingerprint.as_str() },
                "allowInsecure": node.tls.allow_insecure
            });
            if !node.tls.alpn.is_empty() {
                tls["alpn"] = json!(node.tls.alpn);
            }
            if let Some(pin) = &node.tls.pin_sha256 {
                if !pin.is_empty() {
                    tls["pinnedPeerCertSha256"] = Value::String(pin.clone());
                }
            }
            stream["tlsSettings"] = tls;
        }
        _ => {}
    }

    stream
}

/// Renders XHTTP `extra` JSON matching Xray-core's nested `downloadSettings` schema.
fn render_xhttp_extra(extra: &XhttpExtra) -> Value {
    let mut obj = Map::new();
    if !extra.headers.is_empty() {
        obj.insert("headers".into(), json!(extra.headers));
    }
    if let Some(v) = &extra.x_padding_bytes {
        obj.insert("xPaddingBytes".into(), Value::String(v.clone()));
    }
    if extra.x_padding_obfs_mode {
        obj.insert("xPaddingObfsMode".into(), Value::Bool(true));
    }
    if let Some(v) = &extra.x_padding_header {
        obj.insert("xPaddingHeader".into(), Value::String(v.clone()));
    }
    if let Some(v) = &extra.x_padding_key {
        obj.insert("xPaddingKey".into(), Value::String(v.clone()));
    }
    if let Some(v) = &extra.x_padding_method {
        obj.insert("xPaddingMethod".into(), Value::String(v.clone()));
    }
    if let Some(v) = &extra.x_padding_placement {
        obj.insert("xPaddingPlacement".into(), Value::String(v.clone()));
    }
    if let Some(v) = &extra.uplink_data_placement {
        obj.insert("uplinkDataPlacement".into(), Value::String(v.clone()));
    }
    if let Some(v) = &extra.uplink_data_key {
        obj.insert("uplinkDataKey".into(), Value::String(v.clone()));
    }
    if let Some(v) = &extra.uplink_data_header {
        obj.insert("uplinkDataHeader".into(), Value::String(v.clone()));
    }
    if let Some(v) = extra.uplink_chunk_size {
        obj.insert("uplinkChunkSize".into(), json!(v));
    }
    if extra.no_grpc_header {
        obj.insert("noGRPCHeader".into(), Value::Bool(true));
    }
    if extra.no_sse_header {
        obj.insert("noSSEHeader".into(), Value::Bool(true));
    }
    if let Some(v) = extra.sc_max_each_post_bytes {
        obj.insert("scMaxEachPostBytes".into(), json!(v));
    }
    if let Some(v) = extra.sc_min_posts_interval_ms {
        obj.insert("scMinPostsIntervalMs".into(), json!(v));
    }
    if let Some(v) = extra.sc_max_buffered_posts {
        obj.insert("scMaxBufferedPosts".into(), json!(v));
    }
    if let Some(v) = &extra.sc_stream_up_server_secs {
        obj.insert("scStreamUpServerSecs".into(), Value::String(v.clone()));
    }
    if let Some(xmux) = &extra.xmux {
        if !xmux.is_empty() {
            if let Ok(val) = serde_json::to_value(xmux) {
                obj.insert("xmux".into(), val);
            }
        }
    }
    if let Some(dl) = extra.download_settings.as_deref() {
        let sec = dl.security.clone().unwrap_or_else(|| "reality".into());
        let net = dl.network.clone().unwrap_or_else(|| "xhttp".into());
        let mut dl_obj = json!({
            "address": dl.address,
            "port": dl.port,
            "network": net,
            "security": sec,
            "sockopt": {
                "mark": 255
            }
        });
        let mut xhttp_dl = Map::new();
        if let Some(p) = &dl.path {
            xhttp_dl.insert("path".into(), Value::String(p.clone()));
        }
        if let Some(h) = &dl.host {
            xhttp_dl.insert("host".into(), Value::String(h.clone()));
        }
        if !xhttp_dl.is_empty() {
            dl_obj["xhttpSettings"] = Value::Object(xhttp_dl);
        }
        if sec == "reality" {
            dl_obj["realitySettings"] = json!({
                "serverName": dl.sni.clone().unwrap_or_default(),
                "fingerprint": dl.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
                "publicKey": dl.public_key.clone().unwrap_or_default(),
                "shortId": dl.short_id.as_ref().map(|s| s.expose().to_string()).unwrap_or_default()
            });
        } else if sec == "tls" {
            dl_obj["tlsSettings"] = json!({
                "serverName": dl.sni.clone().unwrap_or_else(|| dl.address.clone()),
                "fingerprint": dl.fingerprint.clone().unwrap_or_else(|| "chrome".into())
            });
        }
        obj.insert("downloadSettings".into(), dl_obj);
    }
    Value::Object(obj)
}

/// Returns the CLI arguments for validating a core JSON config without starting the proxy.
pub fn dry_run_args(engine: EngineKind, cfg_path: &Path) -> Vec<String> {
    let path_str = cfg_path.to_string_lossy().into_owned();
    match engine {
        EngineKind::XrayCore => vec!["run".into(), "-test".into(), "-config".into(), path_str],
        EngineKind::XrayRust => vec!["config".into(), "check".into(), "-config".into(), path_str],
    }
}

/// Builds engine-specific environment variables (`GOMEMLIMIT` for Go Xray-core, `XRAY_TUN_PROFILE` for Rust).
pub fn build_engine_env(config: &AppConfig) -> Vec<(String, String)> {
    match config.tuning.engine {
        EngineKind::XrayCore => vec![
            (
                "GOMEMLIMIT".into(),
                format!("{}MiB", config.tuning.go_mem_limit_mib),
            ),
            ("GOGC".into(), config.tuning.go_gc_percent.to_string()),
            ("GODEBUG".into(), "madvdontneed=1".into()),
            ("GOMAXPROCS".into(), config.tuning.go_max_procs.to_string()),
        ],
        EngineKind::XrayRust => vec![("XRAY_TUN_PROFILE".into(), "low-memory".into())],
    }
}

/// Resolves the executable path for the configured core.
pub fn engine_binary_path(config: &AppConfig) -> &str {
    match config.tuning.engine {
        EngineKind::XrayCore => &config.tuning.xray_bin_path,
        EngineKind::XrayRust => &config.tuning.xray_rust_bin_path,
    }
}

/// Supervised lifecycle controller for the active proxy core subprocess.
pub struct EngineSupervisor {
    runtime_dir: PathBuf,
    logs: Arc<LogRing>,
    state: Arc<Mutex<SupervisorState>>,
    lifecycle_lock: Arc<Mutex<()>>,
    status_tx: broadcast::Sender<CoreStatus>,
    restart_backoff: Duration,
}

#[derive(Clone)]
struct LastLaunch {
    bin_path: String,
    rendered: Value,
    env_vars: Vec<(String, String)>,
    secrets: Vec<String>,
    engine: EngineKind,
}

struct SupervisorState {
    status: CoreStatus,
    active_engine: EngineKind,
    child: Option<Child>,
    started_at: Option<Instant>,
    crash_times: VecDeque<Instant>,
    last_error: Option<String>,
    generation: u64,
    last_launch: Option<LastLaunch>,
}

impl EngineSupervisor {
    pub fn new(runtime_dir: impl Into<PathBuf>, logs: Arc<LogRing>) -> Result<Self, CoreError> {
        let runtime_dir = runtime_dir.into();
        fs::create_dir_all(&runtime_dir)?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
        reap_stale_core_pid(&runtime_dir);
        let (status_tx, _) = broadcast::channel(32);
        Ok(Self {
            runtime_dir,
            logs,
            state: Arc::new(Mutex::new(SupervisorState {
                status: CoreStatus::Stopped,
                active_engine: EngineKind::XrayCore,
                child: None,
                started_at: None,
                crash_times: VecDeque::new(),
                last_error: None,
                generation: 0,
                last_launch: None,
            })),
            lifecycle_lock: Arc::new(Mutex::new(())),
            status_tx,
            restart_backoff: Duration::from_secs(1),
        })
    }

    pub fn set_restart_backoff_for_test(&mut self, backoff: Duration) {
        self.restart_backoff = backoff;
    }

    pub fn logs(&self) -> Arc<LogRing> {
        Arc::clone(&self.logs)
    }

    pub fn subscribe_status(&self) -> broadcast::Receiver<CoreStatus> {
        self.status_tx.subscribe()
    }

    /// Returns a thread-safe snapshot of supervisor status.
    pub async fn snapshot(&self) -> SupervisorSnapshot {
        let mut st = self.state.lock().await;
        prune_crashes(&mut st.crash_times);
        let pid = st.child.as_ref().and_then(Child::id);
        let uptime_secs = st.started_at.map(|t| t.elapsed().as_secs());
        SupervisorSnapshot {
            status: st.status,
            active_engine: st.active_engine,
            pid,
            uptime_secs,
            crash_count_60s: st.crash_times.len(),
            last_error: st.last_error.clone(),
        }
    }

    /// Validates a rendered config via `xray run -test -config` or `xray-rust config check -config`.
    pub async fn validate_dry_run(
        &self,
        engine: EngineKind,
        bin_path: &str,
        core_json: &Value,
        env_vars: &[(String, String)],
        secrets: &[&str],
    ) -> Result<(), CoreError> {
        if !Path::new(bin_path).exists() {
            return Err(CoreError::Engine(format!(
                "engine binary '{bin_path}' not found"
            )));
        }

        let seq = DRY_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_cfg = self
            .runtime_dir
            .join(format!("dry_run_{}_{seq}.json", std::process::id()));
        let bytes = serde_json::to_vec_pretty(core_json)?;
        atomic_write_0600(&tmp_cfg, &bytes)?;

        let mut cmd = Command::new(bin_path);
        for arg in dry_run_args(engine, &tmp_cfg) {
            cmd.arg(arg);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        for (k, v) in env_vars {
            cmd.env(k, v);
        }

        let res = tokio::time::timeout(DRY_RUN_TIMEOUT, cmd.output()).await;
        let _ = fs::remove_file(&tmp_cfg);

        let output = res
            .map_err(|_| CoreError::Engine("engine dry-run validation timed out".into()))?
            .map_err(|e| CoreError::Engine(format!("failed to execute '{bin_path}': {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let raw_err = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            let clean = redact_log_line(raw_err, secrets);
            return Err(CoreError::Engine(format!(
                "core dry-run rejected config: {clean}"
            )));
        }
        Ok(())
    }

    /// Starts or restarts the supervised core binary with rendered configuration.
    pub async fn start_or_restart(
        &self,
        config: &AppConfig,
        effective_tproxy: TproxyMode,
        dry_run: bool,
    ) -> Result<(), CoreError> {
        let _guard = self.lifecycle_lock.lock().await;
        let Some(node) = config.active_node() else {
            return Err(CoreError::Engine(
                "cannot start core: no active node selected".into(),
            ));
        };

        let rendered = render_core_config(config, node, effective_tproxy)?;
        let bin_path = engine_binary_path(config).to_string();
        let env_vars = build_engine_env(config);
        let secrets: Vec<String> = config
            .all_secrets()
            .into_iter()
            .map(ToString::to_string)
            .collect();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

        if dry_run {
            self.validate_dry_run(
                config.tuning.engine,
                &bin_path,
                &rendered,
                &env_vars,
                &secret_refs,
            )
            .await?;
        } else if !Path::new(&bin_path).exists() {
            return Err(CoreError::Engine(format!(
                "engine binary '{bin_path}' not found"
            )));
        }

        self.stop_locked().await;

        let launch = LastLaunch {
            bin_path,
            rendered,
            env_vars,
            secrets,
            engine: config.tuning.engine,
        };
        if let Some(gen) = spawn_child_into_state(
            &self.runtime_dir,
            &self.state,
            &self.logs,
            &self.status_tx,
            &launch,
            None,
        )
        .await?
        {
            self.spawn_watchdog(gen);
        }
        Ok(())
    }

    /// Gracefully stops the running subprocess (SIGTERM followed by kill if needed).
    pub async fn stop(&self) {
        let _guard = self.lifecycle_lock.lock().await;
        self.stop_locked().await;
    }

    async fn stop_locked(&self) {
        let mut child_opt = {
            let mut st = self.state.lock().await;
            st.generation += 1;
            if st.status != CoreStatus::SafeMode {
                st.status = CoreStatus::Stopped;
            }
            st.started_at = None;
            st.child.take()
        };

        if let Some(mut child) = child_opt.take() {
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
            }
            let exited = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            if exited.is_err() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        let _ = fs::remove_file(self.runtime_dir.join("core.pid"));
        let _ = self.status_tx.send(CoreStatus::Stopped);
    }

    /// Clears SafeMode crash counter after manual operator acknowledgement.
    pub async fn clear_safe_mode(&self) {
        let mut st = self.state.lock().await;
        st.crash_times.clear();
        if st.status == CoreStatus::SafeMode {
            st.status = CoreStatus::Stopped;
        }
        st.last_error = None;
    }

    fn spawn_watchdog(&self, initial_gen: u64) {
        let runtime_dir = self.runtime_dir.clone();
        let state = Arc::clone(&self.state);
        let lifecycle_lock = Arc::clone(&self.lifecycle_lock);
        let logs = Arc::clone(&self.logs);
        let status_tx = self.status_tx.clone();
        let backoff = self.restart_backoff;

        tokio::spawn(async move {
            let mut expected_gen = initial_gen;
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                enum WatchAction {
                    None,
                    Restart(LastLaunch),
                    Stop { safe_mode: bool, err: String },
                }

                let action = {
                    let mut st = state.lock().await;
                    if st.generation != expected_gen {
                        return;
                    }
                    let Some(child) = st.child.as_mut() else {
                        return;
                    };
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            st.child = None;
                            st.started_at = None;
                            st.crash_times.push_back(Instant::now());
                            prune_crashes(&mut st.crash_times);
                            let err = format!("core exited unexpectedly with {status}");
                            st.last_error = Some(err.clone());
                            if st.crash_times.len() >= CRASH_LIMIT {
                                st.status = CoreStatus::SafeMode;
                                WatchAction::Stop {
                                    safe_mode: true,
                                    err,
                                }
                            } else if let Some(launch) = st.last_launch.clone() {
                                st.status = CoreStatus::Starting;
                                WatchAction::Restart(launch)
                            } else {
                                st.status = CoreStatus::Stopped;
                                WatchAction::Stop {
                                    safe_mode: false,
                                    err,
                                }
                            }
                        }
                        Ok(None) => WatchAction::None,
                        Err(e) => {
                            st.last_error = Some(format!("wait error: {e}"));
                            WatchAction::None
                        }
                    }
                };

                match action {
                    WatchAction::None => {}
                    WatchAction::Stop { safe_mode, err } => {
                        logs.push(&err, &[]).await;
                        if safe_mode {
                            logs.push(
                                "entered SafeMode after >=3 core crashes within 60s; manual action required",
                                &[],
                            )
                            .await;
                            let _ = status_tx.send(CoreStatus::SafeMode);
                        } else {
                            let _ = status_tx.send(CoreStatus::Stopped);
                        }
                        return;
                    }
                    WatchAction::Restart(launch) => {
                        logs.push("core exited unexpectedly; restarting after backoff", &[])
                            .await;
                        let _ = status_tx.send(CoreStatus::Starting);
                        tokio::time::sleep(backoff).await;
                        let _life = lifecycle_lock.lock().await;
                        let still_valid = {
                            let st = state.lock().await;
                            st.generation == expected_gen
                        };
                        if !still_valid {
                            return;
                        }
                        match spawn_child_into_state(
                            &runtime_dir,
                            &state,
                            &logs,
                            &status_tx,
                            &launch,
                            Some(expected_gen),
                        )
                        .await
                        {
                            Ok(Some(new_gen)) => {
                                expected_gen = new_gen;
                            }
                            Ok(None) => return,
                            Err(e) => {
                                logs.push(&format!("core restart failed: {e}"), &[]).await;
                                let mut st = state.lock().await;
                                if st.generation == expected_gen {
                                    st.status = CoreStatus::SafeMode;
                                    let _ = status_tx.send(CoreStatus::SafeMode);
                                }
                                return;
                            }
                        }
                    }
                }
            }
        });
    }
}

fn reap_stale_core_pid(runtime_dir: &Path) {
    let pid_path = runtime_dir.join("core.pid");
    let Ok(raw) = fs::read_to_string(&pid_path) else {
        return;
    };
    if let Ok(pid) = raw.trim().parse::<i32>() {
        if pid > 1 {
            let comm_path = format!("/proc/{pid}/comm");
            if let Ok(comm) = fs::read_to_string(&comm_path) {
                let lc = comm.trim().to_ascii_lowercase();
                if lc.starts_with("xray") {
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                    }
                    std::thread::sleep(Duration::from_millis(120));
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
        }
    }
    let _ = fs::remove_file(pid_path);
}

async fn spawn_child_into_state(
    runtime_dir: &Path,
    state: &Arc<Mutex<SupervisorState>>,
    logs: &Arc<LogRing>,
    status_tx: &broadcast::Sender<CoreStatus>,
    launch: &LastLaunch,
    expected_gen: Option<u64>,
) -> Result<Option<u64>, CoreError> {
    let cfg_path = runtime_dir.join("core.json");
    let bytes = serde_json::to_vec_pretty(&launch.rendered)?;
    atomic_write_0600(&cfg_path, &bytes)?;

    let mut cmd = Command::new(&launch.bin_path);
    cmd.arg("run")
        .arg("-config")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    unsafe {
        // Ensure abrupt vilyrd abort/SIGKILL terminates the supervised core so ports never stay orphaned.
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    for (k, v) in &launch.env_vars {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::Engine(format!("spawn '{}' failed: {e}", launch.bin_path)))?;

    let mut st = state.lock().await;
    if let Some(exp) = expected_gen {
        if st.generation != exp {
            let _ = child.kill().await;
            return Ok(None);
        }
    }

    if let Some(pid) = child.id() {
        let _ = atomic_write_0600(&runtime_dir.join("core.pid"), pid.to_string().as_bytes());
    }
    if let Some(stdout) = child.stdout.take() {
        spawn_log_pump(stdout, Arc::clone(logs), launch.secrets.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_log_pump(stderr, Arc::clone(logs), launch.secrets.clone());
    }

    st.generation += 1;
    st.status = CoreStatus::Running;
    st.active_engine = launch.engine;
    st.child = Some(child);
    st.started_at = Some(Instant::now());
    st.last_error = None;
    st.last_launch = Some(launch.clone());
    let _ = status_tx.send(CoreStatus::Running);
    Ok(Some(st.generation))
}

fn prune_crashes(times: &mut VecDeque<Instant>) {
    let now = Instant::now();
    while let Some(front) = times.front() {
        if now.duration_since(*front) > CRASH_WINDOW {
            times.pop_front();
        } else {
            break;
        }
    }
}

fn spawn_log_pump<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    reader: R,
    logs: Arc<LogRing>,
    secrets: Vec<String>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
            logs.push(&line, &refs).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EngineTuning, TlsSettings};
    use crate::secret::RedactedSecret;

    #[test]
    fn renders_vless_xhttp_and_hy2_configs_with_fwmark_255() {
        let mut cfg = AppConfig::default();
        cfg.tuning.buffer_size_kib = 64;
        let node = NodeConfig {
            id: "n1".into(),
            name: "XHTTP".into(),
            protocol: ProtocolKind::Vless,
            address: "198.51.100.1".into(),
            port: 443,
            secret: RedactedSecret::new("11111111-1111-1111-1111-111111111111"),
            transport: TransportKind::Xhttp,
            xhttp_mode: Some(XhttpMode::PacketUp),
            path: Some("/up".into()),
            host: Some("edge.example.com".into()),
            xhttp_extra: Some(XhttpExtra {
                download_settings: Some(Box::new(crate::config::DownloadSettings {
                    address: "dl.example.com".into(),
                    port: 443,
                    network: Some("xhttp".into()),
                    security: Some("reality".into()),
                    path: Some("/dl".into()),
                    host: Some("dl.example.com".into()),
                    sni: Some("www.google.com".into()),
                    fingerprint: Some("chrome".into()),
                    public_key: Some("dlpbk".into()),
                    short_id: Some(RedactedSecret::new("dl-sid-secret")),
                })),
                ..XhttpExtra::default()
            }),
            tls: TlsSettings {
                security: "reality".into(),
                sni: "www.google.com".into(),
                fingerprint: "chrome".into(),
                public_key: Some("pbk".into()),
                short_id: Some(RedactedSecret::new("aa")),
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
        };

        let val = render_core_config(&cfg, &node, TproxyMode::Redirect).expect("render");
        assert_eq!(val["log"]["access"], "none");
        assert_eq!(val["log"]["loglevel"], "warning");
        assert_eq!(val["inbounds"][0]["listen"], "::");
        assert_eq!(val["policy"]["levels"]["0"]["bufferSize"], 64);
        assert_eq!(
            val["inbounds"][0]["streamSettings"]["sockopt"]["tproxy"],
            "redirect"
        );
        assert_eq!(val["outbounds"][0]["streamSettings"]["network"], "xhttp");
        assert_eq!(
            val["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],
            "packet-up"
        );
        let dl =
            &val["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"];
        assert_eq!(dl["xhttpSettings"]["path"], "/dl");
        assert_eq!(dl["realitySettings"]["shortId"], "dl-sid-secret");
        assert_eq!(dl["sockopt"]["mark"], 255);
        assert_eq!(
            val["outbounds"][0]["streamSettings"]["sockopt"]["mark"],
            255
        );
        assert_eq!(
            val["outbounds"][1]["streamSettings"]["sockopt"]["mark"],
            255
        );

        // Verify Hysteria2 ALPN h3 default + finalmask Salamander/brutal + pinSHA256
        let hy2 = NodeConfig {
            id: "hy".into(),
            name: "HY2".into(),
            protocol: ProtocolKind::Hysteria2,
            address: "198.51.100.2".into(),
            port: 8443,
            secret: RedactedSecret::new("pw"),
            transport: TransportKind::Raw,
            xhttp_mode: None,
            path: None,
            host: None,
            xhttp_extra: None,
            tls: TlsSettings {
                security: "tls".into(),
                sni: "hy.example.com".into(),
                pin_sha256: Some("deadbeef".into()),
                ..TlsSettings::default()
            },
            hy2_obfs: Some("salamander".into()),
            hy2_obfs_password: Some(RedactedSecret::new("obfs-pw")),
            hy2_up_mbps: Some(100),
            hy2_down_mbps: Some(250),
            subscription_id: None,
            latency_ms: None,
            last_probe_ok: None,
            last_probe_error: None,
            guardrail_warnings: Vec::new(),
        };
        let hy_val = render_core_config(&cfg, &hy2, TproxyMode::Redirect).expect("render hy2");
        assert_eq!(
            hy_val["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"],
            json!(["h3"])
        );
        assert_eq!(
            hy_val["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            "deadbeef"
        );
        assert_eq!(
            hy_val["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["type"],
            "salamander"
        );
        assert_eq!(
            hy_val["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"]["brutalUp"],
            "100 mbps"
        );

        assert_eq!(
            dry_run_args(EngineKind::XrayCore, Path::new("/tmp/a.json")),
            vec!["run", "-test", "-config", "/tmp/a.json"]
        );
        assert_eq!(
            dry_run_args(EngineKind::XrayRust, Path::new("/tmp/a.json")),
            vec!["config", "check", "-config", "/tmp/a.json"]
        );
    }

    #[test]
    fn builds_correct_env_for_both_engines() {
        let mut cfg = AppConfig {
            tuning: EngineTuning::default(),
            ..AppConfig::default()
        };
        let go_env = build_engine_env(&cfg);
        assert!(go_env.contains(&("GOMEMLIMIT".into(), "40MiB".into())));
        assert!(go_env.contains(&("GOGC".into(), "50".into())));
        assert!(go_env.contains(&("GODEBUG".into(), "madvdontneed=1".into())));

        cfg.tuning.engine = EngineKind::XrayRust;
        let rs_env = build_engine_env(&cfg);
        assert_eq!(
            rs_env,
            vec![("XRAY_TUN_PROFILE".into(), "low-memory".into())]
        );
    }

    #[test]
    fn xray_rust_rejects_redirect_mode_and_accepts_tproxy() {
        let mut cfg = AppConfig::default();
        cfg.tuning.engine = EngineKind::XrayRust;
        let node = crate::parser::parse_node_uri(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=xhttp&security=reality&sni=example.com&pbk=ABC#t",
        )
        .expect("vless");

        let rs_redirect_err = render_core_config(&cfg, &node, TproxyMode::Redirect)
            .expect_err("xray-rust must reject Redirect mode");
        assert!(rs_redirect_err.to_string().contains("TPROXY"));

        let rs_tproxy = render_core_config(&cfg, &node, TproxyMode::Tproxy)
            .expect("xray-rust accepts Tproxy mode");
        assert_eq!(
            rs_tproxy["inbounds"][0]["streamSettings"]["sockopt"]["tproxy"],
            "tproxy"
        );
    }

    #[test]
    fn builds_sni_routing_with_trie_specificity_and_bypass_ru_direct() {
        let mut cfg = AppConfig::default();
        cfg.routing.preset = RoutingPreset::BypassRu;
        cfg.routing.custom_rules = vec![
            crate::config::CustomRule {
                id: "r1".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "*.Example.COM.".into(),
                action: RuleAction::Proxy,
                comment: None,
            },
            crate::config::CustomRule {
                id: "r2".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "sub.example.com".into(),
                action: RuleAction::Direct,
                comment: None,
            },
            crate::config::CustomRule {
                id: "r3".into(),
                kind: RuleKind::DomainExact,
                pattern: "api.sub.example.com".into(),
                action: RuleAction::Block,
                comment: None,
            },
            crate::config::CustomRule {
                id: "r4".into(),
                kind: RuleKind::DomainSuffix,
                pattern: "blocked-in-ru.ru".into(),
                action: RuleAction::Proxy,
                comment: None,
            },
            crate::config::CustomRule {
                id: "r5".into(),
                kind: RuleKind::Cidr,
                pattern: "1.1.1.0/24".into(),
                action: RuleAction::Direct,
                comment: None,
            },
        ];

        let routing = build_xray_routing(&cfg);
        let rules = routing["rules"].as_array().expect("rules array");
        // Exact rule (api.sub.example.com) first -> block
        assert_eq!(rules[0]["outboundTag"], "block");
        assert_eq!(rules[0]["domain"], json!(["full:api.sub.example.com"]));
        assert_eq!(rules[0]["inboundTag"], json!(["redir-in"]));
        // 3-label suffixes follow before 2-label example.com (matches DomainTrie!)
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[1]["domain"], json!(["domain:sub.example.com"]));
        assert_eq!(rules[2]["outboundTag"], "proxy");
        assert_eq!(
            rules[2]["domain"],
            json!(["domain:blocked-in-ru.ru", "domain:example.com"])
        );
        // BypassRu auto direct comes AFTER custom rules
        assert_eq!(rules[3]["outboundTag"], "direct");
        assert_eq!(rules[3]["domain"], json!(["domain:ru", "domain:xn--p1ai"]));
        // Catch-all covers both redir-in and socks-in
        assert_eq!(rules[4]["outboundTag"], "proxy");
        assert_eq!(rules[4]["inboundTag"], json!(["redir-in", "socks-in"]));

        // SelectiveRefilter does NOT emit automatic domain:ru -> direct
        cfg.routing.preset = RoutingPreset::SelectiveRefilter;
        let sel = build_xray_routing(&cfg);
        let sel_str = sel.to_string();
        assert!(!sel_str.contains("\"domain:ru\""));
        assert!(sel_str.contains("domain:example.com"));

        // Duplicate (DomainExact, "dup.example.com") uses last-rule-wins, and >253-char / empty-label
        // patterns are ignored just like DomainTrie::normalize_domain.
        let overlong = format!("{}.com", "a".repeat(251));
        cfg.routing.custom_rules = vec![
            crate::config::CustomRule {
                id: "d1".into(),
                kind: RuleKind::DomainExact,
                pattern: "dup.example.com".into(),
                action: RuleAction::Direct,
                comment: None,
            },
            crate::config::CustomRule {
                id: "d2".into(),
                kind: RuleKind::DomainExact,
                pattern: "DUP.EXAMPLE.COM".into(),
                action: RuleAction::Proxy,
                comment: None,
            },
            crate::config::CustomRule {
                id: "bad1".into(),
                kind: RuleKind::DomainSuffix,
                pattern: overlong,
                action: RuleAction::Direct,
                comment: None,
            },
            crate::config::CustomRule {
                id: "bad2".into(),
                kind: RuleKind::DomainExact,
                pattern: "a..b.com".into(),
                action: RuleAction::Block,
                comment: None,
            },
        ];
        let dup_routing = build_xray_routing(&cfg);
        let dup_rules = dup_routing["rules"].as_array().expect("dup rules");
        assert_eq!(dup_rules.len(), 2);
        assert_eq!(dup_rules[0]["outboundTag"], "proxy");
        assert_eq!(dup_rules[0]["domain"], json!(["full:dup.example.com"]));
        assert_eq!(dup_rules[1]["outboundTag"], "proxy");
        assert_eq!(dup_rules[1]["inboundTag"], json!(["redir-in", "socks-in"]));
    }

    #[tokio::test]
    async fn supervisor_auto_restarts_and_enters_safe_mode_after_three_crashes() {
        let dir = std::env::temp_dir().join(format!("vilyr_sup_test_{}", std::process::id()));
        let logs = Arc::new(LogRing::new());
        let mut sup = EngineSupervisor::new(&dir, logs).expect("sup");
        sup.set_restart_backoff_for_test(Duration::from_millis(30));
        let mut status_rx = sup.subscribe_status();

        let mut cfg = AppConfig::default();
        cfg.tuning.xray_bin_path = "/bin/false".into();
        let node = NodeConfig {
            id: "n1".into(),
            name: "n1".into(),
            protocol: ProtocolKind::Vless,
            address: "127.0.0.1".into(),
            port: 443,
            secret: RedactedSecret::new("11111111-1111-1111-1111-111111111111"),
            transport: TransportKind::Raw,
            xhttp_mode: None,
            path: None,
            host: None,
            xhttp_extra: None,
            tls: TlsSettings::default(),
            hy2_obfs: None,
            hy2_obfs_password: None,
            hy2_up_mbps: None,
            hy2_down_mbps: None,
            subscription_id: None,
            latency_ms: None,
            last_probe_ok: None,
            last_probe_error: None,
            guardrail_warnings: Vec::new(),
        };
        cfg.nodes.push(node);
        cfg.active_node_id = Some("n1".into());

        // Launch ONCE; watchdog automatically restarts through 3 crashes and enters SafeMode.
        sup.start_or_restart(&cfg, TproxyMode::Redirect, false)
            .await
            .expect("spawn false");

        let reached_safe = tokio::time::timeout(Duration::from_secs(3), async {
            while let Ok(st) = status_rx.recv().await {
                if st == CoreStatus::SafeMode {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(reached_safe, "expected SafeMode broadcast from watchdog");

        let snap = sup.snapshot().await;
        assert_eq!(snap.status, CoreStatus::SafeMode);
        assert_eq!(snap.crash_count_60s, 3);
        let _ = fs::remove_dir_all(dir);
    }
}
