use crate::auth::{extract_session_cookie, SessionInfo, SessionStatusView, SESSION_COOKIE_NAME};
use crate::error::WebError;
use crate::rollback::RollbackStatusView;
use crate::sse::SseMessage;
use crate::state::{
    engine_compatible_with_mode, node_compatible_with_config, validate_bin_path, validate_tuning,
    AppState,
};
use crate::telemetry::{
    collect_telemetry, discover_lan_devices, LanDevice, SystemTelemetry, TelemetrySummary,
};
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio_stream::wrappers::ReceiverStream;
use vilyr_core::config::now_unix_secs;
use vilyr_core::{
    build_engine_env, build_xray_routing, engine_binary_path, evaluate_guardrails,
    fetch_text_limited, mask_url_secrets, parse_subscription_payload, probe_tcp_latency,
    probe_url_via_socks5, redact_log_line, render_core_config, validate_node, AccessSettings,
    AppConfig, CoreStatus, CustomRule, DeviceMode, DeviceRule, EngineKind, EngineTuning,
    NodeConfig, ProxyProbeResult, RoutingConfig, RoutingPreset, RuleAction, RuleKind, SnapshotMeta,
    SubscriptionConfig, SupervisorSnapshot, TproxyMode,
};
use vilyr_routing::{
    is_valid_mac, FirewallBackend, KernelCapabilities, RouteTraceResult, RoutingState, SysctlState,
};

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_id(prefix: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{}_{seq}", now_unix_secs())
}

async fn with_security_headers(mut resp: Response) -> Response {
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    hdrs.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'",
        ),
    );
    resp
}

/// Constructs the complete Axum [`Router`] with REST API, SSE stream, and optional embedded UI.
pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/auth/session", get(auth_session))
        .route("/auth/setup", post(auth_setup))
        .route("/auth/login", post(auth_login))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/password", put(auth_password))
        .route("/status", get(get_status))
        .route("/bypass", post(set_bypass))
        .route("/activation/confirm", post(confirm_activation))
        .route("/activation/revert", post(revert_activation))
        .route("/activation/probe", post(probe_activation))
        .route("/nodes", get(list_nodes).post(add_node))
        .route("/nodes/parse", post(parse_nodes_handler))
        .route("/nodes/import-uri", post(import_uri_handler))
        .route("/nodes/probe-all", post(probe_all_nodes))
        .route("/nodes/{id}", put(update_node).delete(delete_node))
        .route("/nodes/{id}/probe", post(probe_single_node))
        .route("/nodes/{id}/activate", post(activate_node))
        .route("/subscriptions", post(add_subscription))
        .route("/subscriptions/{id}/sync", post(sync_subscription))
        .route(
            "/subscriptions/{id}",
            put(update_subscription).delete(delete_subscription),
        )
        .route("/routing", get(get_routing))
        .route("/routing/preset", put(update_preset))
        .route("/routing/refilter/sync", post(sync_refilter))
        .route("/routing/refilter/schedule", put(update_refilter_schedule))
        .route("/routing/rules", post(add_custom_rule))
        .route("/routing/rules/{id}", delete(delete_custom_rule))
        .route("/routing/devices/{mac}", put(update_device_rule))
        .route("/routing/trace", post(trace_route_handler))
        .route("/engine", get(get_engine))
        .route("/engine/switch", post(switch_engine))
        .route("/engine/tuning", put(update_engine_tuning))
        .route("/core/restart", post(restart_core))
        .route("/system/sysctl", get(get_sysctl).put(update_sysctl))
        .route(
            "/system/snapshots",
            get(list_snapshots).post(create_snapshot),
        )
        .route("/system/snapshots/{id}/restore", post(restore_snapshot))
        .route("/system/export", get(export_config))
        .route("/system/import", post(import_config))
        .route("/system/access", put(update_access))
        .route("/diagnostics/telemetry", get(get_telemetry))
        .route("/diagnostics/telemetry/summary", get(get_telemetry_summary))
        .route("/diagnostics/self-check", post(run_self_check))
        .route("/diagnostics/bundle", get(get_diagnostic_bundle))
        .route("/logs", get(get_recent_logs))
        .route("/events", get(sse_events));

    Router::new()
        .nest("/api/v1", api)
        .fallback(serve_ui_fallback)
        .layer(axum::middleware::map_response(with_security_headers))
        .with_state(state)
}

fn peer_ip_from(conn: Option<Extension<ConnectInfo<SocketAddr>>>) -> Option<IpAddr> {
    conn.map(|Extension(ConnectInfo(addr))| addr.ip())
}

async fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<SessionInfo, WebError> {
    let cookie_hdr = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let token = extract_session_cookie(cookie_hdr);
    let csrf = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
    state
        .auth
        .authenticate(token.as_deref(), csrf, require_csrf)
        .await
}

fn build_session_cookie_header(token: &str) -> Result<HeaderValue, WebError> {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/"
    ))
    .map_err(|e| WebError::Internal(e.to_string()))
}

// --- Auth Handlers ---

async fn auth_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<SessionStatusView> {
    let initialized = state.auth.is_initialized().await;
    let cookie_hdr = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let token = extract_session_cookie(cookie_hdr);
    match state.auth.authenticate(token.as_deref(), None, false).await {
        Ok(sess) => Json(SessionStatusView {
            initialized,
            authenticated: true,
            username: Some(sess.username),
            csrf_token: Some(sess.csrf_token),
        }),
        Err(_) => Json(SessionStatusView {
            initialized,
            authenticated: false,
            username: None,
            csrf_token: None,
        }),
    }
}

#[derive(Deserialize)]
struct AuthCredentialsReq {
    username: String,
    password: String,
}

async fn auth_setup(
    State(state): State<AppState>,
    conn: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<AuthCredentialsReq>,
) -> Result<Response, WebError> {
    let ip = peer_ip_from(conn);
    let (sid, info) = state
        .auth
        .setup_initial(ip, &req.username, &req.password)
        .await?;
    let mut resp = Json(SessionStatusView {
        initialized: true,
        authenticated: true,
        username: Some(info.username),
        csrf_token: Some(info.csrf_token),
    })
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie_header(&sid)?);
    Ok(resp)
}

async fn auth_login(
    State(state): State<AppState>,
    conn: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<AuthCredentialsReq>,
) -> Result<Response, WebError> {
    let ip = peer_ip_from(conn);
    let (sid, info) = state.auth.login(ip, &req.username, &req.password).await?;
    let mut resp = Json(SessionStatusView {
        initialized: true,
        authenticated: true,
        username: Some(info.username),
        csrf_token: Some(info.csrf_token),
    })
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie_header(&sid)?);
    Ok(resp)
}

async fn auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let cookie_hdr = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let token = extract_session_cookie(cookie_hdr);
    state.auth.logout(token.as_deref()).await;
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("vilyr_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(resp)
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

async fn auth_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Result<Response, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    state
        .auth
        .change_password(&req.current_password, &req.new_password)
        .await?;
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("vilyr_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(resp)
}

// --- Status & Safety ---

#[derive(Serialize)]
struct StatusResponse {
    bypass_enabled: bool,
    active_node_id: Option<String>,
    active_node: Option<NodeConfig>,
    supervisor: SupervisorSnapshot,
    rollback: RollbackStatusView,
    effective_tproxy_mode: TproxyMode,
    kernel_caps: KernelCapabilitiesView,
    access: AccessSettings,
}

#[derive(Serialize)]
struct KernelCapabilitiesView {
    backend: FirewallBackend,
    has_nft_core: bool,
    has_nft_redir: bool,
    has_nft_tproxy: bool,
    has_nft_socket: bool,
    has_nft_fib: bool,
    has_iptables: bool,
    has_ipset: bool,
    has_xt_tproxy: bool,
    has_xt_socket: bool,
    has_xt_addrtype: bool,
}

impl KernelCapabilitiesView {
    fn from_state(k: &KernelCapabilities, backend: FirewallBackend) -> Self {
        Self {
            backend,
            has_nft_core: k.has_nft_core,
            has_nft_redir: k.has_nft_redir,
            has_nft_tproxy: k.has_nft_tproxy,
            has_nft_socket: k.has_nft_socket,
            has_nft_fib: k.has_nft_fib,
            has_iptables: k.has_iptables,
            has_ipset: k.has_ipset,
            has_xt_tproxy: k.has_xt_tproxy,
            has_xt_socket: k.has_xt_socket,
            has_xt_addrtype: k.has_xt_addrtype,
        }
    }
}

async fn get_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let cfg = state.config.read().await.clone();
    let sup = state.supervisor.snapshot().await;
    let rollback = state.rollback.lock().await.status();
    let active_node = cfg.active_node().cloned();
    Ok(Json(StatusResponse {
        bypass_enabled: cfg.bypass_enabled,
        active_node_id: cfg.active_node_id.clone(),
        active_node,
        supervisor: sup,
        rollback,
        effective_tproxy_mode: state.effective_tproxy_mode(&cfg),
        kernel_caps: KernelCapabilitiesView::from_state(&state.kernel_caps, state.firewall_backend),
        access: cfg.access,
    }))
}

#[derive(Deserialize)]
struct BypassReq {
    enabled: bool,
}

async fn set_bypass(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BypassReq>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    if state.rollback.lock().await.confirm() {
        state.sse.publish(SseMessage::Rollback {
            pending: false,
            remaining_secs: 0,
            reason: None,
        });
    }
    let mut new_cfg = state.config.read().await.clone();
    new_cfg.bypass_enabled = req.enabled;
    state.restore_config_and_core(new_cfg).await?;
    Ok(Json(serde_json::json!({ "bypass_enabled": req.enabled })))
}

async fn confirm_activation(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RollbackStatusView>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    {
        let mut rb = state.rollback.lock().await;
        rb.confirm();
    }
    let view = state.rollback.lock().await.status();
    state.sse.publish(SseMessage::Rollback {
        pending: view.pending,
        remaining_secs: 0,
        reason: None,
    });
    Ok(Json(view))
}

async fn revert_activation(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let taken = state.rollback.lock().await.take_manual_revert();
    if let Some((prev, _)) = taken {
        state.restore_config_and_core(prev).await?;
        state.sse.publish(SseMessage::Rollback {
            pending: false,
            remaining_secs: 0,
            reason: Some("reverted manually".into()),
        });
        Ok(Json(serde_json::json!({ "reverted": true })))
    } else {
        Ok(Json(serde_json::json!({ "reverted": false })))
    }
}

#[derive(Serialize)]
struct ActivationProbeReport {
    ok: bool,
    checks: Vec<ProxyProbeResult>,
    summary_ttfb_ms: u64,
    summary_bytes: usize,
    summary_speed_mbps: f64,
    error: Option<String>,
}

async fn probe_activation(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ActivationProbeReport>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let (bypass_enabled, socks_port, has_node) = {
        let cfg = state.config.read().await;
        (
            cfg.bypass_enabled,
            cfg.tuning.socks_port,
            cfg.active_node().is_some(),
        )
    };
    if bypass_enabled || !has_node {
        return Ok(Json(ActivationProbeReport {
            ok: false,
            checks: Vec::new(),
            summary_ttfb_ms: 0,
            summary_bytes: 0,
            summary_speed_mbps: 0.0,
            error: Some("bypass enabled or no active node selected".into()),
        }));
    }

    let sup = state.supervisor.snapshot().await;
    if sup.status != CoreStatus::Running {
        return Ok(Json(ActivationProbeReport {
            ok: false,
            checks: Vec::new(),
            summary_ttfb_ms: 0,
            summary_bytes: 0,
            summary_speed_mbps: 0.0,
            error: Some(format!("core is not running ({:?})", sup.status)),
        }));
    }

    let socks_addr = format!("127.0.0.1:{socks_port}");
    let fast = probe_url_via_socks5(
        "https://www.youtube.com/generate_204",
        &socks_addr,
        4096,
        Duration::from_secs(5),
    )
    .await;

    let mut heavy = probe_url_via_socks5(
        "https://www.youtube.com/",
        &socks_addr,
        512 * 1024,
        Duration::from_secs(8),
    )
    .await;
    if !heavy.ok {
        let cf = probe_url_via_socks5(
            "https://speed.cloudflare.com/__down?bytes=524288",
            &socks_addr,
            512 * 1024,
            Duration::from_secs(8),
        )
        .await;
        if cf.ok {
            heavy = cf;
        }
    }

    let ok = fast.ok && heavy.ok;
    let error = if ok {
        None
    } else {
        fast.error.clone().or_else(|| heavy.error.clone())
    };
    Ok(Json(ActivationProbeReport {
        ok,
        summary_ttfb_ms: fast.ttfb_ms,
        summary_bytes: heavy.bytes_read,
        summary_speed_mbps: heavy.speed_mbps,
        checks: vec![fast, heavy],
        error,
    }))
}

// --- Nodes & Subscriptions ---

#[derive(Serialize)]
struct NodesListResponse {
    active_node_id: Option<String>,
    nodes: Vec<NodeConfig>,
    subscriptions: Vec<SubscriptionConfig>,
}

async fn list_nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<NodesListResponse>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let cfg = state.config.read().await;
    Ok(Json(NodesListResponse {
        active_node_id: cfg.active_node_id.clone(),
        nodes: cfg.nodes.clone(),
        subscriptions: cfg.subscriptions.clone(),
    }))
}

#[derive(Deserialize)]
struct ParseNodesReq {
    raw: String,
}

async fn parse_nodes_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ParseNodesReq>,
) -> Result<Json<vilyr_core::ParseOutcome>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let tuning = state.config.read().await.tuning.clone();
    let mut outcome = parse_subscription_payload(&req.raw)?;
    for node in &mut outcome.nodes {
        node.guardrail_warnings = evaluate_guardrails(node, &tuning);
    }
    Ok(Json(outcome))
}

async fn import_uri_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ParseNodesReq>,
) -> Result<Json<vilyr_core::ParseOutcome>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let mut outcome = parse_subscription_payload(&req.raw)?;
    for node in &mut outcome.nodes {
        validate_node(node)?;
        node.guardrail_warnings = evaluate_guardrails(node, &cfg.tuning);
        while cfg.nodes.iter().any(|n| n.id == node.id) {
            node.id = next_id("node");
        }
        cfg.nodes.push(node.clone());
    }
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(outcome))
}

async fn add_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut node): Json<NodeConfig>,
) -> Result<Json<NodeConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    if node.id.trim().is_empty() {
        node.id = next_id("node");
    }
    validate_node(&node)?;
    let mut cfg = state.config.read().await.clone();
    if cfg.nodes.iter().any(|n| n.id == node.id) {
        return Err(WebError::BadRequest(format!(
            "node with id '{}' already exists",
            node.id
        )));
    }
    node.guardrail_warnings = evaluate_guardrails(&node, &cfg.tuning);
    cfg.nodes.push(node.clone());
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(node))
}

async fn update_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut updated): Json<NodeConfig>,
) -> Result<Json<NodeConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let pos = cfg
        .nodes
        .iter()
        .position(|n| n.id == id)
        .ok_or_else(|| WebError::NotFound(format!("node '{id}' not found")))?;

    updated.id = id.clone();
    updated.resolve_unchanged_secrets_from(&cfg.nodes[pos]);
    validate_node(&updated)?;
    updated.guardrail_warnings = evaluate_guardrails(&updated, &cfg.tuning);
    cfg.nodes[pos] = updated.clone();
    let is_active = cfg.active_node_id.as_deref() == Some(&id);
    let should_restart = is_active && !cfg.bypass_enabled;
    if should_restart {
        node_compatible_with_config(&cfg.nodes[pos], &cfg)?;
        let mode = state.effective_tproxy_mode(&cfg);
        state
            .supervisor
            .start_or_restart(&cfg, mode, state.dry_run_core_on_switch)
            .await?;
    }
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(updated))
}

async fn delete_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let before = cfg.nodes.len();
    cfg.nodes.retain(|n| n.id != id);
    if cfg.nodes.len() == before {
        return Err(WebError::NotFound(format!("node '{id}' not found")));
    }
    if cfg.active_node_id.as_deref() == Some(&id) {
        cfg.active_node_id = None;
        state.supervisor.stop().await;
    }
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(serde_json::json!({ "deleted": id })))
}

async fn probe_single_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<NodeConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let (addr, port) = {
        let cfg = state.config.read().await;
        let node = cfg
            .nodes
            .iter()
            .find(|n| n.id == id)
            .ok_or_else(|| WebError::NotFound(format!("node '{id}' not found")))?;
        (node.address.clone(), node.port)
    };

    let probe_res = probe_tcp_latency(&addr, port, Duration::from_secs(4)).await;

    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let idx = cfg
        .nodes
        .iter()
        .position(|n| n.id == id)
        .ok_or_else(|| WebError::NotFound(format!("node '{id}' not found")))?;

    match probe_res {
        Ok(ms) => {
            cfg.nodes[idx].latency_ms = Some(ms);
            cfg.nodes[idx].last_probe_ok = Some(true);
            cfg.nodes[idx].last_probe_error = None;
        }
        Err(e) => {
            cfg.nodes[idx].latency_ms = None;
            cfg.nodes[idx].last_probe_ok = Some(false);
            cfg.nodes[idx].last_probe_error = Some(e.to_string());
        }
    }
    let res = cfg.nodes[idx].clone();
    state.store.save(&cfg)?;
    *state.config.write().await = cfg;
    Ok(Json(res))
}

async fn probe_all_nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<NodeConfig>>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let targets: Vec<(String, String, u16)> = {
        let cfg = state.config.read().await;
        cfg.nodes
            .iter()
            .map(|n| (n.id.clone(), n.address.clone(), n.port))
            .collect()
    };

    let mut results = Vec::with_capacity(targets.len());
    for (id, addr, port) in targets {
        let probe = probe_tcp_latency(&addr, port, Duration::from_secs(3)).await;
        results.push((id, probe));
    }

    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    for (id, res) in results {
        if let Some(node) = cfg.nodes.iter_mut().find(|n| n.id == id) {
            match res {
                Ok(ms) => {
                    node.latency_ms = Some(ms);
                    node.last_probe_ok = Some(true);
                    node.last_probe_error = None;
                }
                Err(e) => {
                    node.latency_ms = None;
                    node.last_probe_ok = Some(false);
                    node.last_probe_error = Some(e.to_string());
                }
            }
        }
    }
    let list = cfg.nodes.clone();
    state.store.save(&cfg)?;
    *state.config.write().await = cfg;
    Ok(Json(list))
}

#[derive(Deserialize, Default)]
struct ActivateNodeReq {
    #[serde(default)]
    skip_rollback: bool,
}

async fn activate_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    req: Option<Json<ActivateNodeReq>>,
) -> Result<Json<RollbackStatusView>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let prev_cfg = state.config.read().await.clone();
    let node = prev_cfg
        .nodes
        .iter()
        .find(|n| n.id == id)
        .ok_or_else(|| WebError::NotFound(format!("node '{id}' not found")))?;
    node_compatible_with_config(node, &prev_cfg)?;
    engine_compatible_with_mode(
        prev_cfg.tuning.engine,
        state.effective_tproxy_mode(&prev_cfg),
    )?;

    let mut new_cfg = prev_cfg.clone();
    new_cfg.active_node_id = Some(id.clone());
    new_cfg.bypass_enabled = false;
    state.supervisor.clear_safe_mode().await;

    let skip_rollback = req.is_some_and(|r| r.skip_rollback);
    if skip_rollback {
        let mode = state.effective_tproxy_mode(&new_cfg);
        state
            .supervisor
            .start_or_restart(&new_cfg, mode, state.dry_run_core_on_switch)
            .await?;
        state.commit_config_and_routing(new_cfg).await?;
        Ok(Json(state.rollback.lock().await.status()))
    } else {
        let view = state
            .apply_with_rollback(prev_cfg, new_cfg, &format!("activate node {id}"), true)
            .await?;
        Ok(Json(view))
    }
}

#[derive(Deserialize)]
struct AddSubscriptionReq {
    name: String,
    url: String,
    #[serde(default = "default_auto_sync")]
    auto_sync_hours: u32,
}

fn default_auto_sync() -> u32 {
    24
}

async fn add_subscription(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddSubscriptionReq>,
) -> Result<Json<SubscriptionConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    if !req.url.starts_with("https://") && !req.url.starts_with("http://") {
        return Err(WebError::BadRequest(
            "subscription URL must use http:// or https://".into(),
        ));
    }
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let sub = SubscriptionConfig {
        id: next_id("sub"),
        name: req.name.trim().to_string(),
        url: req.url.trim().to_string(),
        last_sync_ts: None,
        last_error: None,
        node_count: 0,
        auto_sync_hours: req.auto_sync_hours.min(168),
    };
    cfg.subscriptions.push(sub.clone());
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(sub))
}

#[derive(Deserialize)]
struct UpdateSubscriptionReq {
    #[serde(default)]
    name: Option<String>,
    auto_sync_hours: u32,
}

async fn update_subscription(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateSubscriptionReq>,
) -> Result<Json<SubscriptionConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    if req.auto_sync_hours > 168 {
        return Err(WebError::BadRequest(
            "auto_sync_hours must be 0..=168".into(),
        ));
    }
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let sub_idx = cfg
        .subscriptions
        .iter()
        .position(|s| s.id == id)
        .ok_or_else(|| WebError::NotFound(format!("subscription '{id}' not found")))?;
    if let Some(name) = req.name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            cfg.subscriptions[sub_idx].name = trimmed.to_string();
        }
    }
    cfg.subscriptions[sub_idx].auto_sync_hours = req.auto_sync_hours;
    let updated = cfg.subscriptions[sub_idx].clone();
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(updated))
}

#[derive(Deserialize, Default)]
struct SyncSubReq {
    #[serde(default)]
    via_proxy: bool,
}

/// Fetches, parses, and merges nodes for subscription `id`, recording parse warnings without failing valid lines.
pub async fn perform_subscription_sync(
    state: &AppState,
    id: &str,
    via_proxy: bool,
) -> Result<(usize, Vec<String>), WebError> {
    let cfg_snap = state.config.read().await.clone();
    let sub = cfg_snap
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| WebError::NotFound(format!("subscription '{id}' not found")))?
        .clone();

    let socks_proxy = if via_proxy {
        Some(format!("127.0.0.1:{}", cfg_snap.tuning.socks_port))
    } else {
        None
    };

    let body = fetch_text_limited(&sub.url, socks_proxy.as_deref(), Duration::from_secs(15)).await;

    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let sub_idx = cfg
        .subscriptions
        .iter()
        .position(|s| s.id == id)
        .ok_or_else(|| WebError::NotFound(format!("subscription '{id}' not found")))?;

    match body {
        Ok(text) => {
            let mut outcome = parse_subscription_payload(&text)?;
            let count = outcome.nodes.len();
            let parse_errors = std::mem::take(&mut outcome.errors);
            let prev_active_sig = cfg.active_node().and_then(|n| {
                if n.subscription_id.as_deref() == Some(id) {
                    Some((
                        n.id.clone(),
                        n.protocol,
                        n.address.clone(),
                        n.port,
                        n.name.clone(),
                    ))
                } else {
                    None
                }
            });

            cfg.nodes
                .retain(|n| n.subscription_id.as_deref() != Some(id));
            let mut used_ids: HashSet<String> = cfg.nodes.iter().map(|n| n.id.clone()).collect();
            for n in &mut outcome.nodes {
                n.subscription_id = Some(id.to_string());
                if let Some((old_id, proto, addr, port, name)) = &prev_active_sig {
                    if n.protocol == *proto
                        && n.address == *addr
                        && n.port == *port
                        && n.name == *name
                    {
                        n.id = old_id.clone();
                    }
                }
                while !used_ids.insert(n.id.clone()) {
                    n.id = next_id("node");
                }
                n.guardrail_warnings = evaluate_guardrails(n, &cfg.tuning);
            }
            cfg.nodes.extend(outcome.nodes);
            if let Some((old_id, _, _, _, _)) = prev_active_sig {
                if !cfg.nodes.iter().any(|n| n.id == old_id) {
                    cfg.active_node_id = None;
                    state.supervisor.stop().await;
                }
            }
            cfg.subscriptions[sub_idx].last_sync_ts = Some(now_unix_secs());
            cfg.subscriptions[sub_idx].last_error = if parse_errors.is_empty() {
                None
            } else {
                Some(parse_errors.join("; ").chars().take(240).collect())
            };
            cfg.subscriptions[sub_idx].node_count = count;
            state.commit_config_and_routing(cfg).await?;
            Ok((count, parse_errors))
        }
        Err(err) => {
            cfg.subscriptions[sub_idx].last_error = Some(err.to_string());
            state.store.save(&cfg)?;
            *state.config.write().await = cfg;
            Err(WebError::Core(err))
        }
    }
}

async fn sync_subscription(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    req: Option<Json<SyncSubReq>>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let via_proxy = req.is_some_and(|r| r.via_proxy);
    let (count, parse_errors) = perform_subscription_sync(&state, &id, via_proxy).await?;
    Ok(Json(serde_json::json!({
        "synced_nodes": count,
        "parse_errors": parse_errors,
    })))
}

async fn delete_subscription(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    let before = cfg.subscriptions.len();
    cfg.subscriptions.retain(|s| s.id != id);
    if cfg.subscriptions.len() == before {
        return Err(WebError::NotFound(format!("subscription '{id}' not found")));
    }
    cfg.nodes
        .retain(|n| n.subscription_id.as_deref() != Some(&id));
    if let Some(active) = cfg.active_node_id.clone() {
        if !cfg.nodes.iter().any(|n| n.id == active) {
            cfg.active_node_id = None;
            state.supervisor.stop().await;
        }
    }
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(serde_json::json!({ "deleted": id })))
}

// --- Routing & Devices ---

#[derive(Serialize)]
struct RoutingViewResponse {
    routing: RoutingConfig,
    discovered_devices: Vec<LanDevice>,
}

async fn get_routing(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RoutingViewResponse>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let routing = state.config.read().await.routing.clone();
    let discovered_devices = discover_lan_devices();
    Ok(Json(RoutingViewResponse {
        routing,
        discovered_devices,
    }))
}

#[derive(Deserialize)]
struct UpdatePresetReq {
    preset: RoutingPreset,
}

async fn commit_routing_mutation(
    state: &AppState,
    prev_cfg: AppConfig,
    cfg: AppConfig,
) -> Result<(), WebError> {
    // Validate custom rules/CIDRs before touching the running core so typos fail fast with zero disruption.
    RoutingState::from_config(&cfg, "", "")?;

    let routing_changed = build_xray_routing(&prev_cfg) != build_xray_routing(&cfg);
    let mut core_restarted = false;
    if routing_changed && !cfg.bypass_enabled && cfg.active_node().is_some() {
        let sup = state.supervisor.snapshot().await;
        if matches!(sup.status, CoreStatus::Running | CoreStatus::Starting) {
            let mode = state.effective_tproxy_mode(&cfg);
            state
                .supervisor
                .start_or_restart(&cfg, mode, state.dry_run_core_on_switch)
                .await?;
            core_restarted = true;
        }
    }
    if let Err(err) = state.commit_config_and_routing(cfg).await {
        if core_restarted {
            let _ = state.restore_config_and_core(prev_cfg).await;
        }
        return Err(err);
    }
    Ok(())
}

async fn update_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdatePresetReq>,
) -> Result<Json<RoutingConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let prev_cfg = state.config.read().await.clone();
    let mut cfg = prev_cfg.clone();
    cfg.routing.preset = req.preset;
    let out = cfg.routing.clone();
    commit_routing_mutation(&state, prev_cfg, cfg).await?;
    Ok(Json(out))
}

#[derive(Deserialize, Default)]
struct SyncRefilterReq {
    #[serde(default)]
    via_proxy: bool,
}

#[derive(Deserialize)]
struct RefilterScheduleReq {
    auto_sync_hours: u32,
}

/// Fetches, parses, persists, and applies re:filter domain + CIDR lists.
pub async fn perform_refilter_sync(
    state: &AppState,
    via_proxy: bool,
) -> Result<RoutingConfig, WebError> {
    let cfg_snap = state.config.read().await.clone();
    let socks_proxy = if via_proxy {
        Some(format!("127.0.0.1:{}", cfg_snap.tuning.socks_port))
    } else {
        None
    };

    let domains_txt = fetch_text_limited(
        &cfg_snap.routing.refilter_domains_url,
        socks_proxy.as_deref(),
        Duration::from_secs(20),
    )
    .await?;
    let cidr_txt = fetch_text_limited(
        &cfg_snap.routing.refilter_cidr_url,
        socks_proxy.as_deref(),
        Duration::from_secs(20),
    )
    .await?;

    let (trie, _) = vilyr_routing::DomainTrie::from_refilter_list_lenient(&domains_txt);
    let (cidrs, _) = vilyr_routing::CidrSet::from_list_lenient(&cidr_txt);

    let _lock = state.mutation_lock.lock().await;
    vilyr_core::config::atomic_write_0600(
        &state.store.refilter_domains_path(),
        domains_txt.as_bytes(),
    )?;
    vilyr_core::config::atomic_write_0600(&state.store.refilter_cidr_path(), cidr_txt.as_bytes())?;

    let mut cfg = state.config.read().await.clone();
    cfg.routing.refilter_domain_count = trie.len();
    cfg.routing.refilter_cidr_count = cidrs.raw_count();
    cfg.routing.refilter_last_sync_ts = Some(now_unix_secs());
    let out = cfg.routing.clone();
    state.commit_config_and_routing(cfg).await?;
    Ok(out)
}

async fn sync_refilter(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Option<Json<SyncRefilterReq>>,
) -> Result<Json<RoutingConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let via_proxy = req.is_some_and(|r| r.via_proxy);
    let out = perform_refilter_sync(&state, via_proxy).await?;
    Ok(Json(out))
}

async fn update_refilter_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RefilterScheduleReq>,
) -> Result<Json<RoutingConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    if req.auto_sync_hours > 168 {
        return Err(WebError::BadRequest(
            "auto_sync_hours must be 0..=168".into(),
        ));
    }
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    cfg.routing.refilter_auto_sync_hours = req.auto_sync_hours;
    let out = cfg.routing.clone();
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
struct AddRuleReq {
    kind: RuleKind,
    pattern: String,
    action: RuleAction,
    #[serde(default)]
    comment: Option<String>,
}

async fn add_custom_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddRuleReq>,
) -> Result<Json<CustomRule>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let rule = CustomRule {
        id: next_id("rule"),
        kind: req.kind,
        pattern: req.pattern.trim().to_string(),
        action: req.action,
        comment: req.comment,
    };
    let prev_cfg = state.config.read().await.clone();
    let mut cfg = prev_cfg.clone();
    cfg.routing.custom_rules.push(rule.clone());
    commit_routing_mutation(&state, prev_cfg, cfg).await?;
    Ok(Json(rule))
}

async fn delete_custom_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let prev_cfg = state.config.read().await.clone();
    let mut cfg = prev_cfg.clone();
    let before = cfg.routing.custom_rules.len();
    cfg.routing.custom_rules.retain(|r| r.id != id);
    if cfg.routing.custom_rules.len() == before {
        return Err(WebError::NotFound(format!("rule '{id}' not found")));
    }
    commit_routing_mutation(&state, prev_cfg, cfg).await?;
    Ok(Json(serde_json::json!({ "deleted": id })))
}

#[derive(Deserialize)]
struct UpdateDeviceReq {
    name: Option<String>,
    ip: Option<String>,
    mode: DeviceMode,
}

async fn update_device_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(mac): Path<String>,
    Json(req): Json<UpdateDeviceReq>,
) -> Result<Json<DeviceRule>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let norm_mac = mac.trim().to_ascii_lowercase();
    if !is_valid_mac(&norm_mac) {
        return Err(WebError::BadRequest(format!("invalid MAC address '{mac}'")));
    }
    let rule = DeviceRule {
        mac: norm_mac.clone(),
        name: req.name,
        ip: req.ip,
        mode: req.mode,
    };
    let mut cfg = state.config.read().await.clone();
    if req.mode == DeviceMode::Default && rule.name.is_none() {
        cfg.routing.devices.remove(&norm_mac);
    } else {
        cfg.routing.devices.insert(norm_mac, rule.clone());
    }
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(rule))
}

#[derive(Deserialize)]
struct TraceReq {
    query: String,
    #[serde(default)]
    device_mac: Option<String>,
}

async fn trace_route_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TraceReq>,
) -> Result<Json<RouteTraceResult>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let res = state
        .routing
        .read()
        .await
        .trace_route(&req.query, req.device_mac.as_deref());
    Ok(Json(res))
}

// --- Engine & System ---

#[derive(Serialize)]
struct EngineViewResponse {
    tuning: EngineTuning,
    supervisor: SupervisorSnapshot,
    effective_tproxy_mode: TproxyMode,
    kernel_caps: KernelCapabilitiesView,
    available_binaries: AvailableBinariesView,
}

#[derive(Serialize)]
struct AvailableBinariesView {
    xray_core_exists: bool,
    xray_rust_exists: bool,
}

async fn get_engine(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EngineViewResponse>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let cfg = state.config.read().await;
    let sup = state.supervisor.snapshot().await;
    Ok(Json(EngineViewResponse {
        tuning: cfg.tuning.clone(),
        supervisor: sup,
        effective_tproxy_mode: state.effective_tproxy_mode(&cfg),
        kernel_caps: KernelCapabilitiesView::from_state(&state.kernel_caps, state.firewall_backend),
        available_binaries: AvailableBinariesView {
            xray_core_exists: std::path::Path::new(&cfg.tuning.xray_bin_path).exists(),
            xray_rust_exists: std::path::Path::new(&cfg.tuning.xray_rust_bin_path).exists(),
        },
    }))
}

#[derive(Deserialize)]
struct SwitchEngineReq {
    engine: EngineKind,
    #[serde(default)]
    skip_rollback: bool,
}

async fn switch_engine(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SwitchEngineReq>,
) -> Result<Json<RollbackStatusView>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let prev_cfg = state.config.read().await.clone();
    let mut new_cfg = prev_cfg.clone();
    new_cfg.tuning.engine = req.engine;
    for node in &mut new_cfg.nodes {
        node.guardrail_warnings = evaluate_guardrails(node, &new_cfg.tuning);
    }
    if let Some(active) = new_cfg.active_node() {
        node_compatible_with_config(active, &new_cfg)?;
    }
    engine_compatible_with_mode(new_cfg.tuning.engine, state.effective_tproxy_mode(&new_cfg))?;

    state.supervisor.clear_safe_mode().await;
    if req.skip_rollback {
        let start_core = !new_cfg.bypass_enabled && new_cfg.active_node().is_some();
        if start_core {
            let mode = state.effective_tproxy_mode(&new_cfg);
            state
                .supervisor
                .start_or_restart(&new_cfg, mode, state.dry_run_core_on_switch)
                .await?;
        }
        state.commit_config_and_routing(new_cfg).await?;
        Ok(Json(state.rollback.lock().await.status()))
    } else {
        let view = state
            .apply_with_rollback(
                prev_cfg,
                new_cfg,
                &format!("switch engine to {:?}", req.engine),
                true,
            )
            .await?;
        Ok(Json(view))
    }
}

async fn update_engine_tuning(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(tuning): Json<EngineTuning>,
) -> Result<Json<EngineTuning>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    validate_bin_path(&tuning.xray_bin_path)?;
    validate_bin_path(&tuning.xray_rust_bin_path)?;
    validate_tuning(&tuning)?;
    let _lock = state.mutation_lock.lock().await;
    let prev_cfg = state.config.read().await.clone();
    let mut cfg = prev_cfg.clone();
    cfg.tuning = tuning.clone();
    for node in &mut cfg.nodes {
        node.guardrail_warnings = evaluate_guardrails(node, &cfg.tuning);
    }
    if let Some(active) = cfg.active_node() {
        node_compatible_with_config(active, &cfg)?;
    }
    engine_compatible_with_mode(cfg.tuning.engine, state.effective_tproxy_mode(&cfg))?;
    if !cfg.bypass_enabled && cfg.active_node().is_some() {
        let mode = state.effective_tproxy_mode(&cfg);
        state
            .supervisor
            .start_or_restart(&cfg, mode, state.dry_run_core_on_switch)
            .await?;
    }
    if let Err(err) = state.commit_config_and_routing(cfg).await {
        let _ = state.restore_config_and_core(prev_cfg).await;
        return Err(err);
    }
    Ok(Json(tuning))
}

async fn restart_core(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SupervisorSnapshot>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let cfg = state.config.read().await.clone();
    if cfg.bypass_enabled || cfg.active_node().is_none() {
        return Err(WebError::BadRequest(
            "cannot restart core while bypass is enabled or no active node is selected".into(),
        ));
    }
    state.supervisor.clear_safe_mode().await;
    let mode = state.effective_tproxy_mode(&cfg);
    state
        .supervisor
        .start_or_restart(&cfg, mode, state.dry_run_core_on_switch)
        .await?;
    state.commit_config_and_routing(cfg).await?;
    Ok(Json(state.supervisor.snapshot().await))
}

async fn get_sysctl(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SysctlState>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let s = state.sysctl.lock().await.read_state()?;
    Ok(Json(s))
}

#[derive(Deserialize)]
struct UpdateSysctlReq {
    low_ram_sysctl: bool,
}

async fn update_sysctl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateSysctlReq>,
) -> Result<Json<SysctlState>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let sys_state = {
        let mut mgr = state.sysctl.lock().await;
        if req.low_ram_sysctl {
            mgr.apply_low_ram()?
        } else {
            mgr.revert()?
        }
    };
    let mut cfg = state.config.read().await.clone();
    cfg.tuning.low_ram_sysctl = req.low_ram_sysctl;
    state.store.save(&cfg)?;
    *state.config.write().await = cfg;
    Ok(Json(sys_state))
}

async fn list_snapshots(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SnapshotMeta>>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    Ok(Json(state.store.list_snapshots()?))
}

#[derive(Deserialize, Default)]
struct CreateSnapshotReq {
    label: Option<String>,
}

async fn create_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Option<Json<CreateSnapshotReq>>,
) -> Result<Json<SnapshotMeta>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let cfg = state.config.read().await.clone();
    let label = req.and_then(|r| r.0.label);
    Ok(Json(state.store.create_snapshot(&cfg, label.as_deref())?))
}

async fn restore_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    state.rollback.lock().await.confirm();
    let restored = state.store.restore_snapshot(&id)?;
    state.restore_config_and_core(restored).await?;
    Ok(Json(serde_json::json!({ "restored": id })))
}

async fn export_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let cfg = state.config.read().await.clone();
    let json = state.store.export_masked(&cfg)?;
    let mut resp = json.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Deserialize)]
struct ImportConfigReq {
    config_json: String,
}

async fn import_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ImportConfigReq>,
) -> Result<Json<AppConfig>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let preflight: AppConfig = serde_json::from_str(&req.config_json)
        .map_err(|e| WebError::BadRequest(format!("invalid config_json: {e}")))?;
    validate_bin_path(&preflight.tuning.xray_bin_path)?;
    validate_bin_path(&preflight.tuning.xray_rust_bin_path)?;
    validate_tuning(&preflight.tuning)?;
    if let Some(active) = preflight.active_node() {
        node_compatible_with_config(active, &preflight)?;
    }
    engine_compatible_with_mode(
        preflight.tuning.engine,
        state.effective_tproxy_mode(&preflight),
    )?;

    let _lock = state.mutation_lock.lock().await;
    state.rollback.lock().await.confirm();
    let existing = state.config.read().await.clone();
    let _ = state.store.create_snapshot(&existing, Some("pre_import"));
    let imported = state.store.import_config(&existing, &req.config_json)?;
    if let Err(err) = state.restore_config_and_core(imported.clone()).await {
        let _ = state.restore_config_and_core(existing).await;
        return Err(err);
    }
    Ok(Json(imported))
}

async fn update_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(access): Json<AccessSettings>,
) -> Result<Json<AccessSettings>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let _lock = state.mutation_lock.lock().await;
    let mut cfg = state.config.read().await.clone();
    cfg.access = access.clone();
    state.store.save(&cfg)?;
    *state.config.write().await = cfg;
    Ok(Json(access))
}

// --- Diagnostics & SSE ---

async fn get_telemetry(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SystemTelemetry>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let sup = state.supervisor.snapshot().await;
    let dir = state.store.state_dir().to_path_buf();
    let mut hist = state.telemetry.lock().await;
    Ok(Json(hist.latest_or_record(sup.pid, &dir)))
}

async fn get_telemetry_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TelemetrySummary>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let sup = state.supervisor.snapshot().await;
    let dir = state.store.state_dir().to_path_buf();
    let mut hist = state.telemetry.lock().await;
    Ok(Json(hist.summary(sup.pid, &dir)))
}

#[derive(Serialize)]
struct SelfCheckItem {
    name: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Serialize)]
struct SelfCheckReport {
    all_ok: bool,
    checks: Vec<SelfCheckItem>,
}

async fn run_self_check(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SelfCheckReport>, WebError> {
    let _sess = require_auth(&state, &headers, true).await?;
    let cfg = state.config.read().await.clone();
    let mut checks = Vec::new();

    // 1. Kernel firewall check (nftables or iptables+ipset)
    let effective_mode = state.effective_tproxy_mode(&cfg);
    let (fw_ok, fw_detail) = match state.firewall_backend {
        FirewallBackend::Nftables => (
            state.kernel_caps.has_nft_core,
            format!(
                "backend=nftables, mode={effective_mode:?} (redir={}, tproxy={}, socket={}, fib={})",
                state.kernel_caps.has_nft_redir,
                state.kernel_caps.has_nft_tproxy,
                state.kernel_caps.has_nft_socket,
                state.kernel_caps.has_nft_fib
            ),
        ),
        FirewallBackend::Iptables => (
            state.kernel_caps.has_iptables && state.kernel_caps.has_ipset,
            format!(
                "backend=iptables, mode={effective_mode:?} (iptables={}, ipset={}, xt_tproxy={}, xt_socket={}, xt_addrtype={})",
                state.kernel_caps.has_iptables,
                state.kernel_caps.has_ipset,
                state.kernel_caps.has_xt_tproxy,
                state.kernel_caps.has_xt_socket,
                state.kernel_caps.has_xt_addrtype
            ),
        ),
    };
    checks.push(SelfCheckItem {
        name: "kernel_firewall",
        ok: fw_ok,
        detail: fw_detail,
    });

    // 1b. Engine vs kernel TPROXY/Redirect compatibility check
    let compat = engine_compatible_with_mode(cfg.tuning.engine, effective_mode);
    checks.push(SelfCheckItem {
        name: "engine_tproxy_compat",
        ok: compat.is_ok(),
        detail: match compat {
            Ok(()) => format!(
                "{:?} compatible with {:?}",
                cfg.tuning.engine, effective_mode
            ),
            Err(e) => e.to_string(),
        },
    });

    // 2. Active binary existence
    let bin = engine_binary_path(&cfg);
    checks.push(SelfCheckItem {
        name: "core_binary",
        ok: std::path::Path::new(bin).exists(),
        detail: bin.to_string(),
    });

    // 3. Rendered core config & dry-run
    if let Some(node) = cfg.active_node() {
        let mode = state.effective_tproxy_mode(&cfg);
        match render_core_config(&cfg, node, mode) {
            Ok(rendered) => {
                let env = build_engine_env(&cfg);
                let secrets = cfg.all_secrets();
                let dry = state
                    .supervisor
                    .validate_dry_run(cfg.tuning.engine, bin, &rendered, &env, &secrets)
                    .await;
                checks.push(SelfCheckItem {
                    name: "core_dry_run",
                    ok: dry.is_ok(),
                    detail: match dry {
                        Ok(()) => "core config accepted by -test".into(),
                        Err(e) => e.to_string(),
                    },
                });
            }
            Err(e) => {
                checks.push(SelfCheckItem {
                    name: "core_dry_run",
                    ok: false,
                    detail: e.to_string(),
                });
            }
        }
    } else {
        checks.push(SelfCheckItem {
            name: "core_dry_run",
            ok: false,
            detail: "no active node selected".into(),
        });
    }

    // 4. Config/flash disk headroom (> 2 MiB)
    let sup = state.supervisor.snapshot().await;
    let tel = collect_telemetry(sup.pid, state.store.state_dir());
    checks.push(SelfCheckItem {
        name: "ram_and_flash_headroom",
        ok: tel.mem_available_kib > 16_384 && tel.flash_free_kib > 2048,
        detail: format!(
            "mem_avail={} MiB, flash_free={} MiB",
            tel.mem_available_kib / 1024,
            tel.flash_free_kib / 1024
        ),
    });

    let all_ok = checks.iter().all(|c| c.ok);
    Ok(Json(SelfCheckReport { all_ok, checks }))
}

#[derive(Serialize)]
struct DiagnosticBundle {
    generated_ts: u64,
    telemetry: SystemTelemetry,
    supervisor: SupervisorSnapshot,
    kernel_caps: KernelCapabilitiesView,
    effective_tproxy_mode: TproxyMode,
    masked_config: AppConfig,
    recent_logs: Vec<String>,
}

async fn get_diagnostic_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DiagnosticBundle>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let mut cfg = state.config.read().await.clone();
    let sup = state.supervisor.snapshot().await;
    let tel = collect_telemetry(sup.pid, state.store.state_dir());
    let raw_logs = state.supervisor.logs().snapshot(200).await;
    let secrets: Vec<String> = cfg
        .all_secrets()
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let recent_logs = raw_logs
        .into_iter()
        .map(|l| redact_log_line(&l, &secret_refs))
        .collect();
    for sub in &mut cfg.subscriptions {
        sub.url = mask_url_secrets(&sub.url);
    }

    Ok(Json(DiagnosticBundle {
        generated_ts: now_unix_secs(),
        telemetry: tel,
        supervisor: sup,
        kernel_caps: KernelCapabilitiesView::from_state(&state.kernel_caps, state.firewall_backend),
        effective_tproxy_mode: state.effective_tproxy_mode(&cfg),
        masked_config: cfg,
        recent_logs,
    }))
}

#[derive(Deserialize, Default)]
struct LogsQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn get_recent_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LogsQuery>,
) -> Result<Json<serde_json::Value>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let cfg = state.config.read().await.clone();
    let secrets = cfg.all_secrets();
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let lines: Vec<String> = state
        .supervisor
        .logs()
        .snapshot(limit)
        .await
        .into_iter()
        .map(|l| redact_log_line(&l, &secrets))
        .collect();
    Ok(Json(serde_json::json!({ "lines": lines })))
}

#[derive(Deserialize, Default)]
struct SseQuery {
    #[serde(default)]
    topics: Option<String>,
}

async fn sse_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SseQuery>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, WebError> {
    let _sess = require_auth(&state, &headers, false).await?;
    let (mut guard_rx, hold_guard) = state.sse.try_subscribe().ok_or_else(|| {
        WebError::ServiceUnavailable("maximum concurrent SSE clients (8) reached".into())
    })?;

    let allowed_topics: Option<HashSet<String>> = query.topics.map(|t| {
        t.split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    });

    let mut shutdown_rx = state.shutdown.subscribe();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);

    tokio::spawn(async move {
        let _guard = hold_guard;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = tx.closed() => break,
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = guard_rx.recv() => {
                    match recv {
                        Ok(msg) => {
                            let topic = match &msg {
                                SseMessage::Status { .. } => "status",
                                SseMessage::Rollback { .. } => "rollback",
                                SseMessage::Log { .. } => "logs",
                                SseMessage::Telemetry { .. } => "telemetry",
                            };
                            if let Some(filter) = &allowed_topics {
                                if !filter.contains(topic) {
                                    continue;
                                }
                            }
                            if let Ok(json) = serde_json::to_string(&msg) {
                                let ev = Event::default().event(topic).data(json);
                                if tx.send(Ok(ev)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}

#[cfg(feature = "embed-ui")]
#[derive(rust_embed::RustEmbed)]
#[folder = "../../ui-dist"]
struct EmbeddedUiAssets;

async fn serve_ui_fallback(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    #[cfg(feature = "embed-ui")]
    {
        let raw_path = uri.path().trim_start_matches('/');
        let req_path = if raw_path.is_empty() {
            "index.html"
        } else {
            raw_path
        };

        let accept_enc = headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        if let Some(resp) = serve_embedded_with_encoding(req_path, accept_enc) {
            return resp;
        }
        if !req_path.contains('.') {
            if let Some(resp) = serve_embedded_with_encoding("index.html", accept_enc) {
                return resp;
            }
        }
        StatusCode::NOT_FOUND.into_response()
    }
    #[cfg(not(feature = "embed-ui"))]
    {
        let _ = (uri, headers);
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "UI assets not embedded in this build (compile with --features embed-ui)",
                "code": "ui_not_embedded"
            })),
        )
            .into_response()
    }
}

#[cfg(feature = "embed-ui")]
fn serve_embedded_with_encoding(req_path: &str, accept_enc: &str) -> Option<Response> {
    if accept_enc.contains("br") {
        if let Some(asset) = EmbeddedUiAssets::get(&format!("{req_path}.br")) {
            return Some(asset_response(
                req_path,
                asset.data.into_owned(),
                Some("br"),
            ));
        }
    }
    if accept_enc.contains("gzip") {
        if let Some(asset) = EmbeddedUiAssets::get(&format!("{req_path}.gz")) {
            return Some(asset_response(
                req_path,
                asset.data.into_owned(),
                Some("gzip"),
            ));
        }
    }
    EmbeddedUiAssets::get(req_path)
        .map(|asset| asset_response(req_path, asset.data.into_owned(), None))
}

#[cfg(feature = "embed-ui")]
fn asset_response(path: &str, bytes: Vec<u8>, encoding: Option<&'static str>) -> Response {
    let mime = match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" => "application/json",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    };
    let cache = if path == "index.html" {
        "no-cache"
    } else {
        "public, max-age=31536000, immutable"
    };
    let mut resp = Response::new(axum::body::Body::from(bytes));
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Some(enc) = encoding {
        resp.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;
    use vilyr_core::{ConfigStore, RedactedSecret};
    use vilyr_routing::{DryRunNftDriver, SysctlManager};

    fn test_state_with_caps(
        name: &str,
        caps: KernelCapabilities,
    ) -> (AppState, std::path::PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("vilyr_web_{name}_{}_{nanos}", std::process::id()));
        let store = ConfigStore::new(&dir).expect("store");
        let nft = Arc::new(DryRunNftDriver::new());
        let sysctl = SysctlManager::new(&dir);
        let mut st = AppState::initialize(store, nft, caps, sysctl, false).expect("init");
        st.rollback_window = Duration::from_millis(180);
        (st, dir)
    }

    fn test_state(name: &str) -> (AppState, std::path::PathBuf) {
        let caps = KernelCapabilities::from_modules_and_probes("", true, true, false, false);
        test_state_with_caps(name, caps)
    }

    fn test_state_tproxy(name: &str) -> (AppState, std::path::PathBuf) {
        let caps = KernelCapabilities::from_modules_and_probes("", true, true, true, true);
        test_state_with_caps(name, caps)
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("json")
    }

    #[tokio::test]
    async fn setup_enforces_rfc1918_and_csrf_and_masks_secrets() {
        let (st, dir) = test_state("auth_secrets");
        let app = build_router(st.clone());

        // 1. Setup from public WAN IP must be rejected (403)
        let mut wan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        wan_req.extensions_mut().insert(ConnectInfo(
            "203.0.113.5:50000".parse::<SocketAddr>().expect("sa"),
        ));
        let wan_resp = app.clone().oneshot(wan_req).await.expect("oneshot");
        assert_eq!(wan_resp.status(), StatusCode::FORBIDDEN);

        // 2. Setup from LAN RFC1918 succeeds and sets cookie + CSRF
        let mut lan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        lan_req.extensions_mut().insert(ConnectInfo(
            "192.168.31.10:50000".parse::<SocketAddr>().expect("sa"),
        ));
        let lan_resp = app.clone().oneshot(lan_req).await.expect("oneshot");
        assert_eq!(lan_resp.status(), StatusCode::OK);
        let cookie_hdr = lan_resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("set-cookie")
            .to_str()
            .expect("str")
            .to_string();
        let session_cookie = cookie_hdr.split(';').next().expect("cookie").to_string();
        let setup_json = body_json(lan_resp).await;
        let csrf = setup_json["csrf_token"].as_str().expect("csrf").to_string();

        // 3. Mutating request WITHOUT X-CSRF-Token must fail 403
        let no_csrf_req = Request::builder()
            .method("POST")
            .uri("/api/v1/bypass")
            .header(header::COOKIE, &session_cookie)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"enabled":true}"#))
            .expect("req");
        let no_csrf_resp = app.clone().oneshot(no_csrf_req).await.expect("oneshot");
        assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

        // 4. Add a node and verify secrets are never returned by GET /api/v1/nodes or export
        let parsed = vilyr_core::parse_node_uri(
            "vless://secret-uuid-9999@198.51.100.2:443?type=xhttp&security=reality&pbk=PK999&sni=google.com#TestNode",
        )
        .expect("parse");
        // Manually insert with real secret through store and verify API masks it
        let mut cfg = st.config.read().await.clone();
        cfg.nodes.push(parsed);
        st.commit_config_and_routing(cfg).await.expect("commit");

        let get_nodes_req = Request::builder()
            .method("GET")
            .uri("/api/v1/nodes")
            .header(header::COOKIE, &session_cookie)
            .body(Body::empty())
            .expect("req");
        let nodes_resp = app.clone().oneshot(get_nodes_req).await.expect("oneshot");
        assert_eq!(nodes_resp.status(), StatusCode::OK);
        let nodes_json = body_json(nodes_resp).await;
        assert_eq!(
            nodes_json["nodes"][0]["secret"],
            vilyr_core::UNCHANGED_SENTINEL
        );

        // 5. Update node name leaving secret="__UNCHANGED__" preserves real secret in store
        let mut edited_node = serde_json::from_value::<NodeConfig>(nodes_json["nodes"][0].clone())
            .expect("node from json");
        edited_node.name = "Renamed Node".into();
        edited_node.secret = RedactedSecret::new(vilyr_core::UNCHANGED_SENTINEL);
        let put_req = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/nodes/{}", edited_node.id))
            .header(header::COOKIE, &session_cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&edited_node).expect("vec")))
            .expect("req");
        let put_resp = app.oneshot(put_req).await.expect("oneshot");
        assert_eq!(put_resp.status(), StatusCode::OK);
        assert_eq!(
            st.config.read().await.nodes[0].secret.expose(),
            "secret-uuid-9999"
        );
        assert_eq!(st.config.read().await.nodes[0].name, "Renamed Node");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn dead_mans_switch_auto_reverts_and_sse_enforces_8_client_cap() {
        let (st, dir) = test_state_tproxy("rollback_sse");
        let app = build_router(st.clone());

        let mut lan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        lan_req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().expect("sa"),
        ));
        let resp = app.clone().oneshot(lan_req).await.expect("oneshot");
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("str")
            .split(';')
            .next()
            .expect("kv")
            .to_string();
        let csrf = body_json(resp).await["csrf_token"]
            .as_str()
            .expect("csrf")
            .to_string();

        // Check SSE 8-client limit (via SseHub + 9th HTTP request returning 503)
        let mut guards = Vec::new();
        for _ in 0..8 {
            guards.push(st.sse.try_subscribe().expect("sub"));
        }
        let sse_req = Request::builder()
            .method("GET")
            .uri("/api/v1/events")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req");
        let sse_resp = app.clone().oneshot(sse_req).await.expect("oneshot");
        assert_eq!(sse_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(guards);

        // Trigger engine switch with rollback timer (skip spawning actual xray binary via no active node)
        let sw_req = Request::builder()
            .method("POST")
            .uri("/api/v1/engine/switch")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"engine":"xray_rust"}"#))
            .expect("req");
        let sw_resp = app.oneshot(sw_req).await.expect("oneshot");
        assert_eq!(sw_resp.status(), StatusCode::OK);
        assert_eq!(st.config.read().await.tuning.engine, EngineKind::XrayRust);

        // Wait past 180ms rollback window without calling confirm
        tokio::time::sleep(Duration::from_millis(280)).await;
        assert_eq!(st.config.read().await.tuning.engine, EngineKind::XrayCore);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn security_and_validation_regression_checks() {
        let (st, dir) = test_state_tproxy("sec_regress");
        let app = build_router(st.clone());

        let mut lan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        lan_req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().expect("sa"),
        ));
        let setup_resp = app.clone().oneshot(lan_req).await.expect("oneshot");
        let cookie = setup_resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("str")
            .split(';')
            .next()
            .expect("kv")
            .to_string();
        let csrf = body_json(setup_resp).await["csrf_token"]
            .as_str()
            .expect("csrf")
            .to_string();

        // 1. POST /api/v1/nodes/import-uri stores real secrets but masks response
        let raw_link = "vless://real-uuid-7777@198.51.100.5:443?type=xhttp&security=reality&pbk=PK77&sid=abcd&sni=google.com#Imported";
        let imp_req = Request::builder()
            .method("POST")
            .uri("/api/v1/nodes/import-uri")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({ "raw": raw_link })).expect("vec"),
            ))
            .expect("req");
        let imp_resp = app.clone().oneshot(imp_req).await.expect("oneshot");
        assert_eq!(imp_resp.status(), StatusCode::OK);
        let imp_json = body_json(imp_resp).await;
        assert_eq!(
            imp_json["nodes"][0]["secret"],
            vilyr_core::UNCHANGED_SENTINEL
        );
        assert_eq!(
            st.config.read().await.nodes[0].secret.expose(),
            "real-uuid-7777"
        );

        // 2. Invalid MAC rejected 400 and never persisted
        let bad_mac_req = Request::builder()
            .method("PUT")
            .uri("/api/v1/routing/devices/aa:bb:cc:dd:ee:01%20%7D;%20flush%20ruleset;")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"mode":"direct_all"}"#))
            .expect("req");
        let bad_mac_resp = app.clone().oneshot(bad_mac_req).await.expect("oneshot");
        assert_eq!(bad_mac_resp.status(), StatusCode::BAD_REQUEST);
        assert!(st.config.read().await.routing.devices.is_empty());

        // 3. Invalid custom CIDR and >253-char domain rules fail fast (400), never overwrite config.json,
        //    and never resurrect a Stopped core.
        assert_eq!(st.supervisor.snapshot().await.status, CoreStatus::Stopped);
        for (kind, pattern) in [
            ("cidr", "10.0.0.999/24".to_string()),
            ("domain_suffix", format!("{}.com", "a".repeat(251))),
        ] {
            let bad_rule_req = Request::builder()
                .method("POST")
                .uri("/api/v1/routing/rules")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "kind": kind,
                        "pattern": pattern,
                        "action": "proxy",
                    }))
                    .expect("vec"),
                ))
                .expect("req");
            let bad_rule_resp = app.clone().oneshot(bad_rule_req).await.expect("oneshot");
            assert_eq!(bad_rule_resp.status(), StatusCode::BAD_REQUEST);
        }
        assert!(st
            .store
            .load()
            .expect("reload")
            .routing
            .custom_rules
            .is_empty());
        assert_eq!(st.supervisor.snapshot().await.status, CoreStatus::Stopped);

        // 4. Add subscription with token URL and verify diagnostic bundle masks it
        let sub_req = Request::builder()
            .method("POST")
            .uri("/api/v1/subscriptions")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"Sub","url":"https://sub.example.com/api/v1/client?token=TOPSECRET"}"#,
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(sub_req).await.expect("sub").status(),
            StatusCode::OK
        );

        let diag_req = Request::builder()
            .method("GET")
            .uri("/api/v1/diagnostics/bundle")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req");
        let diag_resp = app.clone().oneshot(diag_req).await.expect("diag");
        assert_eq!(diag_resp.status(), StatusCode::OK);
        let diag_json = body_json(diag_resp).await;
        let sub_url = diag_json["masked_config"]["subscriptions"][0]["url"]
            .as_str()
            .expect("url");
        assert!(!sub_url.contains("TOPSECRET"));
        assert_eq!(sub_url, "https://sub.example.com/[REDACTED]");

        // 5. Emergency bypass disarms active rollback timer
        let sw_req = Request::builder()
            .method("POST")
            .uri("/api/v1/engine/switch")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"engine":"xray_rust"}"#))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(sw_req).await.expect("sw").status(),
            StatusCode::OK
        );
        let bypass_req = Request::builder()
            .method("POST")
            .uri("/api/v1/bypass")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"enabled":true}"#))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(bypass_req).await.expect("bp").status(),
            StatusCode::OK
        );
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert!(st.config.read().await.bypass_enabled);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn switch_engine_rejects_xray_rust_on_redirect_only_kernel() {
        let (st, dir) = test_state("redirect_guard");
        let app = build_router(st.clone());

        let mut lan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        lan_req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().expect("sa"),
        ));
        let setup_resp = app.clone().oneshot(lan_req).await.expect("oneshot");
        let cookie = setup_resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("str")
            .split(';')
            .next()
            .expect("kv")
            .to_string();
        let csrf = body_json(setup_resp).await["csrf_token"]
            .as_str()
            .expect("csrf")
            .to_string();

        let sw_req = Request::builder()
            .method("POST")
            .uri("/api/v1/engine/switch")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"engine":"xray_rust"}"#))
            .expect("req");
        let sw_resp = app.oneshot(sw_req).await.expect("oneshot");
        assert_eq!(sw_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(st.config.read().await.tuning.engine, EngineKind::XrayCore);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn import_config_rejects_arbitrary_binary_paths() {
        let (st, dir) = test_state_tproxy("import_bin_guard");
        let app = build_router(st.clone());

        let mut lan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        lan_req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().expect("sa"),
        ));
        let setup_resp = app.clone().oneshot(lan_req).await.expect("oneshot");
        let cookie = setup_resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("str")
            .split(';')
            .next()
            .expect("kv")
            .to_string();
        let csrf = body_json(setup_resp).await["csrf_token"]
            .as_str()
            .expect("csrf")
            .to_string();

        for bad_bin in ["/bin/sh", "/usr/bin/python3", "/tmp/evil/xray"] {
            let mut bad_cfg = st.config.read().await.clone();
            bad_cfg.tuning.xray_bin_path = bad_bin.into();
            let payload = serde_json::json!({
                "config_json": serde_json::to_string(&bad_cfg).expect("ser")
            });
            let imp_req = Request::builder()
                .method("POST")
                .uri("/api/v1/system/import")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&payload).expect("vec")))
                .expect("req");
            let resp = app.clone().oneshot(imp_req).await.expect("oneshot");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "bin={bad_bin}");
        }
        assert_eq!(st.config.read().await.tuning.xray_bin_path, "/usr/bin/xray");

        // Allow safe xray-* fork binaries under /usr/local/bin/ and /opt/
        validate_bin_path("/usr/local/bin/xray-custom_v2").expect("xray fork valid");
        validate_bin_path("/opt/xray-fork").expect("opt xray fork valid");
        assert!(validate_bin_path("/usr/bin/xray-bad/../../sh").is_err());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn telemetry_summary_and_activation_probe_endpoints_work() {
        let (st, dir) = test_state("telemetry_probe");
        let app = build_router(st.clone());

        let mut lan_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"strongpassword1"}"#,
            ))
            .expect("req");
        lan_req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:40000".parse::<SocketAddr>().expect("sa"),
        ));
        let setup_resp = app.clone().oneshot(lan_req).await.expect("oneshot");
        let cookie = setup_resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("str")
            .split(';')
            .next()
            .expect("kv")
            .to_string();
        let csrf = body_json(setup_resp).await["csrf_token"]
            .as_str()
            .expect("csrf")
            .to_string();

        let sum_req = Request::builder()
            .method("GET")
            .uri("/api/v1/diagnostics/telemetry/summary")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("req");
        let sum_resp = app.clone().oneshot(sum_req).await.expect("sum");
        assert_eq!(sum_resp.status(), StatusCode::OK);
        let sum_json = body_json(sum_resp).await;
        assert!(sum_json["sample_count"].as_u64().unwrap_or(0) >= 1);
        assert!(sum_json["live"]["mem_total_kib"].as_u64().unwrap_or(0) > 0);
        assert!(sum_json["peak"]["mem_available_kib"].as_u64().unwrap_or(0) > 0);

        let probe_req = Request::builder()
            .method("POST")
            .uri("/api/v1/activation/probe")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &csrf)
            .body(Body::empty())
            .expect("req");
        let probe_resp = app.oneshot(probe_req).await.expect("probe");
        assert_eq!(probe_resp.status(), StatusCode::OK);
        let probe_json = body_json(probe_resp).await;
        assert_eq!(probe_json["ok"], false);
        assert!(probe_json["error"].as_str().is_some());

        let _ = std::fs::remove_dir_all(dir);
    }
}
