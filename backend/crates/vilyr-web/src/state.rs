use crate::auth::AuthManager;
use crate::error::WebError;
use crate::rollback::{RollbackState, RollbackStatusView, DEFAULT_ROLLBACK_WINDOW};
use crate::sse::{SseHub, SseMessage};
use crate::telemetry::TelemetryHistory;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex, RwLock};
use vilyr_core::{
    validate_node, AppConfig, ConfigStore, CoreStatus, EngineSupervisor, LogRing, NodeConfig,
    ProtocolKind, TproxyMode,
};
use vilyr_routing::{
    build_nft_params, DnsIpCache, FirewallBackend, KernelCapabilities, NftDriver, RoutingState,
    SysctlManager,
};

/// Shared runtime application state injected into Axum handlers.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<ConfigStore>,
    pub config: Arc<RwLock<AppConfig>>,
    pub routing: Arc<RwLock<Arc<RoutingState>>>,
    pub dns_cache: Arc<DnsIpCache>,
    pub auth: Arc<AuthManager>,
    pub supervisor: Arc<EngineSupervisor>,
    pub nft: Arc<dyn NftDriver>,
    pub firewall_backend: FirewallBackend,
    pub kernel_caps: KernelCapabilities,
    pub sysctl: Arc<Mutex<SysctlManager>>,
    pub rollback: Arc<Mutex<RollbackState>>,
    pub mutation_lock: Arc<Mutex<()>>,
    pub sse: Arc<SseHub>,
    pub telemetry: Arc<Mutex<TelemetryHistory>>,
    pub shutdown: watch::Sender<bool>,
    pub dry_run_core_on_switch: bool,
    pub rollback_window: Duration,
}

impl AppState {
    pub fn initialize(
        store: ConfigStore,
        nft: Arc<dyn NftDriver>,
        kernel_caps: KernelCapabilities,
        sysctl: SysctlManager,
        dry_run_core_on_switch: bool,
    ) -> Result<Self, WebError> {
        let cfg = store.load()?;
        let refilter_domains =
            fs::read_to_string(store.refilter_domains_path()).unwrap_or_default();
        let refilter_cidrs = fs::read_to_string(store.refilter_cidr_path()).unwrap_or_default();
        let routing_state = Arc::new(RoutingState::from_config(
            &cfg,
            &refilter_domains,
            &refilter_cidrs,
        )?);

        let runtime_dir = store.state_dir().join("runtime");
        let logs = Arc::new(LogRing::new());
        let supervisor = EngineSupervisor::new(runtime_dir, logs)?;
        let auth = AuthManager::new(store.state_dir())?;
        let (shutdown, _) = watch::channel(false);

        let firewall_backend = nft.backend();

        Ok(Self {
            store: Arc::new(store),
            config: Arc::new(RwLock::new(cfg)),
            routing: Arc::new(RwLock::new(routing_state)),
            dns_cache: Arc::new(DnsIpCache::new()),
            auth: Arc::new(auth),
            supervisor: Arc::new(supervisor),
            nft,
            firewall_backend,
            kernel_caps,
            sysctl: Arc::new(Mutex::new(sysctl)),
            rollback: Arc::new(Mutex::new(RollbackState::default())),
            mutation_lock: Arc::new(Mutex::new(())),
            sse: Arc::new(SseHub::new()),
            telemetry: Arc::new(Mutex::new(TelemetryHistory::new())),
            shutdown,
            dry_run_core_on_switch,
            rollback_window: DEFAULT_ROLLBACK_WINDOW,
        })
    }

    pub fn effective_tproxy_mode(&self, cfg: &AppConfig) -> TproxyMode {
        self.kernel_caps
            .resolve_mode_for(self.firewall_backend, cfg.tuning.tproxy_mode)
    }

    async fn apply_firewall_for_cfg(
        &self,
        cfg: &AppConfig,
        sup_status: CoreStatus,
        refilter_cidrs: &str,
        flush_dynamic_sets: bool,
    ) -> Result<(), WebError> {
        // Fail open whenever core is SafeMode or Stopped so firewall never redirects into a dead port.
        let effective_bypass =
            cfg.bypass_enabled || matches!(sup_status, CoreStatus::SafeMode | CoreStatus::Stopped);
        let mut fw_cfg = cfg.clone();
        fw_cfg.bypass_enabled = effective_bypass;

        let eff_mode = self.effective_tproxy_mode(cfg);
        let mut params = build_nft_params(&fw_cfg, eff_mode, refilter_cidrs)?;
        params.use_fib_guard = match self.firewall_backend {
            FirewallBackend::Nftables => self.kernel_caps.has_nft_fib,
            FirewallBackend::Iptables => self.kernel_caps.has_xt_addrtype,
        };
        params.flush_dynamic_sets = flush_dynamic_sets;

        self.nft.apply_rules(&params).await?;
        let need_tproxy_policy = !effective_bypass
            && cfg.routing.preset != vilyr_core::RoutingPreset::DirectOnly
            && eff_mode == TproxyMode::Tproxy;
        self.nft
            .configure_tproxy_policy_routing(need_tproxy_policy)
            .await?;
        Ok(())
    }

    /// Re-applies kernel firewall & policy routing rules without flushing dynamic proxy sets
    /// on iptables, restarting Xray, or writing flash (used on Keenetic NDM netfilter hooks).
    pub async fn reapply_firewall(&self) -> Result<(), WebError> {
        let cfg = self.config.read().await.clone();
        let sup = self.supervisor.snapshot().await;
        let refilter_cidrs =
            fs::read_to_string(self.store.refilter_cidr_path()).unwrap_or_default();
        self.apply_firewall_for_cfg(&cfg, sup.status, &refilter_cidrs, false)
            .await?;
        // `render_vilyr_ruleset` flushes `table inet vilyr` (`proxy_v4`/`proxy_v6` included),
        // so clear `DnsIpCache` on nftables to avoid skipping re-insertion for cached domains.
        if self.firewall_backend == FirewallBackend::Nftables {
            self.dns_cache.clear().await;
        }
        Ok(())
    }

    /// Validates config, builds routing structures, applies firewall rules, clears DNS cache,
    /// and ONLY THEN atomically persists `config.json`.
    pub async fn commit_config_and_routing(&self, new_cfg: AppConfig) -> Result<(), WebError> {
        for node in &new_cfg.nodes {
            validate_node(node)?;
        }

        let refilter_domains =
            fs::read_to_string(self.store.refilter_domains_path()).unwrap_or_default();
        let refilter_cidrs =
            fs::read_to_string(self.store.refilter_cidr_path()).unwrap_or_default();

        let routing_state = Arc::new(RoutingState::from_config(
            &new_cfg,
            &refilter_domains,
            &refilter_cidrs,
        )?);
        drop(refilter_domains);
        let sup = self.supervisor.snapshot().await;
        self.apply_firewall_for_cfg(&new_cfg, sup.status, &refilter_cidrs, true)
            .await?;
        drop(refilter_cidrs);

        self.dns_cache.clear().await;
        self.store.save(&new_cfg)?;

        {
            let mut r = self.routing.write().await;
            *r = routing_state;
        }
        {
            let mut c = self.config.write().await;
            *c = new_cfg.clone();
        }

        self.sse.publish(SseMessage::Status {
            bypass_enabled: new_cfg.bypass_enabled,
            active_node_id: new_cfg.active_node_id.clone(),
            core_status: Self::status_label(sup.status).to_string(),
        });
        Ok(())
    }

    /// Applies a potentially disconnecting change with a Dead-Man's-Switch 30s auto-rollback timer.
    pub async fn apply_with_rollback(
        &self,
        prev_cfg: AppConfig,
        new_cfg: AppConfig,
        reason: &str,
        start_core: bool,
    ) -> Result<RollbackStatusView, WebError> {
        {
            let rb = self.rollback.lock().await;
            if rb.status().pending {
                return Err(WebError::BadRequest(
                    "another activation rollback is already pending confirmation".into(),
                ));
            }
        }

        let effective_mode = self.effective_tproxy_mode(&new_cfg);
        if start_core && !new_cfg.bypass_enabled && new_cfg.active_node().is_some() {
            self.supervisor
                .start_or_restart(&new_cfg, effective_mode, self.dry_run_core_on_switch)
                .await?;
        }

        if let Err(err) = self.commit_config_and_routing(new_cfg).await {
            let _ = self.restore_config_and_core(prev_cfg).await;
            return Err(err);
        }

        let gen = {
            let mut rb = self.rollback.lock().await;
            rb.arm(prev_cfg, reason.to_string(), self.rollback_window)
        };
        let view = self.rollback.lock().await.status();
        self.sse.publish(SseMessage::Rollback {
            pending: view.pending,
            remaining_secs: view.remaining_secs,
            reason: view.reason.clone(),
        });

        let state_clone = self.clone();
        let window = self.rollback_window;
        tokio::spawn(async move {
            tokio::time::sleep(window).await;
            let taken = {
                let mut rb = state_clone.rollback.lock().await;
                rb.take_if_generation(gen)
            };
            if let Some((prev, reason)) = taken {
                let _lock = state_clone.mutation_lock.lock().await;
                let _ = state_clone
                    .supervisor
                    .logs()
                    .push(
                        &format!(
                            "dead-man switch expired for '{reason}'; rolling back configuration"
                        ),
                        &[],
                    )
                    .await;
                let _ = state_clone.restore_config_and_core(prev).await;
                state_clone.sse.publish(SseMessage::Rollback {
                    pending: false,
                    remaining_secs: 0,
                    reason: Some(format!("reverted: {reason}")),
                });
            }
        });

        Ok(view)
    }

    pub async fn restore_config_and_core(&self, cfg: AppConfig) -> Result<(), WebError> {
        if cfg.bypass_enabled || cfg.active_node().is_none() {
            self.supervisor.stop().await;
        } else {
            let mode = self.effective_tproxy_mode(&cfg);
            self.supervisor
                .start_or_restart(&cfg, mode, self.dry_run_core_on_switch)
                .await?;
        }
        self.commit_config_and_routing(cfg).await?;
        Ok(())
    }

    /// Evaluates core runtime status string for API serialization.
    pub fn status_label(status: CoreStatus) -> &'static str {
        match status {
            CoreStatus::Stopped => "stopped",
            CoreStatus::Starting => "starting",
            CoreStatus::Running => "running",
            CoreStatus::SafeMode => "safe_mode",
        }
    }
}

/// Checks whether the selected engine is compatible with the effective packet interception mode.
pub fn engine_compatible_with_mode(
    engine: vilyr_core::EngineKind,
    effective_mode: vilyr_core::TproxyMode,
) -> Result<(), WebError> {
    if engine == vilyr_core::EngineKind::XrayRust
        && effective_mode == vilyr_core::TproxyMode::Redirect
    {
        return Err(WebError::BadRequest(
            "xray-rust requires Linux TPROXY (nftables nft_tproxy+nft_socket or xtables xt_TPROXY+xt_socket); this kernel is in Redirect mode — ensure TPROXY modules are available or keep Xray-core".into(),
        ));
    }
    Ok(())
}

/// Checks whether a node requires immediate warning when switching engines (e.g. Hysteria2 on `xray-rust`).
pub fn node_compatible_with_config(node: &NodeConfig, cfg: &AppConfig) -> Result<(), WebError> {
    if cfg.tuning.engine == vilyr_core::EngineKind::XrayRust
        && node.protocol == ProtocolKind::Hysteria2
    {
        return Err(WebError::BadRequest(
            "Hysteria2 node cannot run on xray-rust engine; switch engine to Xray-core".into(),
        ));
    }
    Ok(())
}

/// Restricts custom core binary paths updated over the web API to allowlisted system prefixes
/// and safe `xray` / `xray-*` fork executable names.
pub fn validate_bin_path(raw: &str) -> Result<(), WebError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return Err(WebError::BadRequest("invalid binary path".into()));
    }
    let allowed = trimmed.starts_with("/usr/bin/")
        || trimmed.starts_with("/usr/local/bin/")
        || trimmed.starts_with("/opt/");
    if !allowed {
        return Err(WebError::BadRequest(
            "binary path must reside under /usr/bin/, /usr/local/bin/, or /opt/".into(),
        ));
    }
    let Some(name) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) else {
        return Err(WebError::BadRequest(
            "binary path missing executable name".into(),
        ));
    };
    let valid_name = name == "xray"
        || (name.starts_with("xray-")
            && name.len() <= 48
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'));
    if !valid_name {
        return Err(WebError::BadRequest(
            "binary filename must be 'xray' or start with 'xray-' (alphanumeric, '-', '_', '.')"
                .into(),
        ));
    }
    Ok(())
}

/// Validates engine tuning ports, memory bounds, and upstream DNS `IP:port` endpoints.
pub fn validate_tuning(tuning: &vilyr_core::EngineTuning) -> Result<(), WebError> {
    if tuning.socks_port == 0 || tuning.redir_port == 0 || tuning.dns_listen_port == 0 {
        return Err(WebError::BadRequest(
            "socks_port, redir_port, and dns_listen_port must be 1..=65535".into(),
        ));
    }
    if tuning.go_mem_limit_mib < 16 || tuning.go_gc_percent == 0 || tuning.buffer_size_kib < 4 {
        return Err(WebError::BadRequest(
            "invalid engine memory or buffer tuning value".into(),
        ));
    }
    if tuning
        .upstream_dns
        .trim()
        .parse::<std::net::SocketAddr>()
        .is_err()
        || tuning
            .upstream_dns_fallback
            .trim()
            .parse::<std::net::SocketAddr>()
            .is_err()
    {
        return Err(WebError::BadRequest(
            "upstream_dns and upstream_dns_fallback must be valid IP:port endpoints".into(),
        ));
    }
    Ok(())
}
