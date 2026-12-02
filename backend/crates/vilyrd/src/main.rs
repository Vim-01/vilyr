use clap_free_args::{parse_args, CliCommand};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tracing::{error, info, warn};
use vilyr_core::config::atomic_write_0600;
use vilyr_core::{
    engine_binary_path, mask_url_secrets, parse_node_uri, redact_log_line, render_core_config,
    AppConfig, ConfigStore, CoreStatus, RoutingPreset,
};
use vilyr_routing::{
    build_nft_params, start_dns_forwarder, DryRunNftDriver, FirewallBackend, IptablesIpsetDriver,
    KernelCapabilities, NftDriver, RoutingState, SysctlManager, SystemNftDriver,
};
use vilyr_web::{
    build_router, collect_telemetry, discover_lan_devices, perform_refilter_sync,
    perform_subscription_sync, AppState, SseMessage,
};

const DEFAULT_STATE_DIR: &str = "/etc/vilyr";

pub(crate) fn detect_default_state_dir() -> PathBuf {
    if Path::new("/opt/etc/vilyr").exists()
        || (Path::new("/opt/etc").exists() && !Path::new("/etc/openwrt_release").exists())
    {
        PathBuf::from("/opt/etc/vilyr")
    } else {
        PathBuf::from(DEFAULT_STATE_DIR)
    }
}

fn proc_udp_has_port(content: &str, hex_port: &str) -> bool {
    content.lines().skip(1).any(|line| {
        line.split_whitespace().nth(1).is_some_and(|local| {
            local
                .to_ascii_uppercase()
                .ends_with(&format!(":{hex_port}"))
        })
    })
}

pub(crate) fn detect_first_run_upstream_dns_from(udp4: &str, udp6: &str) -> String {
    // Port 5053 = 0x13BD (OpenWrt https-dns-proxy)
    if proc_udp_has_port(udp4, "13BD") || proc_udp_has_port(udp6, "13BD") {
        "127.0.0.1:5053".to_string()
    } else {
        "1.1.1.1:53".to_string()
    }
}

fn find_allowlisted_bin(candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .find(|p| Path::new(p).is_file())
        .map(|p| (*p).to_string())
}

fn bootstrap_first_run_config(
    store: &ConfigStore,
) -> Result<AppConfig, Box<dyn std::error::Error>> {
    if store.config_path().exists() {
        return Ok(store.load()?);
    }
    let mut cfg = store.load()?;
    let udp4 = fs::read_to_string("/proc/net/udp").unwrap_or_default();
    let udp6 = fs::read_to_string("/proc/net/udp6").unwrap_or_default();
    cfg.tuning.upstream_dns = detect_first_run_upstream_dns_from(&udp4, &udp6);
    if cfg.tuning.upstream_dns == "1.1.1.1:53" && cfg.tuning.upstream_dns_fallback == "1.1.1.1:53" {
        cfg.tuning.upstream_dns_fallback = "8.8.8.8:53".to_string();
    }
    if let Some(xray) = find_allowlisted_bin(&[
        "/usr/bin/xray",
        "/opt/sbin/xray",
        "/opt/bin/xray",
        "/usr/local/bin/xray",
    ]) {
        cfg.tuning.xray_bin_path = xray;
    }
    if let Some(xray_rs) = find_allowlisted_bin(&[
        "/usr/bin/xray-rust",
        "/opt/sbin/xray-rust",
        "/opt/bin/xray-rust",
        "/usr/local/bin/xray-rust",
    ]) {
        cfg.tuning.xray_rust_bin_path = xray_rs;
    }
    store.save(&cfg)?;
    Ok(cfg)
}

fn build_firewall_driver(dry_run: bool, backend: FirewallBackend) -> Arc<dyn NftDriver> {
    if dry_run {
        Arc::new(DryRunNftDriver::new())
    } else {
        match backend {
            FirewallBackend::Nftables => Arc::new(SystemNftDriver::default()),
            FirewallBackend::Iptables => Arc::new(IptablesIpsetDriver::default()),
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_target(false)
        .compact()
        .init();

    let raw_args: Vec<String> = std::env::args().collect();
    match parse_args(&raw_args) {
        Ok(CliCommand::Daemon(opts)) => {
            if let Err(err) = run_daemon(opts).await {
                error!("vilyrd fatal error: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliCommand::Status { state_dir }) => {
            if let Err(err) = cmd_status(&state_dir) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliCommand::Bypass { state_dir, enabled }) => {
            if let Err(err) = cmd_bypass(&state_dir, enabled).await {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliCommand::ReloadFirewall { state_dir }) => {
            if let Err(err) = cmd_reload_firewall(&state_dir) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliCommand::Diag { state_dir }) => {
            if let Err(err) = cmd_diag(&state_dir) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliCommand::Trace {
            state_dir,
            query,
            mac,
        }) => {
            if let Err(err) = cmd_trace(&state_dir, &query, mac.as_deref()) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliCommand::ParseCheck { uri }) => match parse_node_uri(&uri) {
            Ok(node) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&node).unwrap_or_default()
                );
            }
            Err(e) => {
                eprintln!("parse error: {e}");
                std::process::exit(1);
            }
        },
        Ok(CliCommand::Help) => print_usage(),
        Ok(CliCommand::Version) => println!("vilyrd {}", env!("CARGO_PKG_VERSION")),
        Err(msg) => {
            eprintln!("argument error: {msg}");
            print_usage();
            std::process::exit(2);
        }
    }
}

async fn run_daemon(opts: clap_free_args::DaemonOpts) -> Result<(), Box<dyn std::error::Error>> {
    let store = ConfigStore::new(&opts.state_dir)?;
    let cfg = bootstrap_first_run_config(&store)?;
    let kernel_caps = KernelCapabilities::probe_host();
    let backend = kernel_caps.select_backend(opts.firewall_backend);
    let nft = build_firewall_driver(opts.dry_run_nft, backend);
    let mut sysctl = SysctlManager::default();
    if cfg.tuning.low_ram_sysctl {
        if let Err(e) = sysctl.apply_low_ram() {
            warn!("failed to apply low-ram sysctl on startup: {e}");
        }
    }

    let state = AppState::initialize(store, Arc::clone(&nft), kernel_caps, sysctl, true)?;
    let cfg_now = state.config.read().await.clone();
    info!(
        "vilyrd initialized: backend={}, mode={:?}, state_dir={}",
        state.firewall_backend.as_str(),
        state.effective_tproxy_mode(&cfg_now),
        state.store.state_dir().display()
    );

    let pid_path = state.store.state_dir().join("runtime/vilyrd.pid");
    if let Err(e) = atomic_write_0600(&pid_path, std::process::id().to_string().as_bytes()) {
        warn!("failed to write PID file '{}': {e}", pid_path.display());
    }

    // Bind DNS forwarder dual-stack ([::]:port with IPV6_V6ONLY=0) so both IPv4 & IPv6 DNS queries succeed
    let dns_handle = if !opts.no_dns && cfg_now.tuning.dns_listen_port > 0 {
        let dns_addr = SocketAddr::from((
            std::net::Ipv6Addr::UNSPECIFIED,
            cfg_now.tuning.dns_listen_port,
        ));
        match start_dns_forwarder(
            dns_addr,
            Arc::clone(&state.routing),
            Arc::clone(&nft),
            Arc::clone(&state.dns_cache),
        )
        .await
        {
            Ok(h) => {
                info!("DNS forwarder listening on UDP/TCP {}", h.udp_addr);
                Some(h)
            }
            Err(e) => {
                warn!("failed to bind DNS forwarder on {dns_addr}: {e}");
                None
            }
        }
    } else {
        None
    };

    // Start core BEFORE applying active redirect/tproxy rules; fail open if core rejects config
    let mut active_nft_cfg = cfg_now.clone();
    if !cfg_now.bypass_enabled && cfg_now.active_node().is_some() {
        let mode = state.effective_tproxy_mode(&cfg_now);
        if let Err(e) = state
            .supervisor
            .start_or_restart(&cfg_now, mode, true)
            .await
        {
            warn!("initial core start failed; keeping table inet vilyr bypassed: {e}");
            active_nft_cfg.bypass_enabled = true;
        }
    }
    if let Err(e) = state.commit_config_and_routing(active_nft_cfg).await {
        warn!("initial nftables apply returned warning: {e}");
    }

    // SafeMode fail-open listener: flush table inet vilyr if core hits crash-loop SafeMode
    {
        let state_c = state.clone();
        let mut status_rx = state.supervisor.subscribe_status();
        tokio::spawn(async move {
            loop {
                match status_rx.recv().await {
                    Ok(CoreStatus::SafeMode) => {
                        warn!("core entered SafeMode; flushing table inet vilyr (fail-open)");
                        let _ = state_c.nft.teardown().await;
                        let _ = state_c.nft.configure_tproxy_policy_routing(false).await;
                        state_c.dns_cache.clear().await;
                        let cfg_snap = state_c.config.read().await;
                        state_c.sse.publish(SseMessage::Status {
                            bypass_enabled: cfg_snap.bypass_enabled,
                            active_node_id: cfg_snap.active_node_id.clone(),
                            core_status: "safe_mode".into(),
                        });
                    }
                    Ok(st) => {
                        let cfg_snap = state_c.config.read().await;
                        state_c.sse.publish(SseMessage::Status {
                            bypass_enabled: cfg_snap.bypass_enabled,
                            active_node_id: cfg_snap.active_node_id.clone(),
                            core_status: AppState::status_label(st).into(),
                        });
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
        });
    }

    // Broadcast core log lines to SSE subscribers (handle broadcast lag cleanly)
    {
        let sse = Arc::clone(&state.sse);
        let mut rx = state.supervisor.logs().subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(line) => {
                        if sse.client_count() > 0 {
                            sse.publish(SseMessage::Log { line });
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
        });
    }

    // Sample hardware telemetry every 2s into ring history; publish SSE only when UI clients listen
    {
        let state_c = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                ticker.tick().await;
                let sup = state_c.supervisor.snapshot().await;
                let dir = state_c.store.state_dir().to_path_buf();
                let tel = {
                    let mut hist = state_c.telemetry.lock().await;
                    hist.record(sup.pid, &dir)
                };
                if state_c.sse.client_count() == 0 {
                    continue;
                }
                state_c.sse.publish(SseMessage::Telemetry {
                    mem_available_kib: tel.mem_available_kib,
                    vilyrd_rss_kib: tel.vilyrd_rss_kib,
                    core_rss_kib: tel.core_rss_kib,
                    conntrack_count: tel.conntrack_count,
                    cpu_usage_pct: tel.cpu_usage_pct,
                    cpu_softirq_pct: tel.cpu_softirq_pct,
                    swap_used_kib: tel.swap_used_kib,
                    sockets_used: tel.sockets_used,
                    wan_rx_kbps: tel.wan_rx_kbps,
                    wan_tx_kbps: tel.wan_tx_kbps,
                    core_fds: tel.core_fds,
                    soc_temp_mc: tel.soc_temp_mc,
                });
            }
        });
    }

    // Background subscription auto-sync scheduler (checks every 5m after an initial 60s grace window)
    {
        let state_sub = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(300));
            loop {
                ticker.tick().await;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let subs = {
                    let cfg = state_sub.config.read().await;
                    cfg.subscriptions.clone()
                };
                for sub in subs {
                    if sub.auto_sync_hours == 0 {
                        continue;
                    }
                    let interval_secs = u64::from(sub.auto_sync_hours).saturating_mul(3600);
                    let due = match sub.last_sync_ts {
                        Some(ts) => now.saturating_sub(ts) >= interval_secs,
                        None => true,
                    };
                    if !due {
                        continue;
                    }
                    if let Err(err) = match (
                        perform_subscription_sync(&state_sub, &sub.id, false).await,
                        state_sub.supervisor.snapshot().await.status == CoreStatus::Running,
                    ) {
                        (Ok((count, errs)), _) => {
                            info!(
                                "auto-synced subscription '{}': {count} nodes (warnings={})",
                                sub.name,
                                errs.len()
                            );
                            Ok(())
                        }
                        (Err(_), true) => perform_subscription_sync(&state_sub, &sub.id, true)
                            .await
                            .map(|(count, errs)| {
                                info!(
                                    "auto-synced subscription '{}' via active proxy: {count} nodes (warnings={})",
                                    sub.name,
                                    errs.len()
                                );
                            }),
                        (Err(e), false) => Err(e),
                    } {
                        warn!("auto-sync failed for subscription '{}': {err}", sub.name);
                    }
                }

                // Auto-refresh re:filter lists when previously synced and interval elapsed
                let routing = {
                    let cfg = state_sub.config.read().await;
                    cfg.routing.clone()
                };
                if routing.preset == RoutingPreset::SelectiveRefilter
                    && routing.refilter_auto_sync_hours > 0
                {
                    if let Some(last_ts) = routing.refilter_last_sync_ts {
                        let interval_secs =
                            u64::from(routing.refilter_auto_sync_hours).saturating_mul(3600);
                        if now.saturating_sub(last_ts) >= interval_secs {
                            let core_running =
                                state_sub.supervisor.snapshot().await.status == CoreStatus::Running;
                            let res = match (
                                perform_refilter_sync(&state_sub, false).await,
                                core_running,
                            ) {
                                (Ok(r), _) => Ok(r),
                                (Err(_), true) => perform_refilter_sync(&state_sub, true).await,
                                (Err(e), false) => Err(e),
                            };
                            match res {
                                Ok(r) => info!(
                                    "auto-synced re:filter lists: {} domains, {} CIDRs",
                                    r.refilter_domain_count, r.refilter_cidr_count
                                ),
                                Err(err) => warn!("auto-sync failed for re:filter lists: {err}"),
                            }
                        }
                    }
                }
            }
        });
    }

    // SIGHUP handler for reloading config triggered by `vilyrctl bypass`
    #[cfg(unix)]
    {
        let state_hup = state.clone();
        tokio::spawn(async move {
            if let Ok(mut hup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                while hup.recv().await.is_some() {
                    let _lock = state_hup.mutation_lock.lock().await;
                    match state_hup.store.load() {
                        Ok(reloaded) => {
                            state_hup.rollback.lock().await.confirm();
                            if let Err(e) = state_hup.restore_config_and_core(reloaded).await {
                                warn!("SIGHUP reload failed: {e}");
                            } else {
                                info!("reloaded config.json on SIGHUP");
                            }
                        }
                        Err(e) => warn!("SIGHUP failed reading config.json: {e}"),
                    }
                }
            }
        });
    }

    // SIGUSR1 handler for debounced firewall re-apply (e.g., Keenetic NDM netfilter.d hook)
    #[cfg(unix)]
    {
        let state_usr1 = state.clone();
        tokio::spawn(async move {
            if let Ok(mut usr1) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
            {
                while usr1.recv().await.is_some() {
                    loop {
                        tokio::select! {
                            more = usr1.recv() => {
                                if more.is_none() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(200)) => break,
                        }
                    }
                    let _lock = state_usr1.mutation_lock.lock().await;
                    if let Err(e) = state_usr1.reapply_firewall().await {
                        warn!("SIGUSR1 firewall reapply failed: {e}");
                    } else {
                        info!("re-applied firewall rules on SIGUSR1");
                    }
                }
            }
        });
    }

    let listen_str = opts
        .listen
        .unwrap_or_else(|| cfg_now.access.listen_addr.clone());
    let listener = TcpListener::bind(&listen_str).await?;
    let local_addr = listener.local_addr()?;
    info!("vilyrd HTTP UI/API listening on http://{local_addr}");

    let router = build_router(state.clone());
    let mut shutdown_rx = state.shutdown.subscribe();
    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    });

    let mut server_handle = tokio::spawn(async move { server.await });
    tokio::select! {
        res = &mut server_handle => {
            if let Ok(Err(e)) = res {
                error!("HTTP server exited with error: {e}");
            }
        }
        _ = shutdown_signal() => {
            info!("shutdown signal received; draining HTTP/SSE clients...");
            let _ = state.shutdown.send(true);
            if tokio::time::timeout(Duration::from_secs(2), &mut server_handle).await.is_err() {
                warn!("HTTP drain timeout reached; proceeding with forced teardown");
                server_handle.abort();
            }
        }
    }

    info!("shutting down vilyrd cleanly...");
    let _ = state.shutdown.send(true);
    state.supervisor.stop().await;
    if let Some(h) = dns_handle {
        h.shutdown();
    }
    let _ = state.nft.teardown().await;
    let _ = state.nft.configure_tproxy_policy_routing(false).await;
    let _ = state.sysctl.lock().await.revert();
    let _ = fs::remove_file(&pid_path);
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

fn cmd_status(state_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let store = ConfigStore::new(state_dir)?;
    let cfg = store.load()?;
    let caps = KernelCapabilities::probe_host();
    let backend = caps.select_backend(None);
    let mode = caps.resolve_mode_for(backend, cfg.tuning.tproxy_mode);
    let tel = collect_telemetry(None, state_dir);
    let devices = discover_lan_devices();
    let active_name = cfg
        .active_node()
        .map(|n| n.name.as_str())
        .unwrap_or("<none>");
    println!("vilyrd state_dir   : {}", state_dir.display());
    println!("firewall_backend   : {}", backend.as_str());
    println!("bypass_enabled     : {}", cfg.bypass_enabled);
    println!("engine             : {:?}", cfg.tuning.engine);
    println!("active_node        : {active_name}");
    println!("routing_preset     : {:?}", cfg.routing.preset);
    println!("effective_mode     : {mode:?}");
    println!(
        "mem_avail / total  : {} MiB / {} MiB",
        tel.mem_available_kib / 1024,
        tel.mem_total_kib / 1024
    );
    println!("discovered_devices : {}", devices.len());
    Ok(())
}

async fn cmd_bypass(state_dir: &Path, enabled: bool) -> Result<(), Box<dyn std::error::Error>> {
    let store = ConfigStore::new(state_dir)?;
    let mut cfg = store.load()?;
    cfg.bypass_enabled = enabled;
    store.save(&cfg)?;

    if enabled {
        // Emergency fail-open bypass can safely flush/detach firewall rules immediately
        // even when vilyrd is stopped or unresponsive.
        let caps = KernelCapabilities::probe_host();
        let backend = caps.select_backend(None);
        let mode = caps.resolve_mode_for(backend, cfg.tuning.tproxy_mode);
        let cidrs_txt = fs::read_to_string(store.refilter_cidr_path()).unwrap_or_default();
        let mut params = build_nft_params(&cfg, mode, &cidrs_txt)?;
        params.use_fib_guard = match backend {
            FirewallBackend::Nftables => caps.has_nft_fib,
            FirewallBackend::Iptables => caps.has_xt_addrtype,
        };

        let driver = build_firewall_driver(false, backend);
        if let Err(e) = driver.apply_rules(&params).await {
            warn!("firewall apply_rules warning: {e}");
        }
        let _ = driver.configure_tproxy_policy_routing(false).await;
        signal_daemon_pid(state_dir, libc::SIGHUP);
    } else if !signal_daemon_pid(state_dir, libc::SIGHUP) {
        // Never install live intercept rules into a dead redir_port when vilyrd is not running.
        eprintln!(
            "warning: vilyrd is not running ({}); saved bypass_enabled=false without modifying live firewall rules — start vilyrd to activate",
            state_dir.display()
        );
    }

    println!("bypass_enabled set to {enabled}");
    Ok(())
}

fn signal_daemon_pid(state_dir: &Path, sig: libc::c_int) -> bool {
    let pid_path = state_dir.join("runtime/vilyrd.pid");
    if let Ok(raw_pid) = fs::read_to_string(&pid_path) {
        if let Ok(pid) = raw_pid.trim().parse::<libc::pid_t>() {
            if pid > 0 {
                return unsafe { libc::kill(pid, sig) } == 0;
            }
        }
    }
    false
}

fn cmd_reload_firewall(state_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if signal_daemon_pid(state_dir, libc::SIGUSR1) {
        println!("sent SIGUSR1 to vilyrd ({})", state_dir.display());
    } else {
        println!(
            "vilyrd is not running ({}); skipping SIGUSR1",
            state_dir.display()
        );
    }
    Ok(())
}

fn cmd_diag(state_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let store = ConfigStore::new(state_dir)?;
    let mut cfg = store.load()?;
    let caps = KernelCapabilities::probe_host();
    let backend = caps.select_backend(None);
    let tel = collect_telemetry(None, state_dir);
    let secrets: Vec<String> = cfg
        .all_secrets()
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    for sub in &mut cfg.subscriptions {
        sub.url = mask_url_secrets(&sub.url);
    }
    let exported = redact_log_line(&store.export_masked(&cfg)?, &secret_refs);
    let core_rendered = cfg
        .active_node()
        .and_then(|n| {
            render_core_config(
                &cfg,
                n,
                caps.resolve_mode_for(backend, cfg.tuning.tproxy_mode),
            )
            .ok()
        })
        .map(|v| {
            redact_log_line(
                &serde_json::to_string_pretty(&v).unwrap_or_default(),
                &secret_refs,
            )
        });
    let bin_exists = Path::new(engine_binary_path(&cfg)).exists();

    let bundle = serde_json::json!({
        "telemetry": tel,
        "firewall_backend": backend,
        "kernel_caps": {
            "has_nft_core": caps.has_nft_core,
            "has_nft_redir": caps.has_nft_redir,
            "has_nft_tproxy": caps.has_nft_tproxy,
            "has_nft_socket": caps.has_nft_socket,
            "has_nft_fib": caps.has_nft_fib,
            "has_iptables": caps.has_iptables,
            "has_ipset": caps.has_ipset,
            "has_xt_tproxy": caps.has_xt_tproxy,
            "has_xt_socket": caps.has_xt_socket,
            "has_xt_addrtype": caps.has_xt_addrtype,
        },
        "active_binary_exists": bin_exists,
        "masked_config": serde_json::from_str::<serde_json::Value>(&exported).unwrap_or_default(),
        "redacted_core_preview": core_rendered,
    });
    println!("{}", serde_json::to_string_pretty(&bundle)?);
    Ok(())
}

fn cmd_trace(
    state_dir: &Path,
    query: &str,
    mac: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = ConfigStore::new(state_dir)?;
    let cfg: AppConfig = store.load()?;
    let domains = fs::read_to_string(store.refilter_domains_path()).unwrap_or_default();
    let cidrs = fs::read_to_string(store.refilter_cidr_path()).unwrap_or_default();
    let routing = RoutingState::from_config(&cfg, &domains, &cidrs)?;
    let trace = routing.trace_route(query, mac);
    println!("{}", serde_json::to_string_pretty(&trace)?);
    Ok(())
}

fn print_usage() {
    println!(
        "Vilyr — Edge Selective Router\n\n\
         Usage:\n  \
           vilyrd [--state-dir DIR] [--listen HOST:PORT] [--firewall-backend auto|nftables|iptables] [--dry-run-nft] [--no-dns]\n  \
           vilyrd --version\n  \
           vilyrctl status [--state-dir DIR]\n  \
           vilyrctl bypass <on|off> [--state-dir DIR]\n  \
           vilyrctl reload-firewall [--state-dir DIR]\n  \
           vilyrctl trace <domain-or-ip> [--mac MAC] [--state-dir DIR]\n  \
           vilyrctl diag [--state-dir DIR]\n  \
           vilyrctl parse <uri>"
    );
}

mod clap_free_args {
    use super::detect_default_state_dir;
    use std::path::{Path, PathBuf};
    use vilyr_routing::FirewallBackend;

    pub struct DaemonOpts {
        pub state_dir: PathBuf,
        pub listen: Option<String>,
        pub firewall_backend: Option<FirewallBackend>,
        pub dry_run_nft: bool,
        pub no_dns: bool,
    }

    pub enum CliCommand {
        Daemon(DaemonOpts),
        Status {
            state_dir: PathBuf,
        },
        Bypass {
            state_dir: PathBuf,
            enabled: bool,
        },
        ReloadFirewall {
            state_dir: PathBuf,
        },
        Diag {
            state_dir: PathBuf,
        },
        Trace {
            state_dir: PathBuf,
            query: String,
            mac: Option<String>,
        },
        ParseCheck {
            uri: String,
        },
        Help,
        Version,
    }

    pub fn parse_args(args: &[String]) -> Result<CliCommand, String> {
        let invoked_as_ctl = args
            .first()
            .and_then(|s| Path::new(s).file_name())
            .and_then(|s| s.to_str())
            .is_some_and(|name| name.contains("vilyrctl"));

        let mut rest = &args[1..];
        let mut is_ctl = invoked_as_ctl;
        if !is_ctl && rest.first().map(String::as_str) == Some("ctl") {
            is_ctl = true;
            rest = &rest[1..];
        } else if !is_ctl
            && rest.first().is_some_and(|a| {
                matches!(
                    a.as_str(),
                    "status" | "bypass" | "reload-firewall" | "diag" | "trace" | "parse"
                )
            })
        {
            is_ctl = true;
        }

        if rest.iter().any(|a| a == "-h" || a == "--help") {
            return Ok(CliCommand::Help);
        }
        if rest.iter().any(|a| a == "-V" || a == "--version") {
            return Ok(CliCommand::Version);
        }

        let mut state_dir = detect_default_state_dir();
        let mut listen = None;
        let mut firewall_backend = None;
        let mut dry_run_nft = false;
        let mut no_dns = false;
        let mut mac = None;
        let mut positional = Vec::new();

        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--state-dir" => {
                    i += 1;
                    let val = rest.get(i).ok_or("--state-dir requires a path")?;
                    state_dir = PathBuf::from(val);
                }
                "--listen" => {
                    i += 1;
                    let val = rest.get(i).ok_or("--listen requires HOST:PORT")?;
                    listen = Some(val.clone());
                }
                "--firewall-backend" => {
                    i += 1;
                    let val = rest
                        .get(i)
                        .ok_or("--firewall-backend requires auto|nftables|iptables")?;
                    firewall_backend = match val.as_str() {
                        "auto" => None,
                        "nftables" | "nft" => Some(FirewallBackend::Nftables),
                        "iptables" => Some(FirewallBackend::Iptables),
                        other => {
                            return Err(format!(
                                "invalid --firewall-backend '{other}' (expected auto|nftables|iptables)"
                            ))
                        }
                    };
                }
                "--mac" => {
                    i += 1;
                    let val = rest.get(i).ok_or("--mac requires a MAC address")?;
                    mac = Some(val.clone());
                }
                "--dry-run-nft" => dry_run_nft = true,
                "--no-dns" => no_dns = true,
                flag if flag.starts_with('-') => {
                    return Err(format!("unknown flag '{flag}'"));
                }
                pos => positional.push(pos.to_string()),
            }
            i += 1;
        }

        if !is_ctl {
            return Ok(CliCommand::Daemon(DaemonOpts {
                state_dir,
                listen,
                firewall_backend,
                dry_run_nft,
                no_dns,
            }));
        }

        let sub = positional
            .first()
            .map(String::as_str)
            .ok_or("missing vilyrctl subcommand")?;
        match sub {
            "status" => Ok(CliCommand::Status { state_dir }),
            "diag" => Ok(CliCommand::Diag { state_dir }),
            "reload-firewall" => Ok(CliCommand::ReloadFirewall { state_dir }),
            "bypass" => {
                let val = positional
                    .get(1)
                    .map(String::as_str)
                    .ok_or("bypass requires 'on' or 'off'")?;
                let enabled = match val {
                    "on" | "1" | "true" => true,
                    "off" | "0" | "false" => false,
                    _ => return Err("bypass value must be 'on' or 'off'".into()),
                };
                Ok(CliCommand::Bypass { state_dir, enabled })
            }
            "trace" => {
                let query = positional
                    .get(1)
                    .cloned()
                    .ok_or("trace requires a domain or IP query")?;
                Ok(CliCommand::Trace {
                    state_dir,
                    query,
                    mac,
                })
            }
            "parse" => {
                let uri = positional
                    .get(1)
                    .cloned()
                    .ok_or("parse requires a vless:// or hy2:// URI")?;
                Ok(CliCommand::ParseCheck { uri })
            }
            other => Err(format!("unknown subcommand '{other}'")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::clap_free_args::{parse_args, CliCommand};

    #[test]
    fn parses_multicall_vilyrctl_and_daemon_flags() {
        let args = vec![
            "vilyrd".into(),
            "--state-dir".into(),
            "/tmp/s".into(),
            "--listen".into(),
            "127.0.0.1:18443".into(),
            "--dry-run-nft".into(),
        ];
        match parse_args(&args).expect("daemon args") {
            CliCommand::Daemon(opts) => {
                assert_eq!(opts.state_dir.to_string_lossy(), "/tmp/s");
                assert_eq!(opts.listen.as_deref(), Some("127.0.0.1:18443"));
                assert!(opts.dry_run_nft);
            }
            _ => panic!("expected Daemon"),
        }

        let ctl_args = vec![
            "/usr/bin/vilyrctl".into(),
            "trace".into(),
            "youtube.com".into(),
            "--mac".into(),
            "aa:bb:cc:dd:ee:ff".into(),
        ];
        match parse_args(&ctl_args).expect("ctl args") {
            CliCommand::Trace { query, mac, .. } => {
                assert_eq!(query, "youtube.com");
                assert_eq!(mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
            }
            _ => panic!("expected Trace"),
        }

        let ver_daemon = vec!["vilyrd".into(), "--version".into()];
        assert!(matches!(
            parse_args(&ver_daemon).expect("--version"),
            CliCommand::Version
        ));

        let ver_ctl = vec!["vilyrctl".into(), "-V".into()];
        assert!(matches!(
            parse_args(&ver_ctl).expect("-V"),
            CliCommand::Version
        ));

        let fw_backend_args = vec![
            "vilyrd".into(),
            "--firewall-backend".into(),
            "iptables".into(),
        ];
        match parse_args(&fw_backend_args).expect("fw backend") {
            CliCommand::Daemon(opts) => {
                assert_eq!(
                    opts.firewall_backend,
                    Some(vilyr_routing::FirewallBackend::Iptables)
                );
            }
            _ => panic!("expected Daemon"),
        }

        let reload_fw_args = vec![
            "/opt/sbin/vilyrctl".into(),
            "reload-firewall".into(),
            "--state-dir".into(),
            "/opt/etc/vilyr".into(),
        ];
        match parse_args(&reload_fw_args).expect("reload-firewall") {
            CliCommand::ReloadFirewall { state_dir } => {
                assert_eq!(state_dir.to_string_lossy(), "/opt/etc/vilyr");
            }
            _ => panic!("expected ReloadFirewall"),
        }
    }

    #[test]
    fn detects_upstream_dns_on_first_run_from_proc_udp() {
        let with_5053 =
            "  sl  local_address rem_address   st\n   0: 0100007F:13BD 00000000:0000 07\n";
        assert_eq!(
            super::detect_first_run_upstream_dns_from(with_5053, ""),
            "127.0.0.1:5053"
        );
        assert_eq!(
            super::detect_first_run_upstream_dns_from("", ""),
            "1.1.1.1:53"
        );
    }
}
