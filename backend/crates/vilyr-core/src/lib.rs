pub mod config;
pub mod engine;
pub mod error;
pub mod fetch;
pub mod parser;
pub mod secret;

pub use config::{
    validate_node, AccessSettings, AppConfig, ConfigStore, CoreStatus, CustomRule, DeviceMode,
    DeviceRule, DownloadSettings, EngineKind, EngineTuning, GuardrailSeverity, GuardrailWarning,
    NodeConfig, ProtocolKind, RoutingConfig, RoutingPreset, RuleAction, RuleKind, SnapshotMeta,
    SubscriptionConfig, TlsSettings, TproxyMode, TransportKind, XhttpExtra, XhttpMode,
    XmuxSettings,
};
pub use engine::{
    build_engine_env, build_xray_routing, dry_run_args, engine_binary_path, render_core_config,
    EngineSupervisor, LogRing, SupervisorSnapshot,
};
pub use error::CoreError;
pub use fetch::{
    connect_via_socks5, fetch_text_limited, probe_tcp_latency, probe_url_via_socks5,
    ProxyProbeResult,
};
pub use parser::{evaluate_guardrails, parse_node_uri, parse_subscription_payload, ParseOutcome};
pub use secret::{mask_url_secrets, redact_log_line, RedactedSecret, UNCHANGED_SENTINEL};
