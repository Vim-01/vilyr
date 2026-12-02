pub mod auth;
pub mod error;
pub mod rollback;
pub mod routes;
pub mod sse;
pub mod state;
pub mod telemetry;

pub use auth::AuthManager;
pub use error::WebError;
pub use rollback::{RollbackState, RollbackStatusView};
pub use routes::{build_router, perform_refilter_sync, perform_subscription_sync};
pub use sse::{SseHub, SseMessage, MAX_SSE_CLIENTS};
pub use state::AppState;
pub use telemetry::{
    collect_telemetry, discover_lan_devices, LanDevice, SystemTelemetry, TelemetryHistory,
    TelemetrySummary, TelemetryWindowStats,
};
