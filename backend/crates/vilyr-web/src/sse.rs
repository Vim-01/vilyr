use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

pub const MAX_SSE_CLIENTS: usize = 8;

/// Server-Sent Event payload delivered on `/api/v1/events`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "topic", rename_all = "snake_case")]
pub enum SseMessage {
    Status {
        bypass_enabled: bool,
        active_node_id: Option<String>,
        core_status: String,
    },
    Rollback {
        pending: bool,
        remaining_secs: u64,
        reason: Option<String>,
    },
    Log {
        line: String,
    },
    Telemetry {
        mem_available_kib: u64,
        vilyrd_rss_kib: u64,
        core_rss_kib: u64,
        conntrack_count: u64,
        cpu_usage_pct: f32,
        cpu_softirq_pct: f32,
        swap_used_kib: u64,
        sockets_used: u64,
        wan_rx_kbps: u64,
        wan_tx_kbps: u64,
        core_fds: u64,
        soc_temp_mc: Option<i64>,
    },
}

/// Broadcast hub enforcing an 8-client cap for SSE connections.
#[derive(Debug)]
pub struct SseHub {
    tx: broadcast::Sender<SseMessage>,
    active_clients: Arc<AtomicUsize>,
}

/// RAII guard decrementing active SSE client counter on stream drop.
pub struct SseClientGuard {
    active_clients: Arc<AtomicUsize>,
}

impl Drop for SseClientGuard {
    fn drop(&mut self) {
        self.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SseHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(128);
        Self {
            tx,
            active_clients: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn publish(&self, msg: SseMessage) {
        let _ = self.tx.send(msg);
    }

    pub fn try_subscribe(&self) -> Option<(broadcast::Receiver<SseMessage>, SseClientGuard)> {
        loop {
            let cur = self.active_clients.load(Ordering::Acquire);
            if cur >= MAX_SSE_CLIENTS {
                return None;
            }
            if self
                .active_clients
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some((
                    self.tx.subscribe(),
                    SseClientGuard {
                        active_clients: Arc::clone(&self.active_clients),
                    },
                ));
            }
        }
    }

    pub fn client_count(&self) -> usize {
        self.active_clients.load(Ordering::Relaxed)
    }
}

impl Default for SseHub {
    fn default() -> Self {
        Self::new()
    }
}
