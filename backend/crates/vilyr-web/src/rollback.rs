use serde::Serialize;
use std::time::{Duration, Instant};
use vilyr_core::AppConfig;

pub const DEFAULT_ROLLBACK_WINDOW: Duration = Duration::from_secs(30);

/// Public view of pending activation confirmation timer.
#[derive(Debug, Clone, Serialize)]
pub struct RollbackStatusView {
    pub pending: bool,
    pub remaining_secs: u64,
    pub reason: Option<String>,
}

/// Holds a staged rollback snapshot until operator confirms within the Dead-Man's-Switch window.
#[derive(Debug, Default)]
pub struct RollbackState {
    pending: Option<PendingRollback>,
    generation: u64,
}

#[derive(Debug)]
struct PendingRollback {
    previous_config: AppConfig,
    deadline: Instant,
    reason: String,
}

impl RollbackState {
    pub fn arm(&mut self, previous_config: AppConfig, reason: String, window: Duration) -> u64 {
        self.generation += 1;
        self.pending = Some(PendingRollback {
            previous_config,
            deadline: Instant::now() + window,
            reason,
        });
        self.generation
    }

    pub fn confirm(&mut self) -> bool {
        if self.pending.is_some() {
            self.generation += 1;
            self.pending = None;
            true
        } else {
            false
        }
    }

    pub fn take_if_generation(&mut self, expected_gen: u64) -> Option<(AppConfig, String)> {
        if self.generation != expected_gen {
            return None;
        }
        self.generation += 1;
        self.pending.take().map(|p| (p.previous_config, p.reason))
    }

    pub fn take_manual_revert(&mut self) -> Option<(AppConfig, String)> {
        self.generation += 1;
        self.pending.take().map(|p| (p.previous_config, p.reason))
    }

    pub fn status(&self) -> RollbackStatusView {
        match &self.pending {
            Some(p) => {
                let rem = p
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                RollbackStatusView {
                    pending: true,
                    remaining_secs: rem,
                    reason: Some(p.reason.clone()),
                }
            }
            None => RollbackStatusView {
                pending: false,
                remaining_secs: 0,
                reason: None,
            },
        }
    }
}
