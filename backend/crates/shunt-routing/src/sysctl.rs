use crate::error::RoutingError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

const LOW_RAM_TCP_RMEM: &str = "4096 65536 524288";
const LOW_RAM_TCP_WMEM: &str = "4096 65536 524288";

/// Snapshot of kernel TCP memory sysctl values and whether Low-RAM tuning is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlState {
    pub tcp_rmem: String,
    pub tcp_wmem: String,
    pub low_ram_active: bool,
    pub original_tcp_rmem: Option<String>,
    pub original_tcp_wmem: Option<String>,
}

/// Safe reader/writer/reverter for `/proc/sys/net/ipv4/tcp_{r,w}mem`.
#[derive(Debug, Clone)]
pub struct SysctlManager {
    proc_sys_root: PathBuf,
    saved_original: Option<(String, String)>,
}

impl Default for SysctlManager {
    fn default() -> Self {
        Self::new("/proc/sys")
    }
}

impl SysctlManager {
    pub fn new(proc_sys_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_sys_root: proc_sys_root.into(),
            saved_original: None,
        }
    }

    fn rmem_path(&self) -> PathBuf {
        self.proc_sys_root.join("net/ipv4/tcp_rmem")
    }

    fn wmem_path(&self) -> PathBuf {
        self.proc_sys_root.join("net/ipv4/tcp_wmem")
    }

    /// Reads current live sysctl parameters.
    pub fn read_state(&self) -> Result<SysctlState, RoutingError> {
        let tcp_rmem = normalize_ws(
            &fs::read_to_string(self.rmem_path())
                .map_err(|e| RoutingError::Sysctl(format!("read tcp_rmem: {e}")))?,
        );
        let tcp_wmem = normalize_ws(
            &fs::read_to_string(self.wmem_path())
                .map_err(|e| RoutingError::Sysctl(format!("read tcp_wmem: {e}")))?,
        );
        Ok(SysctlState {
            low_ram_active: tcp_rmem == LOW_RAM_TCP_RMEM && tcp_wmem == LOW_RAM_TCP_WMEM,
            tcp_rmem,
            tcp_wmem,
            original_tcp_rmem: self.saved_original.as_ref().map(|(r, _)| r.clone()),
            original_tcp_wmem: self.saved_original.as_ref().map(|(_, w)| w.clone()),
        })
    }

    /// Applies the 512 KiB Low-RAM TCP window bounds, caching original values first.
    pub fn apply_low_ram(&mut self) -> Result<SysctlState, RoutingError> {
        let current = self.read_state()?;
        if self.saved_original.is_none() {
            self.saved_original = Some((current.tcp_rmem, current.tcp_wmem));
        }
        fs::write(self.rmem_path(), format!("{LOW_RAM_TCP_RMEM}\n"))
            .map_err(|e| RoutingError::Sysctl(format!("write tcp_rmem: {e}")))?;
        fs::write(self.wmem_path(), format!("{LOW_RAM_TCP_WMEM}\n"))
            .map_err(|e| RoutingError::Sysctl(format!("write tcp_wmem: {e}")))?;
        self.read_state()
    }

    /// Reverts `tcp_rmem`/`tcp_wmem` to the values saved before [`Self::apply_low_ram`].
    pub fn revert(&mut self) -> Result<SysctlState, RoutingError> {
        if let Some((orig_r, orig_w)) = self.saved_original.take() {
            fs::write(self.rmem_path(), format!("{orig_r}\n"))
                .map_err(|e| RoutingError::Sysctl(format!("revert tcp_rmem: {e}")))?;
            fs::write(self.wmem_path(), format!("{orig_w}\n"))
                .map_err(|e| RoutingError::Sysctl(format!("revert tcp_wmem: {e}")))?;
        }
        self.read_state()
    }
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sysctl_apply_and_revert_roundtrip_on_temp_proc() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("shunt_sysctl_{}_{nanos}", std::process::id()));
        fs::create_dir_all(root.join("net/ipv4")).expect("mkdir");
        fs::write(root.join("net/ipv4/tcp_rmem"), "4096\t131072\t6291456\n").expect("write");
        fs::write(root.join("net/ipv4/tcp_wmem"), "4096\t16384\t4194304\n").expect("write");

        let mut mgr = SysctlManager::new(&root);
        let init = mgr.read_state().expect("read");
        assert!(!init.low_ram_active);

        let low = mgr.apply_low_ram().expect("apply");
        assert!(low.low_ram_active);
        assert_eq!(low.tcp_rmem, LOW_RAM_TCP_RMEM);

        let rev = mgr.revert().expect("revert");
        assert!(!rev.low_ram_active);
        assert_eq!(rev.tcp_rmem, "4096 131072 6291456");

        let _ = fs::remove_dir_all(root);
    }
}
