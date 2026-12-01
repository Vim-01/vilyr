use crate::error::WebError;
use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use shunt_core::config::{atomic_write_0600, now_unix_secs};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

pub const SESSION_COOKIE_NAME: &str = "shunt_session";
const MAX_SESSIONS: usize = 16;
const MAX_RATE_LIMIT_IPS: usize = 128;
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MIN_PASSWORD_LEN: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAuth {
    username: String,
    password_hash: String,
    updated_ts: u64,
}

/// Active authenticated session record.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub username: String,
    pub csrf_token: String,
    pub last_seen: Instant,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
struct RateLimitEntry {
    failures: u32,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Serialize)]
pub struct SessionStatusView {
    pub initialized: bool,
    pub authenticated: bool,
    pub username: Option<String>,
    pub csrf_token: Option<String>,
}

/// Thread-safe authentication, Argon2id (single-flight 16 MiB), CSRF, and IP rate-limit manager.
pub struct AuthManager {
    auth_file: PathBuf,
    creds: Mutex<Option<PersistedAuth>>,
    /// Serializes Argon2id hashes inside `spawn_blocking` so concurrent requests cannot OOM a 256 MiB router.
    hash_gate: Arc<Mutex<()>>,
    sessions: Mutex<HashMap<String, SessionInfo>>,
    rate_limits: Mutex<HashMap<IpAddr, RateLimitEntry>>,
    in_flight_ips: StdMutex<HashSet<IpAddr>>,
}

struct InFlightIpGuard<'a> {
    set: &'a StdMutex<HashSet<IpAddr>>,
    ip: IpAddr,
}

impl Drop for InFlightIpGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.set.lock() {
            g.remove(&self.ip);
        }
    }
}

impl AuthManager {
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, WebError> {
        let dir = state_dir.into();
        fs::create_dir_all(&dir).map_err(|e| WebError::Internal(e.to_string()))?;
        let auth_file = dir.join("auth.json");
        let creds = if auth_file.exists() {
            let raw = fs::read_to_string(&auth_file)
                .map_err(|e| WebError::Internal(format!("read auth.json: {e}")))?;
            Some(
                serde_json::from_str::<PersistedAuth>(&raw)
                    .map_err(|e| WebError::Internal(format!("parse auth.json: {e}")))?,
            )
        } else {
            None
        };
        Ok(Self {
            auth_file,
            creds: Mutex::new(creds),
            hash_gate: Arc::new(Mutex::new(())),
            sessions: Mutex::new(HashMap::new()),
            rate_limits: Mutex::new(HashMap::new()),
            in_flight_ips: StdMutex::new(HashSet::new()),
        })
    }

    pub async fn is_initialized(&self) -> bool {
        self.creds.lock().await.is_some()
    }

    /// Performs first-time admin setup (only allowed when uninitialized and from RFC1918/loopback).
    pub async fn setup_initial(
        &self,
        peer_ip: Option<IpAddr>,
        username: &str,
        password: &str,
    ) -> Result<(String, SessionInfo), WebError> {
        let Some(ip) = peer_ip else {
            return Err(WebError::Forbidden(
                "initial setup requires a verified LAN/loopback client address".into(),
            ));
        };
        if !is_lan_or_loopback(ip) {
            return Err(WebError::Forbidden(
                "initial setup is restricted to local LAN or loopback interfaces".into(),
            ));
        }

        validate_credentials_input(username, password)?;

        {
            let guard = self.creds.lock().await;
            if guard.is_some() {
                return Err(WebError::Forbidden(
                    "authentication is already configured".into(),
                ));
            }
        }

        let hash = self.hash_password(password.to_string()).await?;
        let persisted = PersistedAuth {
            username: username.trim().to_string(),
            password_hash: hash,
            updated_ts: now_unix_secs(),
        };

        let bytes =
            serde_json::to_vec_pretty(&persisted).map_err(|e| WebError::Internal(e.to_string()))?;
        {
            let mut guard = self.creds.lock().await;
            if guard.is_some() {
                return Err(WebError::Forbidden(
                    "authentication is already configured".into(),
                ));
            }
            atomic_write_0600(&self.auth_file, &bytes)?;
            *guard = Some(persisted.clone());
        }

        self.create_session(&persisted.username).await
    }

    /// Authenticates username + password with IP backoff rate limiting, returning `(cookie_token, SessionInfo)`.
    pub async fn login(
        &self,
        peer_ip: Option<IpAddr>,
        username: &str,
        password: &str,
    ) -> Result<(String, SessionInfo), WebError> {
        let ip = peer_ip.unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
        let _in_flight = {
            let mut g = self
                .in_flight_ips
                .lock()
                .map_err(|_| WebError::Internal("auth lock poisoned".into()))?;
            if !g.insert(ip) {
                return Err(WebError::TooManyRequests(
                    "concurrent login attempt in progress for this IP".into(),
                ));
            }
            InFlightIpGuard {
                set: &self.in_flight_ips,
                ip,
            }
        };
        self.check_rate_limit(ip).await?;

        let stored = {
            let guard = self.creds.lock().await;
            guard.clone()
        }
        .ok_or_else(|| WebError::Forbidden("admin account has not been initialized yet".into()))?;

        let user_ok = constant_time_eq_str(username.trim(), &stored.username);
        let pass_ok = self
            .verify_password(password.to_string(), stored.password_hash.clone())
            .await?;

        if !(user_ok && pass_ok) {
            self.record_failure(ip).await;
            return Err(WebError::Unauthorized(
                "invalid username or password".into(),
            ));
        }

        self.clear_rate_limit(ip).await;
        self.create_session(&stored.username).await
    }

    /// Changes the admin password after verifying the current password, rotating all active sessions.
    pub async fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), WebError> {
        if new_password.len() < MIN_PASSWORD_LEN {
            return Err(WebError::BadRequest(format!(
                "password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }

        let stored = {
            let guard = self.creds.lock().await;
            guard.clone()
        }
        .ok_or_else(|| WebError::Forbidden("admin account not initialized".into()))?;

        let ok = self
            .verify_password(current_password.to_string(), stored.password_hash.clone())
            .await?;
        if !ok {
            return Err(WebError::Unauthorized(
                "current password is incorrect".into(),
            ));
        }

        let new_hash = self.hash_password(new_password.to_string()).await?;
        let updated = PersistedAuth {
            username: stored.username,
            password_hash: new_hash,
            updated_ts: now_unix_secs(),
        };
        let bytes =
            serde_json::to_vec_pretty(&updated).map_err(|e| WebError::Internal(e.to_string()))?;

        {
            let mut guard = self.creds.lock().await;
            atomic_write_0600(&self.auth_file, &bytes)?;
            *guard = Some(updated);
        }
        self.sessions.lock().await.clear();
        Ok(())
    }

    /// Validates an incoming session cookie and optional CSRF header for mutating endpoints.
    pub async fn authenticate(
        &self,
        session_token: Option<&str>,
        csrf_header: Option<&str>,
        require_csrf: bool,
    ) -> Result<SessionInfo, WebError> {
        let token = session_token
            .filter(|t| !t.is_empty())
            .ok_or_else(|| WebError::Unauthorized("missing session cookie".into()))?;

        let now = Instant::now();
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, s| s.expires_at > now);

        let session = sessions
            .get_mut(token)
            .ok_or_else(|| WebError::Unauthorized("invalid or expired session".into()))?;

        if require_csrf {
            let supplied = csrf_header
                .filter(|c| !c.is_empty())
                .ok_or_else(|| WebError::Forbidden("missing X-CSRF-Token header".into()))?;
            if !constant_time_eq_str(supplied, &session.csrf_token) {
                return Err(WebError::Forbidden("invalid X-CSRF-Token".into()));
            }
        }

        session.last_seen = now;
        Ok(session.clone())
    }

    /// Creates a new session cookie directly after setup so initial setup logs the user in.
    pub async fn create_session(&self, username: &str) -> Result<(String, SessionInfo), WebError> {
        let sid = random_token_32()?;
        let csrf = random_token_32()?;
        let now = Instant::now();
        let info = SessionInfo {
            username: username.to_string(),
            csrf_token: csrf,
            last_seen: now,
            expires_at: now + SESSION_TTL,
        };

        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, s| s.expires_at > now);
        while sessions.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
        sessions.insert(sid.clone(), info.clone());
        Ok((sid, info))
    }

    pub async fn logout(&self, session_token: Option<&str>) {
        if let Some(tok) = session_token {
            self.sessions.lock().await.remove(tok);
        }
    }

    async fn hash_password(&self, password: String) -> Result<String, WebError> {
        let _gate = self.hash_gate.lock().await;
        let salt_bytes = random_bytes::<16>()?;
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| WebError::Internal(format!("salt encode: {e}")))?;

        tokio::task::spawn_blocking(move || {
            let params = Params::new(16384, 2, 1, None)
                .map_err(|e| WebError::Internal(format!("argon2 params: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password(password.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| WebError::Internal(format!("argon2 hash: {e}")))
        })
        .await
        .map_err(|e| WebError::Internal(format!("argon2 join: {e}")))?
    }

    async fn verify_password(
        &self,
        password: String,
        stored_hash: String,
    ) -> Result<bool, WebError> {
        let _gate = self.hash_gate.lock().await;
        tokio::task::spawn_blocking(move || {
            let parsed = PasswordHash::new(&stored_hash)
                .map_err(|e| WebError::Internal(format!("stored password hash corrupt: {e}")))?;
            let params = Params::new(16384, 2, 1, None)
                .map_err(|e| WebError::Internal(format!("argon2 params: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
        })
        .await
        .map_err(|e| WebError::Internal(format!("argon2 join: {e}")))?
    }

    async fn check_rate_limit(&self, ip: IpAddr) -> Result<(), WebError> {
        let now = Instant::now();
        let limits = self.rate_limits.lock().await;
        if let Some(entry) = limits.get(&ip) {
            if let Some(until) = entry.blocked_until {
                if until > now {
                    let secs = until.duration_since(now).as_secs().max(1);
                    return Err(WebError::TooManyRequests(format!(
                        "too many failed logins; retry in {secs}s"
                    )));
                }
            }
        }
        Ok(())
    }

    async fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut limits = self.rate_limits.lock().await;
        if limits.len() >= MAX_RATE_LIMIT_IPS {
            if let Some(oldest) = limits
                .iter()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(k, _)| *k)
            {
                limits.remove(&oldest);
            }
        }
        let entry = limits.entry(ip).or_insert(RateLimitEntry {
            failures: 0,
            blocked_until: None,
            last_seen: now,
        });
        entry.failures += 1;
        entry.last_seen = now;
        if entry.failures >= 5 {
            let exp = (entry.failures - 5).min(5);
            let secs = (5u64 << exp).min(300);
            entry.blocked_until = Some(now + Duration::from_secs(secs));
        }
    }

    async fn clear_rate_limit(&self, ip: IpAddr) {
        self.rate_limits.lock().await.remove(&ip);
    }
}

fn validate_credentials_input(username: &str, password: &str) -> Result<(), WebError> {
    let u = username.trim();
    if u.is_empty() || u.len() > 64 {
        return Err(WebError::BadRequest(
            "username must be 1..=64 characters".into(),
        ));
    }
    if password.len() < MIN_PASSWORD_LEN {
        return Err(WebError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

/// Checks whether `ip` belongs to loopback, RFC1918 private LAN, IPv4 link-local, or IPv6 ULA/LLA.
pub fn is_lan_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_private() || mapped.is_link_local();
            }
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

/// Constant-time comparison of two UTF-8 strings.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn random_bytes<const N: usize>() -> Result<[u8; N], WebError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|e| WebError::Internal(format!("getrandom failure: {e}")))?;
    Ok(buf)
}

fn random_token_32() -> Result<String, WebError> {
    let bytes = random_bytes::<24>()?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Extracts `shunt_session=<val>` from HTTP `Cookie` header.
pub fn extract_session_cookie(cookie_header: Option<&str>) -> Option<String> {
    let hdr = cookie_header?;
    for part in hdr.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            return Some(val.trim().to_string());
        }
    }
    None
}
