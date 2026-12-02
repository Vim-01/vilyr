use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Sentinel emitted by API responses and masked exports for preserved secrets.
pub const UNCHANGED_SENTINEL: &str = "__UNCHANGED__";

/// Sensitive string wrapper whose `Display`, `Debug`, and default `Serialize`
/// implementations never reveal the raw secret value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    /// Creates a new secret wrapper from a plaintext value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret value for internal runtime/storage use only.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` if the incoming value equals the unchanged sentinel.
    pub fn is_unchanged_sentinel(&self) -> bool {
        self.0 == UNCHANGED_SENTINEL
    }

    /// Resolves an incoming API/import update against an existing secret.
    /// If the incoming value equals [`UNCHANGED_SENTINEL`], the existing value is kept.
    pub fn resolve_update(&self, existing: &Self) -> Self {
        if self.is_unchanged_sentinel() {
            existing.clone()
        } else {
            self.clone()
        }
    }
}

impl From<String> for RedactedSecret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for RedactedSecret {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("RedactedSecret(\"\")")
        } else {
            f.write_str("RedactedSecret(\"[REDACTED]\")")
        }
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            Ok(())
        } else {
            f.write_str("[REDACTED]")
        }
    }
}

impl Serialize for RedactedSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.is_empty() {
            serializer.serialize_str("")
        } else {
            serializer.serialize_str(UNCHANGED_SENTINEL)
        }
    }
}

impl<'de> Deserialize<'de> for RedactedSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self(s))
    }
}

/// Redacts all sensitive tokens, secrets, URI credentials, JSON/query secrets, and HTTP headers.
pub fn redact_log_line(line: &str, secrets: &[&str]) -> String {
    let mut out = line.to_string();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }

    for scheme in ["vless://", "hy2://", "hysteria2://"] {
        out = redact_uri_userinfo(&out, scheme);
    }

    out = redact_header_values_ci(
        &out,
        &["authorization:", "cookie:", "set-cookie:", "x-csrf-token:"],
    );
    out = redact_kv_prefix(
        &out,
        "vilyr_session=",
        &[';', '&', ' ', '"', '\'', '\r', '\n'],
    );
    out = redact_kv_prefix(&out, "sid=", &['&', '#', ' ', '"', '\'', '\r', '\n']);

    for key in [
        "\"id\":",
        "\"auth\":",
        "\"password\":",
        "\"shortId\":",
        "\"publicKey\":",
    ] {
        out = redact_json_string_field(&out, key);
    }

    out
}

/// Masks path and query segments of an HTTP/HTTPS URL while preserving `scheme://host[:port]`.
pub fn mask_url_secrets(url: &str) -> String {
    let trimmed = url.trim();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let hostport = &rest[..cut];
            return if cut < rest.len() {
                format!("{scheme}{hostport}/[REDACTED]")
            } else {
                format!("{scheme}{hostport}")
            };
        }
    }
    "[REDACTED_URL]".to_string()
}

fn redact_header_values_ci(input: &str, headers_lower: &[&str]) -> String {
    let mut out = input.to_string();
    for hdr in headers_lower {
        let mut cursor = 0usize;
        loop {
            let lower_tail = out[cursor..].to_ascii_lowercase();
            let Some(rel) = lower_tail.find(hdr) else {
                break;
            };
            let prefix_end = cursor + rel + hdr.len();
            let end_rel = out[prefix_end..]
                .find(['\r', '\n'])
                .unwrap_or(out.len() - prefix_end);
            out.replace_range(prefix_end..prefix_end + end_rel, " [REDACTED]");
            cursor = prefix_end + " [REDACTED]".len();
        }
    }
    out
}

fn redact_kv_prefix(input: &str, prefix: &str, terminators: &[char]) -> String {
    let mut out = input.to_string();
    let mut cursor = 0usize;
    while let Some(rel) = out[cursor..].find(prefix) {
        let val_start = cursor + rel + prefix.len();
        let val_len = out[val_start..]
            .find(terminators)
            .unwrap_or(out.len() - val_start);
        if val_len > 0 {
            out.replace_range(val_start..val_start + val_len, "[REDACTED]");
            cursor = val_start + "[REDACTED]".len();
        } else {
            cursor = val_start;
        }
    }
    out
}

fn redact_json_string_field(input: &str, field_prefix: &str) -> String {
    let mut out = input.to_string();
    let mut cursor = 0usize;
    while let Some(rel) = out[cursor..].find(field_prefix) {
        let after_colon = cursor + rel + field_prefix.len();
        let ws_skip = out[after_colon..]
            .bytes()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let quote_pos = after_colon + ws_skip;
        if out.as_bytes().get(quote_pos) == Some(&b'"') {
            let val_start = quote_pos + 1;
            if let Some(end_rel) = out[val_start..].find('"') {
                if end_rel > 0 {
                    out.replace_range(val_start..val_start + end_rel, "[REDACTED]");
                    cursor = val_start + "[REDACTED]".len() + 1;
                    continue;
                }
            }
        }
        cursor = after_colon;
    }
    out
}

fn redact_uri_userinfo(input: &str, scheme: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel) = input[cursor..].find(scheme) {
        let start = cursor + rel;
        result.push_str(&input[cursor..start + scheme.len()]);
        let after_scheme = start + scheme.len();
        if let Some(at_rel) = input[after_scheme..].find('@') {
            let space_or_end = input[after_scheme..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(input.len() - after_scheme);
            if at_rel < space_or_end {
                result.push_str("[REDACTED]@");
                cursor = after_scheme + at_rel + 1;
                continue;
            }
        }
        cursor = after_scheme;
    }

    result.push_str(&input[cursor..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_never_leaks_via_debug_display_or_default_json() {
        let secret = RedactedSecret::new("my-super-secret-uuid");
        assert_eq!(format!("{secret:?}"), "RedactedSecret(\"[REDACTED]\")");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        let serialized = serde_json::to_string(&secret).expect("serialize");
        assert_eq!(serialized, "\"__UNCHANGED__\"");
        assert!(!serialized.contains("my-super-secret-uuid"));
    }

    #[test]
    fn resolve_update_preserves_existing_on_sentinel() {
        let existing = RedactedSecret::new("real-key");
        let incoming_same = RedactedSecret::new(UNCHANGED_SENTINEL);
        let incoming_new = RedactedSecret::new("rotated-key");
        assert_eq!(incoming_same.resolve_update(&existing).expose(), "real-key");
        assert_eq!(
            incoming_new.resolve_update(&existing).expose(),
            "rotated-key"
        );
    }

    #[test]
    fn redact_log_line_masks_secrets_uris_and_headers() {
        let line =
            "dial vless://abc12345-6789@example.com:443?pbk=PUBKEY123 Authorization: Bearer tok123";
        let redacted = redact_log_line(line, &["PUBKEY123", "abc12345-6789"]);
        assert!(!redacted.contains("abc12345-6789"));
        assert!(!redacted.contains("PUBKEY123"));
        assert!(!redacted.contains("tok123"));
        assert!(redacted.contains("[REDACTED]@example.com:443"));
    }
}
