use crate::config::{
    DownloadSettings, EngineKind, EngineTuning, GuardrailSeverity, GuardrailWarning, NodeConfig,
    ProtocolKind, TlsSettings, TransportKind, XhttpExtra, XhttpMode, XmuxSettings,
};
use crate::error::CoreError;
use crate::secret::RedactedSecret;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

static NODE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result of parsing single or multi-line link / subscription text.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParseOutcome {
    pub nodes: Vec<NodeConfig>,
    pub skipped_lines: usize,
    pub errors: Vec<String>,
}

/// Evaluates 256 MiB hardware OOM and core compatibility guardrails for a node.
pub fn evaluate_guardrails(node: &NodeConfig, tuning: &EngineTuning) -> Vec<GuardrailWarning> {
    let mut warnings = Vec::new();

    if node.transport == TransportKind::Xhttp {
        let mode = node.xhttp_mode.unwrap_or(XhttpMode::Auto);
        if matches!(mode, XhttpMode::PacketUp | XhttpMode::Auto) {
            if let Some(extra) = &node.xhttp_extra {
                if let Some(max_post) = extra.sc_max_each_post_bytes {
                    if max_post > 131_072 {
                        warnings.push(GuardrailWarning {
                            code: "xhttp_post_bytes_high".into(),
                            severity: GuardrailSeverity::Warning,
                            message: format!(
                                "XHTTP scMaxEachPostBytes={max_post} exceeds 128 KiB OOM guardrail for 256 MiB routers"
                            ),
                            recommendation: Some(
                                "Clamp scMaxEachPostBytes to <= 65536 (64 KiB) for packet-up stability."
                                    .into(),
                            ),
                        });
                    }
                }
                if let Some(buffered) = extra.sc_max_buffered_posts {
                    if buffered > 8 {
                        warnings.push(GuardrailWarning {
                            code: "xhttp_buffered_posts_high".into(),
                            severity: GuardrailSeverity::Warning,
                            message: format!(
                                "XHTTP scMaxBufferedPosts={buffered} increases upload queue RAM under packet loss"
                            ),
                            recommendation: Some("Set scMaxBufferedPosts <= 8.".into()),
                        });
                    }
                }
            }
        }
    }

    if node.protocol == ProtocolKind::Hysteria2 && tuning.engine == EngineKind::XrayRust {
        warnings.push(GuardrailWarning {
            code: "hy2_unsupported_xray_rust".into(),
            severity: GuardrailSeverity::Critical,
            message: "xray-rust does not support Hysteria2 outbounds; switch engine to Xray-core."
                .into(),
            recommendation: Some("Switch active core to Xray-core or select a VLESS node.".into()),
        });
    }

    if node.tls.security == "reality" {
        if node.tls.sni.trim().is_empty() {
            warnings.push(GuardrailWarning {
                code: "reality_missing_sni".into(),
                severity: GuardrailSeverity::Warning,
                message: "REALITY node has empty SNI (serverName).".into(),
                recommendation: Some("Set a valid TLS 1.3 decoy domain SNI.".into()),
            });
        }
        if node.tls.pq_mldsa65_verify.is_some() && tuning.engine == EngineKind::XrayRust {
            warnings.push(GuardrailWarning {
                code: "reality_pq_check_rust".into(),
                severity: GuardrailSeverity::Info,
                message: "Post-quantum ML-DSA65/X25519MLKEM768 verify parameters present; verify dry-run on xray-rust.".into(),
                recommendation: Some("Test handshake via Self-Check or switch to Xray-core if rejected.".into()),
            });
        }
    }

    if node.tls.allow_insecure && node.tls.security == "tls" {
        warnings.push(GuardrailWarning {
            code: "tls_allow_insecure".into(),
            severity: GuardrailSeverity::Warning,
            message: "TLS certificate verification is disabled (allowInsecure=true).".into(),
            recommendation: Some(
                "Disable allowInsecure in production unless using pinSHA256.".into(),
            ),
        });
    }

    if tuning.buffer_size_kib > 128 {
        warnings.push(GuardrailWarning {
            code: "high_buffer_size".into(),
            severity: GuardrailSeverity::Warning,
            message: format!(
                "Core bufferSize={} KiB may trigger OOM under concurrent torrents/streams on 256 MiB RAM.",
                tuning.buffer_size_kib
            ),
            recommendation: Some("Keep bufferSize at 64 KiB.".into()),
        });
    }

    if tuning.engine == EngineKind::XrayCore && tuning.go_mem_limit_mib > 64 {
        warnings.push(GuardrailWarning {
            code: "high_gomemlimit".into(),
            severity: GuardrailSeverity::Warning,
            message: format!(
                "GOMEMLIMIT={} MiB leaves tight headroom on 256 MiB routers.",
                tuning.go_mem_limit_mib
            ),
            recommendation: Some("Keep GOMEMLIMIT at 40 MiB (56 MiB max).".into()),
        });
    }

    warnings
}

/// Parses raw link text or Base64 subscription payload into a list of nodes.
pub fn parse_subscription_payload(input: &str) -> Result<ParseOutcome, CoreError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Parse("empty input payload".into()));
    }

    let decoded_text = if contains_known_scheme(trimmed) {
        trimmed.to_string()
    } else {
        decode_base64_text(trimmed).unwrap_or_else(|| trimmed.to_string())
    };

    let mut outcome = ParseOutcome::default();
    for (idx, raw_line) in decoded_text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if !contains_known_scheme(line) {
            outcome.skipped_lines += 1;
            continue;
        }
        match parse_node_uri(line) {
            Ok(node) => outcome.nodes.push(node),
            Err(err) => outcome.errors.push(format!("line {}: {err}", idx + 1)),
        }
    }

    if outcome.nodes.is_empty() {
        let detail = outcome
            .errors
            .first()
            .cloned()
            .unwrap_or_else(|| "no supported vless:// or hy2:// links found".into());
        return Err(CoreError::Parse(detail));
    }

    Ok(outcome)
}

/// Parses a single `vless://`, `hy2://`, or `hysteria2://` share URI.
pub fn parse_node_uri(uri: &str) -> Result<NodeConfig, CoreError> {
    let trimmed = uri.trim();
    if let Some(rest) = trimmed.strip_prefix("vless://") {
        parse_vless(rest)
    } else if let Some(rest) = trimmed
        .strip_prefix("hy2://")
        .or_else(|| trimmed.strip_prefix("hysteria2://"))
    {
        parse_hysteria2(rest)
    } else {
        Err(CoreError::Parse(
            "unsupported URI scheme (expected vless://, hy2://, or hysteria2://)".into(),
        ))
    }
}

fn contains_known_scheme(text: &str) -> bool {
    text.contains("vless://") || text.contains("hy2://") || text.contains("hysteria2://")
}

fn decode_base64_text(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(bytes).ok()
}

struct ParsedAuthority<'a> {
    userinfo: &'a str,
    host: String,
    port: u16,
    query: &'a str,
    fragment: Option<String>,
}

fn split_uri_parts(rest: &str) -> Result<ParsedAuthority<'_>, CoreError> {
    let (without_frag, fragment) = match rest.split_once('#') {
        Some((head, frag)) => (head, Some(decode_pct(frag))),
        None => (rest, None),
    };
    let (authority_and_path, query) = match without_frag.split_once('?') {
        Some((head, q)) => (head, q),
        None => (without_frag, ""),
    };
    let authority = authority_and_path
        .split('/')
        .next()
        .unwrap_or(authority_and_path);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| CoreError::Parse("missing '@' userinfo separator".into()))?;
    if userinfo.is_empty() {
        return Err(CoreError::Parse("missing UUID or auth secret".into()));
    }
    let (host, port) = parse_host_port(hostport)?;
    Ok(ParsedAuthority {
        userinfo,
        host,
        port,
        query,
        fragment,
    })
}

fn parse_host_port(hostport: &str) -> Result<(String, u16), CoreError> {
    let trimmed = hostport.trim();
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let (host, rest) = after_bracket
            .split_once(']')
            .ok_or_else(|| CoreError::Parse("unclosed IPv6 '[' bracket".into()))?;
        let port_str = rest
            .strip_prefix(':')
            .ok_or_else(|| CoreError::Parse("missing port after IPv6 address".into()))?;
        let port = parse_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| CoreError::Parse("missing ':port' in server authority".into()))?;
    if host.is_empty() {
        return Err(CoreError::Parse("empty server host".into()));
    }
    let port = parse_port(port_str)?;
    Ok((host.to_string(), port))
}

fn parse_port(s: &str) -> Result<u16, CoreError> {
    let port: u16 = s
        .parse()
        .map_err(|_| CoreError::Parse(format!("invalid port '{s}'")))?;
    if port == 0 {
        return Err(CoreError::Parse("port must be >= 1".into()));
    }
    Ok(port)
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(decode_pct(k), decode_pct(v));
    }
    map
}

fn decode_pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn next_node_id(prefix: &str, host: &str, port: u16) -> String {
    let seq = NODE_SEQ.fetch_add(1, Ordering::Relaxed);
    let clean_host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .take(24)
        .collect();
    format!("{prefix}_{clean_host}_{port}_{seq}")
}

fn parse_vless(rest: &str) -> Result<NodeConfig, CoreError> {
    let parts = split_uri_parts(rest)?;
    let params = parse_query_params(parts.query);
    let uuid = decode_pct(parts.userinfo);
    let name = parts
        .fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VLESS {}:{}", parts.host, parts.port));

    let raw_type = params
        .get("type")
        .map(String::as_str)
        .unwrap_or("raw")
        .to_ascii_lowercase();
    let transport = match raw_type.as_str() {
        "raw" | "tcp" | "" => TransportKind::Raw,
        "xhttp" | "splithttp" => TransportKind::Xhttp,
        "ws" => TransportKind::Ws,
        "grpc" => TransportKind::Grpc,
        other => {
            return Err(CoreError::Parse(format!(
                "unsupported VLESS transport '{other}'"
            )));
        }
    };

    let xhttp_mode = if transport == TransportKind::Xhttp {
        let mode_str = params
            .get("mode")
            .map(String::as_str)
            .unwrap_or("auto")
            .to_ascii_lowercase();
        Some(match mode_str.as_str() {
            "auto" | "" => XhttpMode::Auto,
            "stream-one" => XhttpMode::StreamOne,
            "packet-up" => XhttpMode::PacketUp,
            "stream-up" => XhttpMode::StreamUp,
            other => {
                return Err(CoreError::Parse(format!(
                    "unsupported XHTTP mode '{other}'"
                )));
            }
        })
    } else {
        None
    };

    let mut xhttp_extra = match params.get("extra").filter(|s| !s.trim().is_empty()) {
        Some(extra_raw) => Some(parse_xhttp_extra(extra_raw)?),
        None => None,
    };
    if transport == TransportKind::Xhttp {
        if let Some(xpad) = params
            .get("x_padding_bytes")
            .or_else(|| params.get("xPaddingBytes"))
            .filter(|s| !s.trim().is_empty())
        {
            let ex = xhttp_extra.get_or_insert_with(XhttpExtra::default);
            if ex.x_padding_bytes.is_none() {
                ex.x_padding_bytes = Some(xpad.clone());
            }
        }
    }

    let security = params
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string());
    let path = params
        .get("path")
        .or_else(|| params.get("serviceName"))
        .filter(|s| !s.is_empty())
        .cloned();
    let host = params.get("host").filter(|s| !s.is_empty()).cloned();
    let sni = match params.get("sni").filter(|s| !s.trim().is_empty()).cloned() {
        Some(v) => v,
        None if security == "tls" => host.clone().unwrap_or_else(|| parts.host.clone()),
        None => String::new(),
    };
    let fingerprint = params
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());
    let alpn = params
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let allow_insecure = params
        .get("allowInsecure")
        .or_else(|| params.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let tls = TlsSettings {
        security,
        sni,
        fingerprint,
        alpn,
        public_key: params.get("pbk").filter(|s| !s.is_empty()).cloned(),
        short_id: params.get("sid").map(|s| RedactedSecret::new(s.clone())),
        spider_x: params.get("spx").filter(|s| !s.is_empty()).cloned(),
        flow: params.get("flow").filter(|s| !s.is_empty()).cloned(),
        allow_insecure,
        pq_mldsa65_verify: params
            .get("pqv")
            .or_else(|| params.get("mldsa65Verify"))
            .filter(|s| !s.is_empty())
            .cloned(),
        pin_sha256: params
            .get("pcs")
            .or_else(|| params.get("pinSHA256"))
            .filter(|s| !s.is_empty())
            .cloned(),
    };

    let mut node = NodeConfig {
        id: next_node_id("vless", &parts.host, parts.port),
        name,
        protocol: ProtocolKind::Vless,
        address: parts.host,
        port: parts.port,
        secret: RedactedSecret::new(uuid),
        transport,
        xhttp_mode,
        path,
        host,
        xhttp_extra,
        tls,
        hy2_obfs: None,
        hy2_obfs_password: None,
        hy2_up_mbps: None,
        hy2_down_mbps: None,
        subscription_id: None,
        latency_ms: None,
        last_probe_ok: None,
        last_probe_error: None,
        guardrail_warnings: Vec::new(),
    };
    node.guardrail_warnings = evaluate_guardrails(&node, &EngineTuning::default());
    Ok(node)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawXhttpExtra {
    #[serde(default)]
    headers: BTreeMap<String, String>,
    x_padding_bytes: Option<serde_json::Value>,
    #[serde(default)]
    x_padding_obfs_mode: bool,
    x_padding_header: Option<String>,
    x_padding_key: Option<String>,
    x_padding_method: Option<String>,
    x_padding_placement: Option<String>,
    uplink_data_placement: Option<String>,
    uplink_data_key: Option<String>,
    uplink_data_header: Option<String>,
    uplink_chunk_size: Option<serde_json::Value>,
    #[serde(default, rename = "noGRPCHeader")]
    no_grpc_header: bool,
    #[serde(default, rename = "noSSEHeader")]
    no_sse_header: bool,
    sc_max_each_post_bytes: Option<serde_json::Value>,
    sc_min_posts_interval_ms: Option<serde_json::Value>,
    sc_max_buffered_posts: Option<serde_json::Value>,
    sc_stream_up_server_secs: Option<serde_json::Value>,
    xmux: Option<XmuxSettings>,
    download_settings: Option<RawDownloadSettings>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDownloadSettings {
    address: Option<String>,
    port: Option<u16>,
    network: Option<String>,
    security: Option<String>,
    xhttp_settings: Option<RawDownloadXhttp>,
    reality_settings: Option<RawDownloadSecurity>,
    tls_settings: Option<RawDownloadSecurity>,
}

#[derive(Deserialize)]
struct RawDownloadXhttp {
    path: Option<String>,
    host: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDownloadSecurity {
    server_name: Option<String>,
    fingerprint: Option<String>,
    public_key: Option<String>,
    short_id: Option<String>,
}

fn parse_xhttp_extra(raw: &str) -> Result<XhttpExtra, CoreError> {
    let parsed: RawXhttpExtra = serde_json::from_str(raw)
        .map_err(|e| CoreError::Parse(format!("invalid XHTTP extra JSON: {e}")))?;

    let parse_u32_opt = |v: Option<serde_json::Value>| -> Option<u32> {
        match v? {
            serde_json::Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
            serde_json::Value::String(s) => s.split('-').next()?.trim().parse::<u32>().ok(),
            _ => None,
        }
    };

    let download_settings = parsed.download_settings.and_then(|ds| {
        let address = ds.address?;
        let port = ds.port.unwrap_or(443);
        let sec_obj = ds.reality_settings.or(ds.tls_settings);
        Some(Box::new(DownloadSettings {
            address,
            port,
            network: ds.network,
            security: ds.security,
            path: ds.xhttp_settings.as_ref().and_then(|x| x.path.clone()),
            host: ds.xhttp_settings.as_ref().and_then(|x| x.host.clone()),
            sni: sec_obj.as_ref().and_then(|s| s.server_name.clone()),
            fingerprint: sec_obj.as_ref().and_then(|s| s.fingerprint.clone()),
            public_key: sec_obj.as_ref().and_then(|s| s.public_key.clone()),
            short_id: sec_obj
                .as_ref()
                .and_then(|s| s.short_id.as_deref())
                .map(RedactedSecret::new),
        }))
    });

    let x_padding_bytes = parsed.x_padding_bytes.and_then(|v| match v {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    });

    let non_empty_str = |v: Option<String>| -> Option<String> {
        v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    Ok(XhttpExtra {
        headers: parsed.headers,
        x_padding_bytes,
        x_padding_obfs_mode: parsed.x_padding_obfs_mode,
        x_padding_header: non_empty_str(parsed.x_padding_header),
        x_padding_key: non_empty_str(parsed.x_padding_key),
        x_padding_method: non_empty_str(parsed.x_padding_method),
        x_padding_placement: non_empty_str(parsed.x_padding_placement),
        uplink_data_placement: non_empty_str(parsed.uplink_data_placement),
        uplink_data_key: non_empty_str(parsed.uplink_data_key),
        uplink_data_header: non_empty_str(parsed.uplink_data_header),
        uplink_chunk_size: parse_u32_opt(parsed.uplink_chunk_size),
        no_grpc_header: parsed.no_grpc_header,
        no_sse_header: parsed.no_sse_header,
        sc_max_each_post_bytes: parse_u32_opt(parsed.sc_max_each_post_bytes),
        sc_min_posts_interval_ms: parse_u32_opt(parsed.sc_min_posts_interval_ms),
        sc_max_buffered_posts: parse_u32_opt(parsed.sc_max_buffered_posts),
        sc_stream_up_server_secs: parsed.sc_stream_up_server_secs.map(|v| match v {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        }),
        xmux: parsed.xmux.filter(|x| !x.is_empty()),
        download_settings,
    })
}

fn parse_hysteria2(rest: &str) -> Result<NodeConfig, CoreError> {
    let parts = split_uri_parts(rest)?;
    let params = parse_query_params(parts.query);
    let auth = decode_pct(parts.userinfo);
    let name = parts
        .fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Hysteria2 {}:{}", parts.host, parts.port));

    let allow_insecure = params
        .get("insecure")
        .or_else(|| params.get("allowInsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let sni = params.get("sni").cloned().unwrap_or_default();
    let alpn = params
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut node = NodeConfig {
        id: next_node_id("hy2", &parts.host, parts.port),
        name,
        protocol: ProtocolKind::Hysteria2,
        address: parts.host,
        port: parts.port,
        secret: RedactedSecret::new(auth),
        transport: TransportKind::Raw,
        xhttp_mode: None,
        path: None,
        host: None,
        xhttp_extra: None,
        tls: TlsSettings {
            security: "tls".into(),
            sni,
            fingerprint: String::new(),
            alpn,
            public_key: None,
            short_id: None,
            spider_x: None,
            flow: None,
            allow_insecure,
            pq_mldsa65_verify: None,
            pin_sha256: params.get("pinSHA256").cloned(),
        },
        hy2_obfs: params.get("obfs").filter(|s| !s.is_empty()).cloned(),
        hy2_obfs_password: params
            .get("obfs-password")
            .filter(|s| !s.is_empty())
            .map(|s| RedactedSecret::new(s.clone())),
        hy2_up_mbps: params.get("upmbps").and_then(|v| v.parse().ok()),
        hy2_down_mbps: params.get("downmbps").and_then(|v| v.parse().ok()),
        subscription_id: None,
        latency_ms: None,
        last_probe_ok: None,
        last_probe_error: None,
        guardrail_warnings: Vec::new(),
    };
    node.guardrail_warnings = evaluate_guardrails(&node, &EngineTuning::default());
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_xhttp_reality_with_extra_json_and_guardrails() {
        let extra = r#"{"xPaddingBytes":"100-1000","xPaddingObfsMode":true,"noGRPCHeader":true,"scMaxEachPostBytes":524288,"scMaxBufferedPosts":12,"xmux":{"maxConcurrency":"16-32","hMaxRequestTimes":"600-900","hKeepAlivePeriod":10},"downloadSettings":{"address":"dl.example.com","port":443,"network":"xhttp","security":"reality","xhttpSettings":{"path":"/dl","host":"dl.example.com"},"realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":"dlpbk","shortId":"1122"}}}"#;
        let encoded_extra =
            percent_encoding::utf8_percent_encode(extra, percent_encoding::NON_ALPHANUMERIC);
        let uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=xhttp&mode=packet-up&path=%2Fxhttp&host=cdn.example.com&security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY&sid=abcd&extra={encoded_extra}#Moscow%20XHTTP"
        );

        let node = parse_node_uri(&uri).expect("parse vless xhttp");
        assert_eq!(node.name, "Moscow XHTTP");
        assert_eq!(node.protocol, ProtocolKind::Vless);
        assert_eq!(node.transport, TransportKind::Xhttp);
        assert_eq!(node.xhttp_mode, Some(XhttpMode::PacketUp));
        assert_eq!(node.path.as_deref(), Some("/xhttp"));
        assert_eq!(node.host.as_deref(), Some("cdn.example.com"));
        assert_eq!(node.tls.security, "reality");
        assert_eq!(node.tls.sni, "www.google.com");

        let parsed_extra = node.xhttp_extra.as_ref().expect("extra present");
        assert!(parsed_extra.x_padding_obfs_mode);
        assert!(parsed_extra.no_grpc_header);
        assert_eq!(parsed_extra.sc_max_each_post_bytes, Some(524_288));
        assert_eq!(
            parsed_extra
                .xmux
                .as_ref()
                .and_then(|x| x.h_keep_alive_period),
            Some(10)
        );
        assert_eq!(
            parsed_extra
                .download_settings
                .as_ref()
                .map(|d| d.address.as_str()),
            Some("dl.example.com")
        );

        assert!(node
            .guardrail_warnings
            .iter()
            .any(|w| w.code == "xhttp_post_bytes_high"));
        assert!(node
            .guardrail_warnings
            .iter()
            .any(|w| w.code == "xhttp_buffered_posts_high"));
    }

    #[test]
    fn parses_hysteria2_and_flags_xray_rust_incompatibility() {
        let uri = "hy2://topsecret@[2001:db8::1]:8443?sni=edge.example.com&obfs=salamander&obfs-password=obfspw&insecure=1&upmbps=100&downmbps=300#HY2%20Fast";
        let node = parse_node_uri(uri).expect("parse hy2");
        assert_eq!(node.protocol, ProtocolKind::Hysteria2);
        assert_eq!(node.address, "2001:db8::1");
        assert_eq!(node.port, 8443);
        assert_eq!(node.secret.expose(), "topsecret");
        assert_eq!(node.hy2_obfs.as_deref(), Some("salamander"));
        assert_eq!(
            node.hy2_obfs_password.as_ref().map(RedactedSecret::expose),
            Some("obfspw")
        );
        assert_eq!(node.hy2_up_mbps, Some(100));
        assert_eq!(node.hy2_down_mbps, Some(300));

        let rust_tuning = EngineTuning {
            engine: EngineKind::XrayRust,
            ..EngineTuning::default()
        };
        let warnings = evaluate_guardrails(&node, &rust_tuning);
        assert!(warnings
            .iter()
            .any(|w| w.severity == GuardrailSeverity::Critical
                && w.code == "hy2_unsupported_xray_rust"));
    }

    #[test]
    fn parses_base64_subscription_payload() {
        let raw = "vless://aaaa-bbbb@1.2.3.4:443?security=reality&pbk=pk1&sni=google.com#Node1\nhy2://pass1@5.6.7.8:443?sni=hy.example.com#Node2\n";
        let b64 = STANDARD.encode(raw);
        let outcome = parse_subscription_payload(&b64).expect("decode b64 sub");
        assert_eq!(outcome.nodes.len(), 2);
        assert_eq!(outcome.nodes[0].name, "Node1");
        assert_eq!(outcome.nodes[1].name, "Node2");
    }

    #[test]
    fn parses_xhttp_mixed_int_xmux_and_tokenish_padding_in_subscription() {
        let extra = r#"{"mode":"packet-up","scMinPostsIntervalMs":"0","xPaddingBytes":"10-250","xPaddingHeader":"Referer","xPaddingKey":"ref_id","xPaddingMethod":"tokenish","xPaddingObfsMode":true,"xmux":{"cMaxReuseTimes":0,"hKeepAlivePeriod":30,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConcurrency":"","maxConnections":"3"}}"#;
        let encoded_extra =
            percent_encoding::utf8_percent_encode(extra, percent_encoding::NON_ALPHANUMERIC);
        let xhttp_tls = format!(
            "vless://00000000-0000-4000-8000-000000000001@edge.example.com:443?encryption=none&extra={encoded_extra}&host=edge.example.com&mode=packet-up&path=%2Fapi%2Fv1%2Fupdate&security=tls&type=xhttp#Edge%20XHTTP"
        );
        let hy2 = "hy2://dummy-secret@edge.example.com:443?alpn=h3&fp=firefox&obfs=salamander&obfs-password=dummy-obfs&security=tls&sni=edge.example.com#Edge%20HY2";
        let payload = format!("{xhttp_tls}\n{hy2}\n");
        let b64 = STANDARD.encode(payload);

        let outcome = parse_subscription_payload(&b64).expect("parse mixed subscription");
        assert!(outcome.errors.is_empty(), "errors: {:?}", outcome.errors);
        assert_eq!(outcome.nodes.len(), 2);
        let n0 = &outcome.nodes[0];
        assert_eq!(n0.transport, TransportKind::Xhttp);
        assert_eq!(n0.xhttp_mode, Some(XhttpMode::PacketUp));
        assert_eq!(n0.tls.security, "tls");
        assert_eq!(n0.tls.sni, "edge.example.com");
        let ex = n0.xhttp_extra.as_ref().expect("xhttp_extra");
        assert_eq!(ex.x_padding_header.as_deref(), Some("Referer"));
        assert_eq!(ex.x_padding_key.as_deref(), Some("ref_id"));
        assert_eq!(ex.x_padding_method.as_deref(), Some("tokenish"));
        let xm = ex.xmux.as_ref().expect("xmux");
        assert_eq!(xm.c_max_reuse_times.as_deref(), Some("0"));
        assert_eq!(xm.max_concurrency, None);
        assert_eq!(xm.max_connections.as_deref(), Some("3"));
        assert_eq!(xm.h_keep_alive_period, Some(30));
    }
}
