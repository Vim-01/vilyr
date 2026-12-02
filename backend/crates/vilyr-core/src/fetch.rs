use crate::error::CoreError;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::header::{HOST, LOCATION, USER_AGENT};
use hyper::{Request, StatusCode};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

static ROOT_STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();

fn root_store() -> Arc<RootCertStore> {
    Arc::clone(ROOT_STORE.get_or_init(|| {
        let store = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Arc::new(store)
    }))
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, CoreError> {
    let trimmed = url.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(CoreError::Fetch(
            "only http:// and https:// URLs are supported".into(),
        ));
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(CoreError::Fetch("empty host in URL".into()));
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, r) = after_bracket
            .split_once(']')
            .ok_or_else(|| CoreError::Fetch("unclosed IPv6 host in URL".into()))?;
        let p = if let Some(ps) = r.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| CoreError::Fetch("invalid port in URL".into()))?
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| CoreError::Fetch("invalid port in URL".into()))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

/// Hyper `AsyncRead + AsyncWrite` compatibility wrapper over `tokio` streams.
struct HyperIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for HyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let slice = unsafe { buf.as_mut() };
        let mut tokio_buf = ReadBuf::uninit(slice);
        match Pin::new(&mut self.0).poll_read(cx, &mut tokio_buf) {
            Poll::Ready(Ok(())) => {
                let filled = tokio_buf.filled().len();
                unsafe { buf.advance(filled) };
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for HyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

trait ReadWriteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ReadWriteStream for T {}

/// Fetches a UTF-8 URL body (max 8 MiB) over HTTP/HTTPS, optionally tunneling through
/// a local no-auth SOCKS5 proxy (`socks5h`).
pub async fn fetch_text_limited(
    url: &str,
    socks5_proxy: Option<&str>,
    timeout: Duration,
) -> Result<String, CoreError> {
    tokio::time::timeout(timeout, fetch_inner(url, socks5_proxy))
        .await
        .map_err(|_| CoreError::Fetch("HTTP request timed out".into()))?
}

async fn send_http_get(
    url: &str,
    socks5_proxy: Option<&str>,
    max_redirects: usize,
) -> Result<hyper::Response<hyper::body::Incoming>, CoreError> {
    let mut current_url = url.to_string();

    for _hop in 0..=max_redirects {
        let parsed = parse_http_url(&current_url)?;
        let tcp = match socks5_proxy {
            Some(proxy_addr) => connect_via_socks5(proxy_addr, &parsed.host, parsed.port).await?,
            None => TcpStream::connect((parsed.host.as_str(), parsed.port))
                .await
                .map_err(|e| CoreError::Fetch(format!("TCP connect failed: {e}")))?,
        };

        let stream: Box<dyn ReadWriteStream> = if parsed.is_https {
            let tls_cfg = ClientConfig::builder()
                .with_root_certificates(root_store())
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|e| CoreError::Fetch(format!("invalid TLS SNI '{}': {e}", parsed.host)))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| CoreError::Fetch(format!("TLS handshake failed: {e}")))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(HyperIo(stream))
            .await
            .map_err(|e| CoreError::Fetch(format!("HTTP handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let host_hdr =
            if (parsed.is_https && parsed.port == 443) || (!parsed.is_https && parsed.port == 80) {
                parsed.host.clone()
            } else {
                format!("{}:{}", parsed.host, parsed.port)
            };

        let req = Request::builder()
            .method("GET")
            .uri(&parsed.path_and_query)
            .header(HOST, &host_hdr)
            .header(USER_AGENT, "vilyrd/0.1")
            .body(Empty::<Bytes>::new())
            .map_err(|e| CoreError::Fetch(format!("build request: {e}")))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| CoreError::Fetch(format!("send request: {e}")))?;

        if resp.status().is_redirection() {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                current_url = resolve_redirect(&parsed, loc);
                continue;
            }
        }
        return Ok(resp);
    }

    Err(CoreError::Fetch("too many HTTP redirects".into()))
}

async fn fetch_inner(url: &str, socks5_proxy: Option<&str>) -> Result<String, CoreError> {
    let mut resp = send_http_get(url, socks5_proxy, MAX_REDIRECTS).await?;
    let status = resp.status();
    if status != StatusCode::OK {
        return Err(CoreError::Fetch(format!("upstream HTTP {status}")));
    }

    let mut total = Vec::new();
    while let Some(frame_res) = resp.body_mut().frame().await {
        let frame = frame_res.map_err(|e| CoreError::Fetch(format!("body read error: {e}")))?;
        if let Ok(chunk) = frame.into_data() {
            if total.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(CoreError::Fetch(format!(
                    "response exceeded {MAX_BODY_BYTES} byte OOM safety limit"
                )));
            }
            total.extend_from_slice(&chunk);
        }
    }

    String::from_utf8(total)
        .map_err(|_| CoreError::Fetch("response body is not valid UTF-8".into()))
}

/// Synthetic HTTP(S) probe timing and throughput result measured via SOCKS5.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProbeResult {
    pub ok: bool,
    pub target: String,
    pub http_status: Option<u16>,
    pub ttfb_ms: u64,
    pub total_ms: u64,
    pub bytes_read: usize,
    pub speed_mbps: f64,
    pub error: Option<String>,
}

/// Performs a synthetic streaming HTTP(S) GET probe through the active SOCKS5 proxy,
/// recording TTFB and download speed without buffering payload bytes in RAM.
pub async fn probe_url_via_socks5(
    url: &str,
    socks5_proxy: &str,
    max_bytes: usize,
    timeout: Duration,
) -> ProxyProbeResult {
    let start = Instant::now();
    let res = tokio::time::timeout(timeout, async {
        let mut resp = send_http_get(url, Some(socks5_proxy), 3).await?;
        let ttfb_ms = start.elapsed().as_millis() as u64;
        let status = resp.status();
        if !status.is_success() {
            return Ok::<_, CoreError>((
                Some(status.as_u16()),
                ttfb_ms,
                0usize,
                false,
                Some(format!("HTTP {}", status.as_u16())),
            ));
        }

        let mut bytes_read = 0usize;
        while let Some(frame_res) = resp.body_mut().frame().await {
            let frame = frame_res.map_err(|e| CoreError::Fetch(format!("body read error: {e}")))?;
            if let Ok(chunk) = frame.into_data() {
                bytes_read = bytes_read.saturating_add(chunk.len());
                if max_bytes > 0 && bytes_read >= max_bytes {
                    bytes_read = max_bytes;
                    break;
                }
            }
        }
        Ok((Some(status.as_u16()), ttfb_ms, bytes_read, true, None))
    })
    .await;

    let total_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(Ok((http_status, ttfb_ms, bytes_read, ok, error))) => {
            let speed_mbps = if ok && bytes_read > 0 {
                (bytes_read as f64 * 8.0) / (total_ms.max(1) as f64 * 1000.0)
            } else {
                0.0
            };
            ProxyProbeResult {
                ok,
                target: url.to_string(),
                http_status,
                ttfb_ms,
                total_ms,
                bytes_read,
                speed_mbps,
                error,
            }
        }
        Ok(Err(err)) => ProxyProbeResult {
            ok: false,
            target: url.to_string(),
            http_status: None,
            ttfb_ms: total_ms,
            total_ms,
            bytes_read: 0,
            speed_mbps: 0.0,
            error: Some(err.to_string()),
        },
        Err(_) => ProxyProbeResult {
            ok: false,
            target: url.to_string(),
            http_status: None,
            ttfb_ms: total_ms,
            total_ms,
            bytes_read: 0,
            speed_mbps: 0.0,
            error: Some("probe timed out".into()),
        },
    }
}

fn resolve_redirect(base: &ParsedHttpUrl, location: &str) -> String {
    if location.starts_with("https://") || location.starts_with("http://") {
        return location.to_string();
    }
    let scheme = if base.is_https { "https" } else { "http" };
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let host_part = if base.host.contains(':') {
        format!("[{}]", base.host)
    } else {
        base.host.clone()
    };
    if location.starts_with('/') {
        format!("{scheme}://{host_part}:{}{location}", base.port)
    } else {
        format!("{scheme}://{host_part}:{}/{location}", base.port)
    }
}

/// Opens a tunnel through a no-auth SOCKS5 proxy (`ATYP=0x03` remote DNS resolution).
pub async fn connect_via_socks5(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, CoreError> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| CoreError::Fetch(format!("SOCKS5 connect '{proxy_addr}' failed: {e}")))?;

    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| CoreError::Fetch(format!("SOCKS5 greeting write: {e}")))?;
    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|e| CoreError::Fetch(format!("SOCKS5 greeting read: {e}")))?;
    if method_resp != [0x05, 0x00] {
        return Err(CoreError::Fetch(
            "SOCKS5 proxy rejected no-auth method".into(),
        ));
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(CoreError::Fetch("target hostname > 255 bytes".into()));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| CoreError::Fetch(format!("SOCKS5 CONNECT write: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| CoreError::Fetch(format!("SOCKS5 reply read: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(CoreError::Fetch(format!(
            "SOCKS5 CONNECT failed with code {}",
            hdr[1]
        )));
    }
    let addr_len = match hdr[3] {
        0x01 => 4,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            usize::from(l[0])
        }
        0x04 => 16,
        other => return Err(CoreError::Fetch(format!("unknown SOCKS5 ATYP {other}"))),
    };
    let mut discard = vec![0u8; addr_len + 2];
    stream.read_exact(&mut discard).await?;
    Ok(stream)
}

/// Measures TCP + SOCKS5 connect handshake latency in milliseconds for node probing.
pub async fn probe_tcp_latency(addr: &str, port: u16, timeout: Duration) -> Result<u32, CoreError> {
    let start = Instant::now();
    tokio::time::timeout(timeout, TcpStream::connect((addr, port)))
        .await
        .map_err(|_| CoreError::Fetch("TCP probe timed out".into()))?
        .map_err(|e| CoreError::Fetch(format!("TCP probe failed: {e}")))?;
    Ok(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fetches_local_http_and_enforces_8mib_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 1024];
                    let _ = sock.read(&mut req_buf).await;
                    let req = String::from_utf8_lossy(&req_buf);
                    if req.contains("/big") {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            MAX_BODY_BYTES + 64
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                        let chunk = vec![b'A'; 65536];
                        let mut sent = 0;
                        while sent < MAX_BODY_BYTES + 64 {
                            if sock.write_all(&chunk).await.is_err() {
                                break;
                            }
                            sent += chunk.len();
                        }
                    } else {
                        let body = "ok-payload";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });

        let ok = fetch_text_limited(
            &format!("http://{addr}/small"),
            None,
            Duration::from_secs(5),
        )
        .await
        .expect("fetch ok");
        assert_eq!(ok, "ok-payload");

        let err = fetch_text_limited(&format!("http://{addr}/big"), None, Duration::from_secs(5))
            .await
            .expect_err("must reject > 8 MiB body");
        assert!(err.to_string().contains("OOM safety limit"));
    }

    #[tokio::test]
    async fn probes_streaming_url_via_mock_socks5_and_caps_bytes() {
        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
        let http_addr = http_listener.local_addr().expect("http addr");
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = http_listener.accept().await {
                    let mut req_buf = [0u8; 1024];
                    let _ = sock.read(&mut req_buf).await;
                    let req = String::from_utf8_lossy(&req_buf);
                    if req.contains("/gen204") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let block = vec![b'Z'; 65536];
                        for _ in 0..4 {
                            if sock.write_all(&block).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks");
        let socks_addr = socks_listener.local_addr().expect("socks addr");
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut client, _)) = socks_listener.accept().await {
                    tokio::spawn(async move {
                        let mut greet = [0u8; 3];
                        if client.read_exact(&mut greet).await.is_err() {
                            return;
                        }
                        let _ = client.write_all(&[0x05, 0x00]).await;
                        let mut hdr = [0u8; 4];
                        if client.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let len = match hdr[3] {
                            0x01 => 4,
                            0x03 => {
                                let mut l = [0u8; 1];
                                let _ = client.read_exact(&mut l).await;
                                usize::from(l[0])
                            }
                            0x04 => 16,
                            _ => return,
                        };
                        let mut rest = vec![0u8; len + 2];
                        let _ = client.read_exact(&mut rest).await;
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        if let Ok(mut target) = TcpStream::connect(http_addr).await {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                        }
                    });
                }
            }
        });

        let res204 = probe_url_via_socks5(
            "http://probe.example.com/gen204",
            &socks_addr.to_string(),
            4096,
            Duration::from_secs(5),
        )
        .await;
        assert!(res204.ok, "204 failed: {:?}", res204.error);
        assert_eq!(res204.http_status, Some(204));
        assert_eq!(res204.bytes_read, 0);

        let res_big = probe_url_via_socks5(
            "http://probe.example.com/heavy",
            &socks_addr.to_string(),
            65536,
            Duration::from_secs(5),
        )
        .await;
        assert!(res_big.ok, "heavy failed: {:?}", res_big.error);
        assert_eq!(res_big.http_status, Some(200));
        assert_eq!(res_big.bytes_read, 65536);
        assert!(res_big.speed_mbps > 0.0);
    }
}
