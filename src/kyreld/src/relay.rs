//! Lightweight zero-OpenSSL async HTTP/HTTPS push relay transport for `kyreld`.
//!
//! Supports:
//! - `ntfy`: POST opaque `SignedHybridEnvelope` JSON + `X-Kyrel-Routing-Token` header; polls JSON replies.
//! - `UnifiedPush`: POST opaque `SignedHybridEnvelope` JSON to UnifiedPush endpoint URL.
//! - `APNs` / `FCM` relay webhook (`--relay-url <url>`): POST zero-knowledge wrapper containing only
//!   `routing_token`, `key_id`, and opaque `SignedHybridEnvelope` ciphertext (ZERO plaintext diff,
//!   command preview, or host identity is ever exposed to any relay).
//! - Relay reply polling/ingestion back into [`DaemonState::handle_signed_approval_envelope`] so
//!   phone-signed `ApprovalDecisionPayload` envelopes flow into [`SingleUseApprovalLedger`].

use crate::server::{DaemonState, now_epoch_ms};
use kyrel_protocol::{ApprovalDecisionPayload, PushRelayKind, SignedHybridEnvelope};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    pub kind: PushRelayKind,
    pub relay_url: String,
    /// Optional explicit URL for polling signed phone replies; derived from `relay_url` if omitted.
    pub reply_url: Option<String>,
    /// Optional Bearer authorization header for authenticated self-hosted relays.
    pub bearer_token: Option<String>,
    pub timeout: Duration,
}

impl RelayConfig {
    pub fn new(kind: PushRelayKind, relay_url: impl Into<String>) -> Self {
        Self {
            kind,
            relay_url: relay_url.into(),
            reply_url: None,
            bearer_token: None,
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
    }

    pub fn with_reply_url(mut self, reply_url: impl Into<String>) -> Self {
        self.reply_url = Some(reply_url.into());
        self
    }

    /// Resolves the reply-polling URL used to retrieve phone-signed `SignedHybridEnvelope` responses.
    pub fn effective_reply_url(&self) -> String {
        if let Some(ref custom) = self.reply_url
            && !custom.trim().is_empty()
        {
            return custom.trim().to_string();
        }
        let base = self.relay_url.trim_end_matches('/');
        match self.kind {
            PushRelayKind::Ntfy => format!("{base}/json?poll=1"),
            PushRelayKind::UnifiedPush | PushRelayKind::Apns | PushRelayKind::Fcm => {
                format!("{base}/replies")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDispatchResult {
    pub status_code: u16,
    pub relay_kind: PushRelayKind,
    pub routing_token: String,
    pub response_body: String,
}

#[derive(Clone)]
pub struct PushRelayClient {
    config: RelayConfig,
    tls_connector: TlsConnector,
}

impl std::fmt::Debug for PushRelayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushRelayClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl PushRelayClient {
    pub fn new(config: RelayConfig) -> Result<Self, String> {
        let _ = parse_http_url(&config.relay_url)?;
        if let Some(ref reply_url) = config.reply_url
            && !reply_url.trim().is_empty()
        {
            let _ = parse_http_url(reply_url)?;
        }

        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();

        Ok(Self {
            config,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        })
    }

    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// Dispatches an opaque [`SignedHybridEnvelope`] to the configured push relay.
    ///
    /// Security invariant: NEVER includes plaintext diff, command preview, summary, or host label
    /// in either HTTP headers or request body.
    pub async fn dispatch_envelope(
        &self,
        envelope: &SignedHybridEnvelope,
    ) -> Result<RelayDispatchResult, String> {
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "X-Kyrel-Routing-Token".to_string(),
                envelope.routing_token.clone(),
            ),
            ("X-Kyrel-Key-Id".to_string(), envelope.key_id.clone()),
        ];
        if let Some(ref token) = self.config.bearer_token
            && !token.trim().is_empty()
        {
            headers.push((
                "Authorization".to_string(),
                format!("Bearer {}", token.trim()),
            ));
        }

        let body_bytes = match self.config.kind {
            PushRelayKind::Ntfy => {
                headers.push(("Title".to_string(), "Kyrel Encrypted Wakeup".to_string()));
                headers.push(("Priority".to_string(), "high".to_string()));
                headers.push(("Tags".to_string(), "lock".to_string()));
                serde_json::to_vec(envelope)
                    .map_err(|e| format!("failed to encode ntfy envelope: {e}"))?
            }
            PushRelayKind::UnifiedPush => {
                headers.push(("TTL".to_string(), "600".to_string()));
                serde_json::to_vec(envelope)
                    .map_err(|e| format!("failed to encode UnifiedPush envelope: {e}"))?
            }
            PushRelayKind::Apns | PushRelayKind::Fcm => {
                headers.push((
                    "X-Kyrel-Relay".to_string(),
                    self.config.kind.as_str().to_string(),
                ));
                let webhook_body = json!({
                    "relay": self.config.kind.as_str(),
                    "routing_token": envelope.routing_token,
                    "key_id": envelope.key_id,
                    "mutable_content": true,
                    "envelope": envelope,
                });
                serde_json::to_vec(&webhook_body)
                    .map_err(|e| format!("failed to encode relay webhook payload: {e}"))?
            }
        };

        let resp = self
            .http_request("POST", &self.config.relay_url, &headers, Some(&body_bytes))
            .await?;
        if !(200..300).contains(&resp.status_code) {
            return Err(format!(
                "push relay '{}' rejected dispatch with HTTP {}: {}",
                self.config.kind.as_str(),
                resp.status_code,
                resp.body
            ));
        }

        Ok(RelayDispatchResult {
            status_code: resp.status_code,
            relay_kind: self.config.kind,
            routing_token: envelope.routing_token.clone(),
            response_body: resp.body,
        })
    }

    /// Polls the relay for phone-signed `SignedHybridEnvelope` decision replies.
    pub async fn poll_signed_replies(
        &self,
        routing_token: Option<&str>,
    ) -> Result<Vec<SignedHybridEnvelope>, String> {
        let reply_url = self.config.effective_reply_url();
        let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
        if let Some(rt) = routing_token
            && !rt.trim().is_empty()
        {
            headers.push(("X-Kyrel-Routing-Token".to_string(), rt.to_string()));
        }
        if let Some(ref token) = self.config.bearer_token
            && !token.trim().is_empty()
        {
            headers.push((
                "Authorization".to_string(),
                format!("Bearer {}", token.trim()),
            ));
        }

        let resp = self.http_request("GET", &reply_url, &headers, None).await?;
        if resp.status_code == 204 || resp.status_code == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&resp.status_code) {
            return Err(format!(
                "relay reply poll failed with HTTP {}: {}",
                resp.status_code, resp.body
            ));
        }

        Ok(extract_envelopes_from_reply_body(&resp.body))
    }

    /// Polls signed replies from the relay and ingests every verified single-use decision into
    /// [`DaemonState`]'s [`SingleUseApprovalLedger`]. Forged, replayed, or expired envelopes are
    /// dropped safely without blocking valid replies in the same batch.
    pub async fn poll_and_ingest_replies(
        &self,
        state: &Arc<Mutex<DaemonState>>,
        now: u64,
    ) -> Result<(Vec<ApprovalDecisionPayload>, Vec<String>), String> {
        let host_routing_token = {
            let guard = state.lock().await;
            guard.host_keypair.routing_token.clone()
        };
        let envelopes = self.poll_signed_replies(Some(&host_routing_token)).await?;

        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        let mut guard = state.lock().await;
        for env in envelopes {
            // Skip envelopes not addressed to this host's key_id (e.g. own outbound ntfy messages).
            if env.key_id != guard.host_keypair.key_id {
                continue;
            }
            match guard.handle_signed_approval_envelope(&env, now) {
                Ok(decision) => accepted.push(decision),
                Err(err) => rejected.push(err),
            }
        }
        Ok((accepted, rejected))
    }

    /// Polls only while a decision is awaited, so an idle host costs a shared relay nothing.
    ///
    /// Spawns a periodic background reply poller while `kyreld serve --relay-url ...` is running.
    pub fn spawn_reply_poller(
        self: Arc<Self>,
        state: Arc<Mutex<DaemonState>>,
        interval: Duration,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(500)));
            loop {
                ticker.tick().await;
                let now = now_epoch_ms();
                if state
                    .lock()
                    .await
                    .approvals
                    .pending_requests(now)
                    .is_empty()
                {
                    continue;
                }
                let _ = self.poll_and_ingest_replies(&state, now).await;
            }
        })
    }

    async fn http_request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, String> {
        let parsed = parse_http_url(url)?;
        let req_bytes = build_http1_request(method, &parsed, headers, body);
        let addr = (parsed.host.as_str(), parsed.port);

        let tcp = tokio::time::timeout(self.config.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("timed out connecting to relay {addr:?}"))?
            .map_err(|e| format!("failed to connect to relay {addr:?}: {e}"))?;

        if parsed.is_https {
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| format!("invalid TLS server name '{}'", parsed.host))?;
            let tls_stream = tokio::time::timeout(
                self.config.timeout,
                self.tls_connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| format!("TLS handshake timed out with {addr:?}"))?
            .map_err(|e| format!("TLS handshake failed with {addr:?}: {e}"))?;

            exchange_http1(tls_stream, &req_bytes, self.config.timeout).await
        } else {
            exchange_http1(tcp, &req_bytes, self.config.timeout).await
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

pub(crate) fn validate_relay_url(raw: &str) -> Result<(), String> {
    parse_http_url(raw).map(|_| ())
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "relay URL '{trimmed}' must start with https:// or http://"
        ));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("relay URL '{trimmed}' is missing a host"));
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 host in '{trimmed}'"))?;
        let host = bracketed[..end].to_string();
        let after = &bracketed[end + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{trimmed}'"))?
        } else {
            default_port
        };
        (host, port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{trimmed}'"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    if !is_https
        && !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Err("relay requires HTTPS except for numeric loopback addresses".into());
    }
    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

fn build_http1_request(
    method: &str,
    url: &ParsedUrl,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let host_header = if (url.is_https && url.port == 443) || (!url.is_https && url.port == 80) {
        host
    } else {
        format!("{}:{}", host, url.port)
    };
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: kyreld/{}\r\nConnection: close\r\n",
        url.path_and_query,
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in headers {
        // Strip CR/LF to prevent HTTP header injection.
        let clean_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{k}: {clean_v}\r\n"));
    }
    if let Some(payload) = body {
        head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    head.push_str("\r\n");

    let mut req = head.into_bytes();
    if let Some(payload) = body {
        req.extend_from_slice(payload);
    }
    req
}

struct HttpResponse {
    status_code: u16,
    body: String,
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    req_bytes: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, String> {
    tokio::time::timeout(timeout, async {
        stream
            .write_all(req_bytes)
            .await
            .map_err(|e| format!("failed to send HTTP request: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("failed to flush HTTP request: {e}"))?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| format!("failed to read HTTP response: {e}"))?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_RESPONSE_BYTES {
                return Err("relay HTTP response exceeded 2 MiB safety cap".to_string());
            }
            raw.extend_from_slice(&buf[..n]);
        }
        parse_http1_response(&raw)
    })
    .await
    .map_err(|_| "HTTP relay request timed out".to_string())?
}

fn parse_http1_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (missing header terminator)".to_string())?;
    let header_str = std::str::from_utf8(&raw[..split])
        .map_err(|_| "non-UTF-8 HTTP response headers".to_string())?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    let raw_body = &raw[split + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResponse {
        status_code,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

fn decode_chunked_body(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < input.len() {
        let Some(rel_crlf) = input[cursor..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[cursor..cursor + rel_crlf])
            .map_err(|_| "invalid chunked size header".to_string())?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex, 16).map_err(|_| format!("invalid chunk size '{hex}'"))?;
        cursor += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if cursor + chunk_len > input.len() {
            return Err("truncated chunked HTTP body".to_string());
        }
        out.extend_from_slice(&input[cursor..cursor + chunk_len]);
        cursor += chunk_len;
        if input.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        }
    }
    Ok(out)
}

/// Extracts zero or more [`SignedHybridEnvelope`] objects from relay poll responses:
/// supports JSON arrays, `{ "replies": [...] }` / `{ "envelopes": [...] }` objects, direct
/// single envelopes, and NDJSON (including `ntfy`'s `{"event":"message","message":"..."}` lines).
pub fn extract_envelopes_from_reply_body(body: &str) -> Vec<SignedHybridEnvelope> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if let Ok(list) = serde_json::from_str::<Vec<SignedHybridEnvelope>>(trimmed) {
        return list;
    }
    if let Ok(single) = serde_json::from_str::<SignedHybridEnvelope>(trimmed) {
        return vec![single];
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(arr) = val
            .get("replies")
            .or_else(|| val.get("envelopes"))
            .and_then(Value::as_array)
        {
            return arr
                .iter()
                .filter_map(|item| {
                    serde_json::from_value::<SignedHybridEnvelope>(item.clone()).ok()
                })
                .collect();
        }
        if let Some(msg) = val.get("message").and_then(Value::as_str)
            && let Ok(env) = serde_json::from_str::<SignedHybridEnvelope>(msg)
        {
            return vec![env];
        }
    }

    // NDJSON fallback (e.g., ntfy `/json?poll=1` stream)
    let mut results = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Ok(env) = serde_json::from_str::<SignedHybridEnvelope>(l) {
            results.push(env);
        } else if let Ok(val) = serde_json::from_str::<Value>(l)
            && let Some(msg) = val.get("message").and_then(Value::as_str)
            && let Ok(env) = serde_json::from_str::<SignedHybridEnvelope>(msg)
        {
            results.push(env);
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyrel_protocol::{
        AgentProvider, DEFAULT_APPROVAL_TTL_MS, HybridKeypairBundle, SignedDecisionKind,
        open_and_verify_envelope, seal_signed_envelope,
    };
    use tokio::net::TcpListener;

    #[derive(Debug, Default)]
    struct MockRelayCapture {
        dispatched_requests: Vec<(String, String, String)>, // (path, headers, body)
        queued_replies: Vec<SignedHybridEnvelope>,
        block_next: Option<tokio::sync::oneshot::Receiver<()>>,
    }

    #[test]
    fn relay_requires_tls_outside_numeric_loopback() {
        for url in [
            "https://relay.example",
            "http://127.0.0.1:8000",
            "http://[::1]:8000",
        ] {
            assert!(validate_relay_url(url).is_ok());
        }
        for url in [
            "http://relay.example",
            "http://localhost",
            "http://192.168.1.5",
            "http://127.0.0.1.example",
        ] {
            assert!(validate_relay_url(url).is_err());
        }
    }

    async fn spawn_loopback_mock_relay(
        capture: Arc<Mutex<MockRelayCapture>>,
    ) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let cap = Arc::clone(&capture);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos;
                            break;
                        }
                    }
                    let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let first_line = headers_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();

                    let content_len = headers_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);

                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);
                    let body_str = String::from_utf8_lossy(&body).into_owned();

                    if method == "POST" {
                        let blocked = {
                            let mut guard = cap.lock().await;
                            guard
                                .dispatched_requests
                                .push((path, headers_str, body_str));
                            guard.block_next.take()
                        };
                        if let Some(release) = blocked {
                            let _ = release.await;
                        }
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let replies = {
                            let mut guard = cap.lock().await;
                            std::mem::take(&mut guard.queued_replies)
                        };
                        let payload = if path.contains("json?poll=1") {
                            // Simulate ntfy NDJSON format
                            replies
                                .into_iter()
                                .map(|env| {
                                    serde_json::to_string(&json!({
                                        "event": "message",
                                        "message": serde_json::to_string(&env).unwrap()
                                    }))
                                    .unwrap()
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        } else {
                            serde_json::to_string(&json!({ "replies": replies })).unwrap()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        (format!("http://{addr}"), task)
    }

    async fn receive(capture: &Mutex<MockRelayCapture>, count: usize) -> Vec<SignedHybridEnvelope> {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let locked = capture.lock().await;
                let messages = &locked.dispatched_requests;
                if messages.len() >= count {
                    assert_eq!(messages.len(), count);
                    return messages
                        .iter()
                        .map(|(_, headers, body)| {
                            assert!(!headers.contains("private-message"));
                            assert!(!body.contains("private-message"));
                            let env: SignedHybridEnvelope = serde_json::from_str(body).unwrap();
                            assert!(headers.contains(&env.routing_token));
                            env
                        })
                        .collect();
                }
                drop(locked);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("missing relay deliveries")
    }

    #[tokio::test]
    async fn new_rpc_cannot_overtake_a_handoff_waiting_for_http() {
        use crate::server::{RpcRequest, dispatch_rpc};
        let (release, blocked) = tokio::sync::oneshot::channel();
        let capture = Arc::new(Mutex::new(MockRelayCapture {
            block_next: Some(blocked),
            ..Default::default()
        }));
        let (base_url, server) = spawn_loopback_mock_relay(capture.clone()).await;
        let mut daemon = DaemonState::new("host", false, PushRelayKind::Ntfy).unwrap();
        let phone = HybridKeypairBundle::generate("phone").unwrap();
        let id = crate::devices::fingerprint(&phone.public_bundle()).unwrap();
        daemon.pair_phone(phone.public_bundle()).unwrap();
        let state = Arc::new(Mutex::new(daemon));
        let rpc = |method: &str, params| {
            dispatch_rpc(
                &state,
                RpcRequest {
                    id: "order".into(),
                    method: method.into(),
                    params,
                },
            )
        };
        for request in ["first", "second"] {
            assert!(rpc("approval.emit", json!({"request_id":request})).await.ok);
        }
        state.lock().await.set_relay_client(Arc::new(
            PushRelayClient::new(RelayConfig::new(
                PushRelayKind::Ntfy,
                format!("{base_url}/kyrel-topic"),
            ))
            .unwrap(),
        ));
        assert!(rpc("devices.handoff", json!({"id":id})).await.ok);
        let first = receive(&capture, 1).await;
        // The first POST has reached the relay but has not been acknowledged.
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            rpc("hook.emit", json!({"event":"done"})),
        )
        .await
        .unwrap();
        assert!(result.ok);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), receive(&capture, 2))
                .await
                .is_err()
        );
        release.send(()).unwrap();
        let all = receive(&capture, 3).await;
        assert_eq!(all[0].seq, first[0].seq);
        assert!(all.windows(2).all(|p| p[0].seq < p[1].seq));
        assert_eq!(
            all[2].seq,
            result.result.unwrap()["envelope"]["seq"].as_u64().unwrap()
        );
        server.abort();
    }

    #[tokio::test]
    async fn fanout_and_handoff_use_independent_mailboxes_and_preserve_deadlines() {
        use crate::server::{RpcRequest, dispatch_rpc};

        let capture = Arc::new(Mutex::new(MockRelayCapture::default()));
        let (base_url, server_task) = spawn_loopback_mock_relay(Arc::clone(&capture)).await;
        let mut daemon = DaemonState::new("host", true, PushRelayKind::Ntfy).unwrap();
        let phone = HybridKeypairBundle::generate("kyrel-android-device").unwrap();
        let tablet = HybridKeypairBundle::generate("kyrel-android-device").unwrap();
        let target = crate::devices::fingerprint(&tablet.public_bundle()).unwrap();
        daemon.pair_phone(phone.public_bundle()).unwrap();
        let state = Arc::new(Mutex::new(daemon));
        let rpc = |method: &str, params| {
            dispatch_rpc(
                &state,
                RpcRequest {
                    id: "multi".into(),
                    method: method.into(),
                    params,
                },
            )
        };
        assert!(rpc("devices.add", json!({})).await.ok);
        let mut daemon = state.lock().await;
        daemon.pair_phone(tablet.public_bundle()).unwrap();
        daemon.set_relay_client(Arc::new(
            PushRelayClient::new(RelayConfig::new(
                PushRelayKind::Ntfy,
                format!("{base_url}/kyrel-topic"),
            ))
            .unwrap(),
        ));
        drop(daemon);

        assert!(
            rpc("approval.emit", json!({"summary":"private-message"}))
                .await
                .ok
        );
        let first = receive(&capture, 2).await;
        assert!(first.iter().any(|e| e.routing_token == phone.routing_token));
        assert!(
            first
                .iter()
                .any(|e| e.routing_token == tablet.routing_token)
        );
        assert_ne!(first[0].ciphertext_b64, first[1].ciphertext_b64);
        assert!(rpc("devices.handoff", json!({"id":target})).await.ok);
        let focused = receive(&capture, 3).await;
        assert_eq!(focused[2].routing_token, tablet.routing_token);
        assert_eq!(focused[2].expires_at_epoch_ms, first[0].expires_at_epoch_ms);
        assert!(focused[2].seq > first[0].seq);
        assert!(rpc("devices.revoke", json!({"id":target})).await.ok);
        assert!(rpc("devices.share", json!({})).await.ok);
        let shared = receive(&capture, 4).await;
        assert_eq!(shared[3].routing_token, phone.routing_token);
        server_task.abort();
    }

    #[tokio::test]
    async fn loopback_http_relay_delivers_zero_knowledge_envelope_and_ingests_signed_reply() {
        let capture = Arc::new(Mutex::new(MockRelayCapture::default()));
        let (base_url, server_task) = spawn_loopback_mock_relay(Arc::clone(&capture)).await;

        let relay_client = PushRelayClient::new(RelayConfig::new(
            PushRelayKind::Ntfy,
            format!("{base_url}/kyrel-topic"),
        ))
        .unwrap();

        let state = Arc::new(Mutex::new(
            DaemonState::new("prod-payments-01", true, PushRelayKind::Ntfy).unwrap(),
        ));
        let phone_kp = HybridKeypairBundle::generate("iphone-18-pm").unwrap();
        let host_pub = {
            let mut g = state.lock().await;
            g.pair_phone(phone_kp.public_bundle()).unwrap();
            g.host_keypair.public_bundle()
        };

        // Emit sensitive production approval request.
        let now = 5_000_000;
        let (_req, env) = {
            let mut g = state.lock().await;
            g.emit_approval_request(
                "req-zk-1",
                "sess-99",
                &AgentProvider::ClaudeCode,
                "Rotate stripe-live-key on payments DB",
                Some("kubectl delete secret prod-stripe-secret".into()),
                3,
                now,
            )
            .unwrap()
        };
        let env = env
            .into_iter()
            .next()
            .expect("paired daemon must seal envelope");

        // Dispatch via loopback HTTP ntfy relay.
        let dispatch_res = relay_client.dispatch_envelope(&env).await.unwrap();
        assert_eq!(dispatch_res.status_code, 200);

        // Verify ZERO plaintext leakage to relay (headers AND body).
        {
            let cap = capture.lock().await;
            assert_eq!(cap.dispatched_requests.len(), 1);
            let (path, headers, body) = &cap.dispatched_requests[0];
            assert_eq!(path, "/kyrel-topic");
            assert!(headers.contains(&env.routing_token));
            let combined = format!("{headers}\n{body}");
            assert!(!combined.contains("prod-payments-01"));
            assert!(!combined.contains("stripe-live-key"));
            assert!(!combined.contains("kubectl delete secret"));
            assert!(!combined.contains("req-zk-1"));
        }

        // Phone verifies & decrypts the captured opaque body.
        let captured_env: SignedHybridEnvelope = {
            let cap = capture.lock().await;
            serde_json::from_str(&cap.dispatched_requests[0].2).unwrap()
        };
        let mut phone_guard = kyrel_protocol::ReplayAndExpiryGuard::default();
        let opened = open_and_verify_envelope(
            &captured_env,
            &phone_kp,
            &host_pub.ed25519_pk_b64,
            now + 500,
            &mut phone_guard,
        )
        .unwrap();
        let opened_req: kyrel_protocol::ApprovalRequestPayload =
            serde_json::from_slice(&opened).unwrap();
        assert_eq!(opened_req.request_id, "req-zk-1");
        assert!(!opened_req.lock_screen_approvable());

        // Phone seals a forged-sender reply (must be rejected) + a valid signed reply (must succeed).
        let decision = ApprovalDecisionPayload {
            request_id: "req-zk-1".into(),
            decision: SignedDecisionKind::ApproveOnce,
            comment: Some("Verified in app with Face ID".into()),
            decided_at_epoch_ms: now + 1_000,
            unlocked_in_app_biometric_verified: true,
        };
        let attacker_kp = HybridKeypairBundle::generate("attacker").unwrap();
        let forged_reply = seal_signed_envelope(
            &serde_json::to_vec(&decision).unwrap(),
            &host_pub,
            &attacker_kp,
            1,
            now + 1_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::Ntfy,
        )
        .unwrap();
        let valid_reply = seal_signed_envelope(
            &serde_json::to_vec(&decision).unwrap(),
            &host_pub,
            &phone_kp,
            1,
            now + 1_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::Ntfy,
        )
        .unwrap();

        {
            let mut cap = capture.lock().await;
            cap.queued_replies.push(forged_reply);
            cap.queued_replies.push(valid_reply.clone());
            // Also queue a duplicate replay of the same valid reply -> MUST be rejected!
            cap.queued_replies.push(valid_reply);
        }

        let (accepted, rejected) = relay_client
            .poll_and_ingest_replies(&state, now + 1_500)
            .await
            .unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].request_id, "req-zk-1");
        assert_eq!(accepted[0].decision, SignedDecisionKind::ApproveOnce);
        assert_eq!(
            rejected.len(),
            2,
            "forged + replayed replies must both be rejected"
        );

        // Approval ledger must now have zero pending approvals.
        assert!(
            state
                .lock()
                .await
                .approvals
                .pending_requests(now + 2_000)
                .is_empty()
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn loopback_http_relay_supports_unifiedpush_and_apns_fcm_webhooks() {
        let capture = Arc::new(Mutex::new(MockRelayCapture::default()));
        let (base_url, server_task) = spawn_loopback_mock_relay(Arc::clone(&capture)).await;

        let host_kp = HybridKeypairBundle::generate("host-dev").unwrap();
        let phone_kp = HybridKeypairBundle::generate("pixel-10").unwrap();
        let env = seal_signed_envelope(
            b"{\"secret\":\"do-not-leak-to-webhook\"}",
            &phone_kp.public_bundle(),
            &host_kp,
            1,
            10_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::Fcm,
        )
        .unwrap();

        let fcm_client = PushRelayClient::new(RelayConfig::new(
            PushRelayKind::Fcm,
            format!("{base_url}/hooks/fcm"),
        ))
        .unwrap();
        let res = fcm_client.dispatch_envelope(&env).await.unwrap();
        assert_eq!(res.status_code, 200);

        let up_client = PushRelayClient::new(RelayConfig::new(
            PushRelayKind::UnifiedPush,
            format!("{base_url}/up/endpoint"),
        ))
        .unwrap();
        let res2 = up_client.dispatch_envelope(&env).await.unwrap();
        assert_eq!(res2.status_code, 200);

        let cap = capture.lock().await;
        assert_eq!(cap.dispatched_requests.len(), 2);
        assert!(
            cap.dispatched_requests[0]
                .2
                .contains("\"mutable_content\":true")
        );
        assert!(
            !cap.dispatched_requests[0]
                .2
                .contains("do-not-leak-to-webhook")
        );
        assert!(
            !cap.dispatched_requests[1]
                .2
                .contains("do-not-leak-to-webhook")
        );

        server_task.abort();
    }
}
