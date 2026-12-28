//! Async Unix-domain socket JSON-RPC server for `kyreld`.
//!
//! Security contract:
//! - Listens exclusively on a Unix-domain socket (`0o600`) tunneled over Kyrel's SSH session.
//! - NEVER binds a public plaintext TCP port.
//! - All push approval envelopes use `ML-KEM-768` + `X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305`
//!   with `Ed25519` sender signatures, rotating `routing_token`, monotonic replay guard, and
//!   single-use signed phone responses (`SingleUseApprovalLedger`).

use crate::pairing::{PersistedPairingState, save_pairing_state};
use crate::relay::PushRelayClient;
use kyrel_protocol::{
    AgentProvider, AgentState, ApprovalDecisionPayload, ApprovalRequestPayload, CompanionEvent,
    DEFAULT_APPROVAL_TTL_MS, HybridKeypairBundle, HybridPublicBundle, MarkdownPlanDocument,
    PushRelayKind, ReplayAndExpiryGuard, SignedHybridEnvelope, SingleUseApprovalLedger,
    UnifiedDiffDocument, open_and_verify_envelope, parse_markdown_plan, parse_unified_diff,
    seal_signed_envelope,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RpcResponse {
    pub fn ok(id: String, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: String, error: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(error.into()),
        }
    }
}

/// Runtime state of a running `kyreld` companion daemon.
pub struct DaemonState {
    pub host_label: String,
    pub is_production_host: bool,
    pub relay: PushRelayKind,
    pub relay_url: String,
    pub host_keypair: HybridKeypairBundle,
    pub paired_phone: Option<HybridPublicBundle>,
    pub outbound_seq: u64,
    pub next_request: u64,
    pub inbound_replay_guard: ReplayAndExpiryGuard,
    pub approvals: SingleUseApprovalLedger,
    pub diffs: BTreeMap<String, UnifiedDiffDocument>,
    pub plans: BTreeMap<String, MarkdownPlanDocument>,
    pub latest_diff_id: Option<String>,
    pub latest_plan_id: Option<String>,
    pub relay_client: Option<Arc<PushRelayClient>>,
    pub state_dir: Option<PathBuf>,
}

impl DaemonState {
    pub fn new(
        host_label: impl Into<String>,
        is_production_host: bool,
        relay: PushRelayKind,
    ) -> Result<Self, String> {
        let host_label = host_label.into();
        let host_keypair = HybridKeypairBundle::generate_host()?;
        Ok(Self {
            host_label,
            is_production_host,
            relay,
            relay_url: String::new(),
            host_keypair,
            paired_phone: None,
            outbound_seq: 0,
            next_request: 0,
            inbound_replay_guard: ReplayAndExpiryGuard::default(),
            approvals: SingleUseApprovalLedger::default(),
            diffs: BTreeMap::new(),
            plans: BTreeMap::new(),
            latest_diff_id: None,
            latest_plan_id: None,
            relay_client: None,
            state_dir: None,
        })
    }

    pub fn from_persisted(
        persisted: PersistedPairingState,
        is_production_host: bool,
        state_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            host_label: persisted.host_label,
            is_production_host,
            relay: persisted.relay,
            relay_url: persisted.relay_url,
            host_keypair: persisted.host_keypair,
            paired_phone: persisted.paired_phone,
            outbound_seq: 0,
            next_request: 0,
            inbound_replay_guard: ReplayAndExpiryGuard::default(),
            approvals: SingleUseApprovalLedger::default(),
            diffs: BTreeMap::new(),
            plans: BTreeMap::new(),
            latest_diff_id: None,
            latest_plan_id: None,
            relay_client: None,
            state_dir,
        }
    }

    pub fn set_relay_client(&mut self, client: Arc<PushRelayClient>) {
        self.relay = client.config().kind;
        self.relay_url = client.config().relay_url.clone();
        self.relay_client = Some(client);
    }

    pub fn pair_phone(&mut self, phone_public: HybridPublicBundle) -> Result<(), String> {
        if let Some(ref dir) = self.state_dir {
            let payload = kyrel_protocol::PairingUriPayload::from_host_bundle(
                &self.host_label,
                &self.host_keypair.public_bundle(),
                self.relay,
                &self.relay_url,
            )?;
            let persisted = PersistedPairingState {
                version: kyrel_protocol::PairingUriPayload::VERSION,
                host_label: self.host_label.clone(),
                relay: self.relay,
                relay_url: self.relay_url.clone(),
                host_keypair: self.host_keypair.clone(),
                paired_phone: Some(phone_public.clone()),
                sas_code: payload.sas_code.clone(),
                pair_uri: payload.to_uri(),
                updated_at_epoch_ms: now_epoch_ms(),
            };
            save_pairing_state(dir, &persisted)?;
        }
        self.paired_phone = Some(phone_public);
        Ok(())
    }

    pub fn register_diff(
        &mut self,
        ref_id: impl Into<String>,
        raw_diff: &str,
    ) -> UnifiedDiffDocument {
        let ref_id = ref_id.into();
        let doc = parse_unified_diff(&ref_id, raw_diff);
        self.latest_diff_id = Some(ref_id.clone());
        self.diffs.insert(ref_id, doc.clone());
        doc
    }

    pub fn register_plan(
        &mut self,
        ref_id: impl Into<String>,
        title: impl Into<String>,
        markdown: &str,
    ) -> MarkdownPlanDocument {
        let ref_id = ref_id.into();
        let doc = parse_markdown_plan(&ref_id, title, markdown);
        self.latest_plan_id = Some(ref_id.clone());
        self.plans.insert(ref_id, doc.clone());
        doc
    }

    /// Seals an arbitrary companion event envelope for the paired phone (if paired).
    pub fn seal_companion_event(
        &mut self,
        event: &CompanionEvent,
        now_epoch_ms: u64,
    ) -> Result<Option<SignedHybridEnvelope>, String> {
        let Some(ref phone) = self.paired_phone else {
            return Ok(None);
        };
        self.outbound_seq = next_outbound_seq(self.outbound_seq, now_epoch_ms);
        let plaintext = serde_json::to_vec(event)
            .map_err(|e| format!("failed to serialize companion event: {e}"))?;
        let env = seal_signed_envelope(
            &plaintext,
            phone,
            &self.host_keypair,
            self.outbound_seq,
            now_epoch_ms,
            DEFAULT_APPROVAL_TTL_MS,
            self.relay,
        )?;
        Ok(Some(env))
    }

    /// Emits a new approval request, registers it in the single-use ledger, and seals an E2EE
    /// push envelope for the paired phone (if paired).
    #[allow(clippy::too_many_arguments)]
    pub fn emit_approval_request(
        &mut self,
        request_id: impl Into<String>,
        session_id: impl Into<String>,
        provider: &AgentProvider,
        summary: impl Into<String>,
        command_preview: Option<String>,
        risk_level: u8,
        now_epoch_ms: u64,
    ) -> Result<(ApprovalRequestPayload, Option<SignedHybridEnvelope>), String> {
        // Both RPC entry points must preserve the review requirement even if
        // the caller omits or understates the risk.
        let minimum =
            kyrel_guardrails::approval_risk(command_preview.as_deref().unwrap_or_default());
        let risk_level = risk_level.max(minimum as u8);
        let payload = ApprovalRequestPayload::from_provider(
            request_id,
            session_id,
            &self.host_label,
            provider,
            summary,
            command_preview,
            self.is_production_host,
            risk_level,
            now_epoch_ms,
        );
        self.approvals.register_request(payload.clone())?;

        let envelope = if let Some(ref phone) = self.paired_phone {
            self.outbound_seq = next_outbound_seq(self.outbound_seq, now_epoch_ms);
            let plaintext = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize approval payload: {e}"))?;
            let env = seal_signed_envelope(
                &plaintext,
                phone,
                &self.host_keypair,
                self.outbound_seq,
                now_epoch_ms,
                DEFAULT_APPROVAL_TTL_MS,
                self.relay,
            )?;
            Some(env)
        } else {
            None
        };

        Ok((payload, envelope))
    }

    /// Verifies and applies a phone-signed E2EE approval response envelope.
    pub fn handle_signed_approval_envelope(
        &mut self,
        envelope: &SignedHybridEnvelope,
        now_epoch_ms: u64,
    ) -> Result<ApprovalDecisionPayload, String> {
        let phone = self
            .paired_phone
            .as_ref()
            .ok_or_else(|| "no paired phone identity registered on kyreld".to_string())?;
        let plaintext = open_and_verify_envelope(
            envelope,
            &self.host_keypair,
            &phone.ed25519_pk_b64,
            now_epoch_ms,
            &mut self.inbound_replay_guard,
        )
        .map_err(|e| e.to_string())?;
        let decision: ApprovalDecisionPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("invalid signed approval decision payload: {e}"))?;
        self.approvals
            .apply_verified_decision(decision, now_epoch_ms)
    }
}

/// Follows the clock so sequences keep rising after a restart. The phone keeps its replay
/// watermark, and would reject a counter that began again at 1.
fn next_outbound_seq(last: u64, now_epoch_ms: u64) -> u64 {
    last.saturating_add(1).max(now_epoch_ms)
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub async fn dispatch_rpc(state: &Arc<Mutex<DaemonState>>, req: RpcRequest) -> RpcResponse {
    let now = req
        .params
        .get("now_epoch_ms")
        .and_then(Value::as_u64)
        .unwrap_or_else(now_epoch_ms);

    if req.method == "relay.poll" {
        let relay_client = { state.lock().await.relay_client.clone() };
        let Some(client) = relay_client else {
            return RpcResponse::err(req.id, "no push relay configured on kyreld");
        };
        return match client.poll_and_ingest_replies(state, now).await {
            Ok((accepted, rejected)) => RpcResponse::ok(
                req.id,
                json!({
                    "accepted": accepted,
                    "rejected": rejected,
                }),
            ),
            Err(err) => RpcResponse::err(req.id, err),
        };
    }

    // Reads files, so it runs off the async threads and without the state lock.
    if req.method == "chat.list" || req.method == "chat.get" {
        let id = req.params["session_id"].as_str().map(str::to_owned);
        let result = tokio::task::spawn_blocking(move || {
            let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
            let home = std::path::Path::new(&home);
            match id {
                Some(id) => {
                    serde_json::to_value(crate::chat::read(home, &id).ok_or("session not found")?)
                }
                None => serde_json::to_value(crate::chat::list(home)),
            }
            .map_err(|_| "could not encode the session")
        })
        .await
        .unwrap_or(Err("could not read sessions"));
        return match result {
            Ok(value) => RpcResponse::ok(req.id, value),
            Err(err) => RpcResponse::err(req.id, err),
        };
    }

    let mut relay_dispatch_task: Option<(Arc<PushRelayClient>, SignedHybridEnvelope)> = None;
    let response = {
        let mut guard = state.lock().await;

        match req.method.as_str() {
            "daemon.info" => RpcResponse::ok(
                req.id.clone(),
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "host_label": guard.host_label,
                    "is_production_host": guard.is_production_host,
                    "relay": guard.relay.as_str(),
                    "relay_url": guard.relay_url,
                    "host_public_bundle": guard.host_keypair.public_bundle(),
                    "paired": guard.paired_phone.is_some(),
                    "pending_approvals": guard.approvals.pending_requests(now).len(),
                    "latest_diff_id": guard.latest_diff_id,
                    "latest_plan_id": guard.latest_plan_id,
                }),
            ),
            "pair.register_phone" => {
                match serde_json::from_value::<HybridPublicBundle>(req.params.clone()) {
                    Ok(bundle) => {
                        if let Err(err) = guard.pair_phone(bundle) {
                            return RpcResponse::err(req.id, err);
                        }
                        RpcResponse::ok(
                            req.id.clone(),
                            json!({
                                "paired": true,
                                "host_public_bundle": guard.host_keypair.public_bundle(),
                            }),
                        )
                    }
                    Err(err) => RpcResponse::err(
                        req.id.clone(),
                        format!("invalid phone public bundle: {err}"),
                    ),
                }
            }
            "diff.put" => {
                let ref_id = req
                    .params
                    .get("ref_id")
                    .and_then(Value::as_str)
                    .unwrap_or("head");
                let raw = req
                    .params
                    .get("raw_diff")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let doc = guard.register_diff(ref_id, raw);
                RpcResponse::ok(
                    req.id.clone(),
                    serde_json::to_value(doc).unwrap_or(Value::Null),
                )
            }
            "diff.get" => {
                let requested = req
                    .params
                    .get("ref_id")
                    .and_then(Value::as_str)
                    .unwrap_or("head");
                let doc = guard.diffs.get(requested).or_else(|| {
                    if requested.is_empty() || requested == "head" || requested == "latest" {
                        guard
                            .latest_diff_id
                            .as_deref()
                            .and_then(|id| guard.diffs.get(id))
                    } else {
                        None
                    }
                });
                match doc {
                    Some(doc) => RpcResponse::ok(
                        req.id.clone(),
                        serde_json::to_value(doc).unwrap_or(Value::Null),
                    ),
                    None => {
                        RpcResponse::err(req.id.clone(), format!("diff '{requested}' not found"))
                    }
                }
            }
            "plan.put" => {
                let ref_id = req
                    .params
                    .get("ref_id")
                    .and_then(Value::as_str)
                    .unwrap_or("active");
                let title = req
                    .params
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Implementation Plan");
                let md = req
                    .params
                    .get("markdown")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let doc = guard.register_plan(ref_id, title, md);
                RpcResponse::ok(
                    req.id.clone(),
                    serde_json::to_value(doc).unwrap_or(Value::Null),
                )
            }
            "plan.get" => {
                let requested = req
                    .params
                    .get("ref_id")
                    .and_then(Value::as_str)
                    .unwrap_or("active");
                let doc = guard.plans.get(requested).or_else(|| {
                    if requested.is_empty() || requested == "active" || requested == "latest" {
                        guard
                            .latest_plan_id
                            .as_deref()
                            .and_then(|id| guard.plans.get(id))
                    } else {
                        None
                    }
                });
                match doc {
                    Some(doc) => RpcResponse::ok(
                        req.id.clone(),
                        serde_json::to_value(doc).unwrap_or(Value::Null),
                    ),
                    None => {
                        RpcResponse::err(req.id.clone(), format!("plan '{requested}' not found"))
                    }
                }
            }
            "approval.emit" => {
                let request_id = match req.params.get("request_id").and_then(Value::as_str) {
                    Some(id) => id.to_string(),
                    None => {
                        guard.next_request += 1;
                        format!("req-{now}-{}", guard.next_request)
                    }
                };
                let session_id = req
                    .params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                let provider_raw = req
                    .params
                    .get("provider")
                    .and_then(Value::as_str)
                    .unwrap_or("claude-code");
                let summary = req
                    .params
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("Agent requesting approval");
                let command_preview = req
                    .params
                    .get("command_preview")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let risk_level = req
                    .params
                    .get("risk_level")
                    .and_then(Value::as_u64)
                    .and_then(|risk| u8::try_from(risk).ok())
                    .unwrap_or(2);

                match guard.emit_approval_request(
                    request_id,
                    session_id,
                    &AgentProvider::parse(provider_raw),
                    summary,
                    command_preview,
                    risk_level,
                    now,
                ) {
                    Ok((payload, envelope)) => {
                        if let (Some(client), Some(env)) =
                            (guard.relay_client.clone(), envelope.clone())
                        {
                            relay_dispatch_task = Some((client, env));
                        }
                        RpcResponse::ok(
                            req.id.clone(),
                            json!({
                                "request": payload,
                                "envelope": envelope,
                            }),
                        )
                    }
                    Err(err) => RpcResponse::err(req.id.clone(), err),
                }
            }
            "hook.emit" => {
                let provider = AgentProvider::parse(
                    req.params
                        .get("provider")
                        .and_then(Value::as_str)
                        .unwrap_or("claude-code"),
                );
                let event = req
                    .params
                    .get("event")
                    .and_then(Value::as_str)
                    .unwrap_or("working");
                let session_id = req
                    .params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                let detail = req
                    .params
                    .get("detail")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let risk_level = req
                    .params
                    .get("risk_level")
                    .and_then(Value::as_u64)
                    .and_then(|risk| u8::try_from(risk).ok())
                    .unwrap_or(2);

                match event.to_ascii_lowercase().as_str() {
                    "approval" | "blocked" => {
                        let req_id = req
                            .params
                            .get("request_id")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("req-{session_id}-{now}"));
                        let summary = detail
                            .clone()
                            .unwrap_or_else(|| "Agent awaiting user approval".to_string());
                        let command_preview = req
                            .params
                            .get("command_preview")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .or(detail);
                        match guard.emit_approval_request(
                            req_id,
                            session_id,
                            &provider,
                            summary,
                            command_preview,
                            risk_level,
                            now,
                        ) {
                            Ok((payload, envelope)) => {
                                if let (Some(client), Some(env)) =
                                    (guard.relay_client.clone(), envelope.clone())
                                {
                                    relay_dispatch_task = Some((client, env));
                                }
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({
                                        "event": event,
                                        "request": payload,
                                        "envelope": envelope,
                                    }),
                                )
                            }
                            Err(err) => RpcResponse::err(req.id.clone(), err),
                        }
                    }
                    "diff" => {
                        let ref_id = format!("diff-{session_id}");
                        let files_changed = if let Some(raw_diff) =
                            req.params.get("raw_diff").and_then(Value::as_str)
                        {
                            guard.register_diff(&ref_id, raw_diff).files.len() as u32
                        } else {
                            1
                        };
                        let companion_event = CompanionEvent::DiffAvailable {
                            session_id: session_id.to_string(),
                            provider,
                            files_changed,
                            ref_id,
                        };
                        match guard.seal_companion_event(&companion_event, now) {
                            Ok(envelope) => {
                                if let (Some(client), Some(env)) =
                                    (guard.relay_client.clone(), envelope.clone())
                                {
                                    relay_dispatch_task = Some((client, env));
                                }
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({ "event": companion_event, "envelope": envelope }),
                                )
                            }
                            Err(err) => RpcResponse::err(req.id.clone(), err),
                        }
                    }
                    "plan" => {
                        let ref_id = format!("plan-{session_id}");
                        let title = detail
                            .clone()
                            .unwrap_or_else(|| "Implementation plan updated".to_string());
                        if let Some(md) = req.params.get("markdown").and_then(Value::as_str) {
                            guard.register_plan(&ref_id, &title, md);
                        }
                        let companion_event = CompanionEvent::PlanUpdated {
                            session_id: session_id.to_string(),
                            provider,
                            title,
                            markdown_ref_id: ref_id,
                        };
                        match guard.seal_companion_event(&companion_event, now) {
                            Ok(envelope) => {
                                if let (Some(client), Some(env)) =
                                    (guard.relay_client.clone(), envelope.clone())
                                {
                                    relay_dispatch_task = Some((client, env));
                                }
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({ "event": companion_event, "envelope": envelope }),
                                )
                            }
                            Err(err) => RpcResponse::err(req.id.clone(), err),
                        }
                    }
                    "done" | "working" | "error" | "idle" => {
                        let companion_event = CompanionEvent::AgentStatusChanged {
                            session_id: session_id.to_string(),
                            provider,
                            state: AgentState::parse(event).unwrap_or(AgentState::Idle),
                            detail,
                        };
                        match guard.seal_companion_event(&companion_event, now) {
                            Ok(envelope) => {
                                if let (Some(client), Some(env)) =
                                    (guard.relay_client.clone(), envelope.clone())
                                {
                                    relay_dispatch_task = Some((client, env));
                                }
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({ "event": companion_event, "envelope": envelope }),
                                )
                            }
                            Err(err) => RpcResponse::err(req.id.clone(), err),
                        }
                    }
                    other => RpcResponse::err(
                        req.id.clone(),
                        format!("unsupported hook event '{other}'"),
                    ),
                }
            }
            "approval.list" => {
                let list = guard.approvals.pending_requests(now);
                RpcResponse::ok(
                    req.id.clone(),
                    serde_json::to_value(list).unwrap_or(Value::Null),
                )
            }
            "approval.decision" | "approval.withdraw" => {
                match req.params.get("request_id").and_then(Value::as_str) {
                    Some(request_id) => {
                        if req.method == "approval.withdraw" {
                            guard.approvals.withdraw(request_id);
                        }
                        let pending = guard
                            .approvals
                            .pending_requests(now)
                            .iter()
                            .any(|r| r.request_id == request_id);
                        RpcResponse::ok(
                            req.id.clone(),
                            json!({
                                "pending": pending,
                                "decision": guard.approvals.decision_for(request_id),
                            }),
                        )
                    }
                    None => RpcResponse::err(req.id.clone(), "request_id is required"),
                }
            }
            "approval.settle" => match req.params.get("session_id").and_then(Value::as_str) {
                Some(session_id) => {
                    let preview = req.params.get("command_preview").and_then(Value::as_str);
                    guard.approvals.withdraw_session(session_id, preview);
                    RpcResponse::ok(req.id.clone(), Value::Null)
                }
                None => RpcResponse::err(req.id.clone(), "session_id is required"),
            },
            "approval.respond_signed" => {
                let env_val = req
                    .params
                    .get("envelope")
                    .cloned()
                    .unwrap_or_else(|| req.params.clone());
                match serde_json::from_value::<SignedHybridEnvelope>(env_val) {
                    Ok(envelope) => match guard.handle_signed_approval_envelope(&envelope, now) {
                        Ok(decision) => RpcResponse::ok(
                            req.id.clone(),
                            serde_json::to_value(decision).unwrap_or(Value::Null),
                        ),
                        Err(err) => RpcResponse::err(req.id.clone(), err),
                    },
                    Err(err) => {
                        RpcResponse::err(req.id.clone(), format!("invalid signed envelope: {err}"))
                    }
                }
            }
            other => RpcResponse::err(req.id.clone(), format!("unknown RPC method '{other}'")),
        }
    };

    // Answer before the relay does. A slow relay must not hold up a request that a phone connected
    // over SSH can already review.
    if let Some((client, env)) = relay_dispatch_task {
        tokio::spawn(async move {
            if let Err(err) = client.dispatch_envelope(&env).await {
                eprintln!("kyreld: push relay delivery failed: {err}");
            }
        });
    }

    response
}

async fn handle_client(stream: UnixStream, state: Arc<Mutex<DaemonState>>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<RpcRequest>(&line) {
            Ok(req) => dispatch_rpc(&state, req).await,
            Err(err) => {
                RpcResponse::err("invalid".to_string(), format!("malformed JSON-RPC: {err}"))
            }
        };
        if let Ok(mut encoded) = serde_json::to_string(&response) {
            encoded.push('\n');
            if writer.write_all(encoded.as_bytes()).await.is_err() {
                break;
            }
        }
    }
}

/// Binds a `0o600` Unix-domain socket and accepts JSON-RPC client connections.
pub async fn bind_restricted_unix_listener(socket_path: &Path) -> Result<UnixListener, String> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    // Serialize stale socket recovery by directory. Leave a busy or
    // inaccessible listener alone, including on timeout or permission errors.
    let mut recovery_lock = None;
    match socket_path.symlink_metadata() {
        Ok(original) if original.file_type().is_socket() => {
            let parent = socket_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let dir = std::fs::File::open(parent).map_err(|e| e.to_string())?;
            dir.try_lock()
                .map_err(|e| format!("cannot lock socket directory: {e}"))?;
            recovery_lock = Some(dir);
            match tokio::time::timeout(
                std::time::Duration::from_secs(1),
                UnixStream::connect(socket_path),
            )
            .await
            {
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {}
                Ok(Ok(_)) => {
                    return Err(format!(
                        "a daemon is already listening on {}",
                        socket_path.display()
                    ));
                }
                _ => return Err("cannot confirm that the existing socket is stale".into()),
            }
            let current = socket_path.symlink_metadata().map_err(|e| e.to_string())?;
            if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
                return Err("socket changed during startup".into());
            }
            std::fs::remove_file(socket_path).map_err(|e| format!("remove stale socket: {e}"))?;
        }
        Ok(_) => return Err("socket path already exists and is not a socket".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect socket path: {e}")),
    }
    let listener = UnixListener::bind(socket_path).map_err(|e| {
        format!(
            "failed to bind unix socket '{}': {e}",
            socket_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                format!(
                    "failed to chmod 0600 unix socket '{}': {e}",
                    socket_path.display()
                )
            },
        )?;
    }

    drop(recovery_lock);
    Ok(listener)
}

/// Runs the async accept loop on `listener` until cancelled.
pub async fn serve_listener(listener: UnixListener, state: Arc<Mutex<DaemonState>>) {
    let mut cleanup = tokio::time::interval(std::time::Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let connection = tokio::select! {
            _ = cleanup.tick() => {
                state.lock().await.approvals.prune(now_epoch_ms());
                continue;
            }
            connection = listener.accept() => connection,
        };
        let Ok((stream, _addr)) = connection else {
            break;
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            handle_client(stream, state).await;
        });
    }
}

#[test]
fn approval_requests_enforce_review_independently_of_caller_risk() {
    let mut state = DaemonState::new("dev", false, PushRelayKind::UnifiedPush).unwrap();
    for (index, (command, risk, allowed)) in [
        (Some("ls -la ./src"), 0, true),
        (Some("nice rm -rf /tmp/project"), 0, false),
        (Some("unknown-wrapper ls"), 0, false),
        (Some("ls"), 3, false),
        (None, 0, false),
    ]
    .into_iter()
    .enumerate()
    {
        let (payload, _) = state
            .emit_approval_request(
                index.to_string(),
                "session",
                &AgentProvider::ClaudeCode,
                "review",
                command.map(str::to_owned),
                risk,
                1,
            )
            .unwrap();
        assert_eq!(payload.lock_screen_approvable(), allowed);
    }
}

#[tokio::test]
async fn failed_registration_preserves_the_previous_phone() {
    use crate::pairing::load_pairing_state;
    use std::fs;

    let dir = std::env::temp_dir().join(format!(
        "kyreld-registration-{}-{}",
        std::process::id(),
        now_epoch_ms()
    ));
    fs::create_dir(&dir).unwrap();
    let mut daemon = DaemonState::new("dev", false, PushRelayKind::UnifiedPush).unwrap();
    daemon.state_dir = Some(dir.clone());
    let state = Arc::new(Mutex::new(daemon));
    let register = |phone: &HybridPublicBundle| {
        dispatch_rpc(
            &state,
            RpcRequest {
                id: phone.key_id.clone(),
                method: "pair.register_phone".into(),
                params: serde_json::to_value(phone).unwrap(),
            },
        )
    };
    let first = HybridKeypairBundle::generate("first")
        .unwrap()
        .public_bundle();
    let second = HybridKeypairBundle::generate("second")
        .unwrap()
        .public_bundle();
    assert!(register(&first).await.ok);

    // Block creation of the staging file, even when tests run as root.
    let blocker = dir.join(format!(".pairing-{}.tmp", std::process::id()));
    fs::create_dir(&blocker).unwrap();
    let failed = register(&second).await;
    assert!(!failed.ok && failed.result.is_none());
    assert!(
        failed
            .error
            .unwrap()
            .contains("create private pairing file")
    );
    assert_eq!(state.lock().await.paired_phone.as_ref(), Some(&first));
    assert_eq!(
        load_pairing_state(&dir).unwrap().unwrap().paired_phone,
        Some(first)
    );

    fs::remove_dir(blocker).unwrap();
    assert!(register(&second).await.ok);
    assert_eq!(
        load_pairing_state(&dir).unwrap().unwrap().paired_phone,
        Some(second)
    );
    fs::remove_dir_all(dir).unwrap();
}
