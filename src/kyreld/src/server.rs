//! Async Unix-domain socket JSON-RPC server for `kyreld`.
//!
//! Security contract:
//! - Listens exclusively on a Unix-domain socket (`0o600`) tunneled over Kyrel's SSH session.
//! - NEVER binds a public plaintext TCP port.
//! - All push approval envelopes use `ML-KEM-768` + `X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305`
//!   with `Ed25519` sender signatures, rotating `routing_token`, monotonic replay guard, and
//!   single-use signed phone responses (`SingleUseApprovalLedger`).

use crate::devices::{self, Delivery, Handoff, Registry};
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
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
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

#[cfg(test)]
mod device_tests;

/// Runtime state of a running `kyreld` companion daemon.
pub struct DaemonState {
    pub host_label: String,
    pub is_production_host: bool,
    pub relay: PushRelayKind,
    pub relay_url: String,
    pub host_keypair: HybridKeypairBundle,
    pub devices: Registry,
    enrollment: Option<Instant>,
    handoff: Option<Handoff>,
    outboxes: BTreeMap<String, VecDeque<SignedHybridEnvelope>>,
    pub outbound_seq: u64,
    pub next_request: u64,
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
            devices: Default::default(),
            enrollment: None,
            handoff: None,
            outboxes: BTreeMap::new(),
            outbound_seq: 0,
            next_request: 0,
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
            devices: persisted.devices,
            enrollment: None,
            handoff: None,
            outboxes: BTreeMap::new(),
            outbound_seq: 0,
            next_request: 0,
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
        let id = devices::fingerprint(&phone_public)?;
        if let Some(existing) = self.devices.members.get(&id) {
            return if existing.bundle == phone_public {
                Ok(())
            } else {
                Err("device public keys changed. Revoke the old registration first".into())
            };
        }
        if self.devices.enrolled
            && !self
                .enrollment
                .is_some_and(|deadline| Instant::now() < deadline)
        {
            return Err(
                "new device registration is closed. Run kyreld devices add on the host".into(),
            );
        }
        if phone_public.ed25519_pk_b64 == self.host_keypair.ed25519_pk_b64
            || phone_public.routing_token == self.host_keypair.routing_token
            || phone_public.mlkem768_ek_b64 == self.host_keypair.mlkem768_ek_b64
            || phone_public.x25519_pk_b64 == self.host_keypair.x25519_pk_b64
        {
            return Err("a device must use an independent identity".into());
        }
        // Validate that the supplied public material really can receive an envelope before
        // admitting the device to any fanout. No test payload leaves this process.
        seal_signed_envelope(
            b"registration",
            &phone_public,
            &self.host_keypair,
            1,
            now_epoch_ms(),
            1,
            self.relay,
        )?;
        let mut candidate = self.devices.clone();
        candidate.insert(phone_public, now_epoch_ms())?;
        self.commit_devices(candidate)?;
        self.enrollment = None;
        Ok(())
    }

    fn commit_devices(&mut self, candidate: Registry) -> Result<(), String> {
        candidate.validate()?;
        if let Some(ref dir) = self.state_dir {
            let payload = self.pairing_payload()?;
            let persisted = PersistedPairingState {
                version: kyrel_protocol::PairingUriPayload::VERSION,
                host_label: self.host_label.clone(),
                relay: self.relay,
                relay_url: self.relay_url.clone(),
                host_keypair: self.host_keypair.clone(),
                paired_phone: None,
                devices: candidate.clone(),
                sas_code: payload.sas_code.clone(),
                pair_uri: payload.to_uri(),
                updated_at_epoch_ms: now_epoch_ms(),
            };
            save_pairing_state(dir, &persisted)?;
        }
        // Clear pending pushes immediately on revocation or a change of recipient. Keep the
        // worker slot while any in-flight request finishes, even if delivery is re-enabled.
        for (token, queue) in &mut self.outboxes {
            if !candidate
                .recipients()
                .any(|device| device.routing_token == *token)
            {
                queue.clear();
            }
        }
        self.devices = candidate;
        Ok(())
    }

    // The map entry owns a single worker until its queue is drained. Enqueue in the
    // same critical section that assigns sequence numbers, even across different RPCs.
    fn queue_deliveries(&mut self, state: &Arc<Mutex<Self>>, pushes: Vec<SignedHybridEnvelope>) {
        if self.relay_client.is_none() {
            return;
        }
        for envelope in pushes {
            let token = envelope.routing_token.clone();
            let queue = self.outboxes.entry(token.clone()).or_insert_with(|| {
                tokio::spawn(Self::drain_mailbox(Arc::downgrade(state), token));
                VecDeque::new()
            });
            // A slow relay cannot create unbounded work or block SSH approval review.
            if queue.len() < 256 {
                queue.push_back(envelope);
            } else {
                eprintln!(
                    "kyreld: relay mailbox full. Pending approvals remain available over SSH"
                );
            }
        }
    }

    async fn drain_mailbox(state: std::sync::Weak<Mutex<Self>>, token: String) {
        loop {
            let (client, envelope) = {
                let Some(live) = state.upgrade() else { return };
                let mut guard = live.lock().await;
                let message = guard.outboxes.get_mut(&token).and_then(VecDeque::pop_front);
                let Some((client, envelope)) = guard.relay_client.clone().zip(message) else {
                    guard.outboxes.remove(&token);
                    return;
                };
                if envelope.expires_at_epoch_ms <= now_epoch_ms()
                    || !guard.devices.recipients().any(|d| d.routing_token == token)
                {
                    continue;
                }
                (client, envelope)
            };
            // No state lock or strong daemon reference is held during a network request.
            if client.dispatch_envelope(&envelope).await.is_err() {
                eprintln!("kyreld: relay delivery failed for one device");
            }
        }
    }

    fn pairing_payload(&self) -> Result<kyrel_protocol::PairingUriPayload, String> {
        kyrel_protocol::PairingUriPayload::from_host_bundle(
            &self.host_label,
            &self.host_keypair.public_bundle(),
            self.relay,
            &self.relay_url,
        )
    }

    fn list_devices(&self) -> Value {
        let devices: Vec<_> = self
            .devices
            .members
            .iter()
            .map(|(id, device)| {
                json!({
                    "id": id,
                    "label": device.bundle.key_id,
                    "registered_at": device.added_ms,
                    "receiving": self.devices.selected(id)
                })
            })
            .collect();
        json!({
            "devices": devices,
            "delivery": self.devices.delivery,
            "registration_open": !self.devices.enrolled
                || self.enrollment.is_some_and(|until| Instant::now() < until)
        })
    }

    /// Owner control over the same private, SSH-forwardable socket as initial enrollment.
    /// Device IDs are selectors, never credentials. Time limits always use the daemon's clock.
    fn manage_devices(
        &mut self,
        method: &str,
        params: &Value,
        pushes: &mut Vec<SignedHybridEnvelope>,
    ) -> Result<Value, String> {
        let id = params["id"].as_str().unwrap_or_default();
        if self
            .handoff
            .as_ref()
            .is_some_and(|h| Instant::now() >= h.deadline)
        {
            self.handoff = None;
        }
        match method {
            "devices.list" => return Ok(self.list_devices()),
            "devices.add" => {
                if self.devices.members.len() >= devices::MAX_DEVICES {
                    return Err("device limit reached".into());
                }
                let payload = self.pairing_payload()?;
                self.enrollment = Some(Instant::now() + devices::WINDOW);
                return Ok(
                    json!({"pair_uri":payload.to_uri(),"sas_code":payload.sas_code,"window_seconds":devices::WINDOW.as_secs()}),
                );
            }
            "devices.cancel" => {
                self.enrollment = None;
                return Ok(self.list_devices());
            }
            "devices.share" => {}
            "devices.handoff" | "devices.revoke" | "devices.resume" => {
                if !self.devices.members.contains_key(id) {
                    return Err("unknown device fingerprint".into());
                }
            }
            _ => return Err("unknown device operation".into()),
        }

        let mut candidate = self.devices.clone();
        if method == "devices.revoke" {
            candidate.members.remove(id);
            // Never silently redirect approvals to the remaining devices.
            if matches!(&candidate.delivery,Delivery::Only(active) if active==id)
                || candidate.members.is_empty()
            {
                candidate.delivery = Delivery::Paused;
            }
            self.commit_devices(candidate)?;
            self.enrollment = None;
            if self.handoff.as_ref().is_some_and(|h| h.recipient == id) {
                self.handoff = None;
            }
            return Ok(self.list_devices());
        }
        if method == "devices.resume" {
            let transfer = self
                .handoff
                .as_ref()
                .filter(|h| h.recipient == id && self.devices.selected(id))
                .ok_or("no current tmux handoff for that device")?;
            let session = transfer.session.clone();
            self.handoff = None;
            return Ok(json!({"tmux":session}));
        }

        let handoff = if method == "devices.handoff" {
            candidate.delivery = Delivery::Only(id.to_owned());
            match params.get("tmux") {
                None | Some(Value::Null) => None,
                Some(Value::String(name)) if devices::valid_session(name) => Some(Handoff {
                    recipient: id.to_owned(),
                    session: name.clone(),
                    deadline: Instant::now() + devices::WINDOW,
                }),
                _ => return Err("use a simple existing tmux session name".into()),
            }
        } else {
            candidate.delivery = Delivery::Shared;
            None
        };

        // Reissue unresolved requests without extending any approval deadline or changing
        // its ID. Do all fallible work before committing the new routing policy.
        let now = now_epoch_ms();
        let mut pending = Vec::new();
        for request in self.approvals.pending_requests(now) {
            let ttl = request.expires_at_epoch_ms.saturating_sub(now);
            if ttl != 0 {
                pending.extend(self.seal_for(&candidate, &request, now, ttl)?);
            }
        }
        self.commit_devices(candidate)?;
        self.handoff = handoff;
        *pushes = pending;
        Ok(self.list_devices())
    }

    fn seal_for(
        &mut self,
        devices: &Registry,
        payload: &impl Serialize,
        now: u64,
        ttl: u64,
    ) -> Result<Vec<SignedHybridEnvelope>, String> {
        let bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        self.outbound_seq = next_outbound_seq(self.outbound_seq, now);
        devices
            .recipients()
            .map(|recipient| {
                seal_signed_envelope(
                    &bytes,
                    recipient,
                    &self.host_keypair,
                    self.outbound_seq,
                    now,
                    ttl,
                    self.relay,
                )
            })
            .collect()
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

    /// One independently sealed copy for each selected device.
    pub fn seal_companion_event(
        &mut self,
        event: &CompanionEvent,
        now_epoch_ms: u64,
    ) -> Result<Vec<SignedHybridEnvelope>, String> {
        self.seal_for(
            &self.devices.clone(),
            event,
            now_epoch_ms,
            DEFAULT_APPROVAL_TTL_MS,
        )
    }

    /// Emits a new approval request, registers it in the single-use ledger, and seals an E2EE
    /// push envelope for each selected device.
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
    ) -> Result<(ApprovalRequestPayload, Vec<SignedHybridEnvelope>), String> {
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
        let envelopes = self.seal_for(
            &self.devices.clone(),
            &payload,
            now_epoch_ms,
            DEFAULT_APPROVAL_TTL_MS,
        )?;
        self.approvals.register_request(payload.clone())?;

        Ok((payload, envelopes))
    }

    /// Verifies and applies a phone-signed E2EE approval response envelope.
    pub fn handle_signed_approval_envelope(
        &mut self,
        envelope: &SignedHybridEnvelope,
        now_epoch_ms: u64,
    ) -> Result<ApprovalDecisionPayload, String> {
        if envelope.key_id != self.host_keypair.key_id
            || envelope.routing_token != self.host_keypair.routing_token
        {
            return Err("decision is addressed to a different host".into());
        }
        // Existing v2 envelopes identify the recipient, not the signer. Check only the
        // bounded roster. Each signature has its own durable sequence watermark.
        for (id, device) in &self.devices.members {
            let mut replay = ReplayAndExpiryGuard::with_watermark(
                &self.host_keypair.key_id,
                device.last_received,
            );
            let plaintext = match open_and_verify_envelope(
                envelope,
                &self.host_keypair,
                &device.bundle.ed25519_pk_b64,
                now_epoch_ms,
                &mut replay,
            ) {
                Err(kyrel_protocol::EnvelopeError::InvalidSignature) => continue,
                Err(error) => return Err(error.to_string()),
                Ok(data) => data,
            };
            let authorized = self.devices.selected(id);
            let mut candidate = self.devices.clone();
            candidate
                .members
                .get_mut(id)
                .expect("verified current member")
                .last_received = replay.last_seq(&self.host_keypair.key_id);
            self.commit_devices(candidate)?;
            if !authorized {
                return Err("approval was handed off to another device".into());
            }
            let decision: ApprovalDecisionPayload = serde_json::from_slice(&plaintext)
                .map_err(|_| "invalid signed approval decision payload")?;
            return self
                .approvals
                .apply_verified_decision(decision, now_epoch_ms);
        }
        Err("decision signature does not match a registered device".into())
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

    let mut pushes = Vec::new();
    {
        let mut guard = state.lock().await;

        let result = match req.method.as_str() {
            method if method.starts_with("devices.") => {
                match guard.manage_devices(method, &req.params, &mut pushes) {
                    Ok(data) => RpcResponse::ok(req.id.clone(), data),
                    Err(error) => RpcResponse::err(req.id.clone(), error),
                }
            }
            "daemon.info" => RpcResponse::ok(
                req.id.clone(),
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "host_label": guard.host_label,
                    "is_production_host": guard.is_production_host,
                    "relay": guard.relay.as_str(),
                    "relay_url": guard.relay_url,
                    "host_public_bundle": guard.host_keypair.public_bundle(),
                    "paired": !guard.devices.members.is_empty(),
                    "device_count":guard.devices.members.len(),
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
                    Ok((payload, envelopes)) => {
                        pushes = envelopes;
                        RpcResponse::ok(
                            req.id.clone(),
                            json!({
                                "request": payload,
                                "envelope": pushes.first(),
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
                            Ok((payload, envelopes)) => {
                                pushes = envelopes;
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({
                                        "event": event,
                                        "request": payload,
                                        "envelope": pushes.first(),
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
                            Ok(envelopes) => {
                                pushes = envelopes;
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({ "event": companion_event, "envelope": pushes.first() }),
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
                            Ok(envelopes) => {
                                pushes = envelopes;
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({ "event": companion_event, "envelope": pushes.first() }),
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
                            Ok(envelopes) => {
                                pushes = envelopes;
                                RpcResponse::ok(
                                    req.id.clone(),
                                    json!({ "event": companion_event, "envelope": pushes.first() }),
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
        };
        guard.queue_deliveries(state, pushes);
        result
    }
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
    state
        .lock()
        .await
        .manage_devices("devices.add", &json!({}), &mut vec![])
        .unwrap();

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
    assert_eq!(state.lock().await.devices.members.len(), 1);
    let loaded = load_pairing_state(&dir).unwrap().unwrap();
    assert_eq!(loaded.devices.recipients().next(), Some(&first));
    fs::remove_dir(blocker).unwrap();
    assert!(register(&second).await.ok);
    let loaded = load_pairing_state(&dir).unwrap().unwrap();
    assert_eq!(loaded.devices.members.len(), 2);
    assert!(loaded.devices.recipients().any(|d| d == &second));
    fs::remove_dir_all(dir).unwrap();
}
