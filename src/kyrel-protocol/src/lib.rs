//! Layer 1 Protocol-Native VT extensions & Layer 2 `kyreld` E2EE companion schemas.
//!
//! Supported Layer 1 sequences (zero host installation required):
//! - `OSC 7501`: Agent status (`idle`, `working`, `done`, `blocked`, `error`) + metadata
//! - `OSC 133`: Semantic shell prompt / command block boundaries (`A`, `B`, `C`, `D`)
//! - `DECSET 2026`: Synchronized output anti-flicker framing (`CSI ? 2026 h` / `l`)
//! - `OSC 7`: Working directory tracking (`file://host/path`) for live CWD-to-SFTP sync
//! - `OSC 52`: Clipboard synchronization with bounded payload & default-deny read enforcement
//! - `OSC 9` / `OSC 99` / `OSC 777`: Terminal notifications with sliding-window rate limiting
//! - Kitty keyboard protocol flags (`CSI > flags u`)
//! - Kitty graphics protocol (`APC G ... ST`) inline image transmission & placement
//!
//! Supported Layer 2 `kyreld` companion schemas:
//! - Hook adapters: `ClaudeCode`, `CodexCli`, `CopilotCli`, `OpenCode`
//! - Per-host hybrid E2EE envelope (`mlkem768x25519` + `chacha20-poly1305` + `ed25519`) for
//!   zero-knowledge push relays with rotating routing tokens, replay protection, and expiry

pub mod chat;
pub mod diff_plan;
pub mod e2ee;
pub mod kitty_graphics;
pub mod pairing;
pub mod trust;

pub use chat::{ChatMessage, ChatRole, ChatSession, ChatTranscript};
pub use diff_plan::{
    DiffFile, DiffHunk, DiffLine, DiffLineKind, MarkdownPlanDocument, PlanSection,
    UnifiedDiffDocument, parse_markdown_plan, parse_unified_diff,
};
pub use e2ee::{
    ApprovalDecisionPayload, ApprovalRequestPayload, DEFAULT_APPROVAL_TTL_MS, EnvelopeError,
    HybridKeypairBundle, HybridPublicBundle, ReplayAndExpiryGuard, SignedDecisionKind,
    SignedHybridEnvelope, SingleUseApprovalLedger, open_and_verify_envelope, seal_signed_envelope,
};
pub use kitty_graphics::{
    InlineImagePlacement, KittyGraphicsAction, KittyGraphicsCommand, KittyGraphicsFormat,
    KittyGraphicsStore, MAX_KITTY_GRAPHICS_IMAGE_BYTES, MAX_KITTY_GRAPHICS_IMAGES,
    parse_kitty_graphics_apc,
};
pub use pairing::{
    NOTIFICATION_CATEGORY_APPROVAL_ACTIONABLE, NOTIFICATION_CATEGORY_APPROVAL_UNLOCK_REQUIRED,
    NOTIFICATION_CATEGORY_INFO_ONLY, PairingUriPayload, VerifiedPushNotification,
    derive_pairing_sas, verify_and_decrypt_push,
};
pub use trust::{
    HostTrustGate, HostTrustPolicy, NotificationDecision, Osc52Decision, TrustedOsc7Cwd,
    TrustedOsc7501Status, TrustedTerminalNotification, hides_content, sanitize_untrusted_text,
};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Maximum OSC 52 base64 payload accepted by default (128 KiB) to prevent memory abuse.
pub const MAX_OSC52_PAYLOAD_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Idle,
    Working,
    Done,
    Blocked,
    Error,
}

impl AgentState {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "idle" => Some(Self::Idle),
            "working" | "running" => Some(Self::Working),
            "done" | "complete" | "completed" => Some(Self::Done),
            "blocked" | "waiting" | "approval" | "needs_input" => Some(Self::Blocked),
            "error" | "failed" => Some(Self::Error),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Working => "working",
            Self::Done => "done",
            Self::Blocked => "blocked",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for AgentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed `OSC 7501` agent status notification.
///
/// Format: `7501;state=working;agent=claude-code;task=refactor-crypto;progress=40`
/// or shorthand `7501;working`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Osc7501Status {
    pub state: AgentState,
    pub agent: Option<String>,
    pub task: Option<String>,
    pub detail: Option<String>,
    pub progress_percent: Option<u8>,
    pub extra: BTreeMap<String, String>,
}

/// Parses an `OSC 7501` payload (with or without leading `7501;`).
pub fn parse_osc7501(payload: &str) -> Option<Osc7501Status> {
    let body = payload.strip_prefix("7501;").unwrap_or(payload).trim();
    if body.is_empty() {
        return None;
    }

    let mut state = None;
    let mut agent = None;
    let mut task = None;
    let mut detail = None;
    let mut progress_percent = None;
    let mut extra = BTreeMap::new();

    for (idx, part) in body.split(';').enumerate() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "state" | "status" => state = AgentState::parse(val),
                "agent" => agent = Some(val.to_string()),
                "task" | "title" => task = Some(val.to_string()),
                "detail" | "message" => detail = Some(val.to_string()),
                "progress" => {
                    if let Ok(p) = val.parse::<u8>() {
                        progress_percent = Some(p.min(100));
                    }
                }
                _ => {
                    extra.insert(key, val.to_string());
                }
            }
        } else if idx == 0 {
            state = AgentState::parse(part);
        }
    }

    Some(Osc7501Status {
        state: state?,
        agent,
        task,
        detail,
        progress_percent,
        extra,
    })
}

/// `OSC 133` FinalTerm semantic shell integration marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Osc133Marker {
    PromptStart,
    CommandStart,
    CommandExecuted,
    CommandFinished { exit_code: Option<i32> },
}

pub fn parse_osc133(payload: &str) -> Option<Osc133Marker> {
    let body = payload.strip_prefix("133;").unwrap_or(payload).trim();
    let mut parts = body.split(';');
    let code = parts.next()?.trim();
    match code {
        "A" => Some(Osc133Marker::PromptStart),
        "B" => Some(Osc133Marker::CommandStart),
        "C" => Some(Osc133Marker::CommandExecuted),
        "D" => {
            let exit_code = parts.next().and_then(|s| s.trim().parse::<i32>().ok());
            Some(Osc133Marker::CommandFinished { exit_code })
        }
        _ => None,
    }
}

/// Represents a collapsible semantic command block built from `OSC 133` boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticCommandBlock {
    pub block_id: u64,
    pub prompt_row: u64,
    pub command_row: Option<u64>,
    pub output_start_row: Option<u64>,
    pub end_row: Option<u64>,
    pub exit_code: Option<i32>,
    pub collapsed: bool,
}

#[derive(Debug, Default)]
pub struct SemanticBlockTracker {
    next_id: u64,
    active: Option<SemanticCommandBlock>,
    completed: Vec<SemanticCommandBlock>,
}

impl SemanticBlockTracker {
    pub fn on_marker(&mut self, marker: Osc133Marker, row: u64) {
        match marker {
            Osc133Marker::PromptStart => {
                if let Some(mut prev) = self.active.take() {
                    prev.end_row.get_or_insert(row.saturating_sub(1));
                    self.completed.push(prev);
                }
                self.next_id += 1;
                self.active = Some(SemanticCommandBlock {
                    block_id: self.next_id,
                    prompt_row: row,
                    command_row: None,
                    output_start_row: None,
                    end_row: None,
                    exit_code: None,
                    collapsed: false,
                });
            }
            Osc133Marker::CommandStart => {
                if let Some(active) = self.active.as_mut() {
                    active.command_row = Some(row);
                }
            }
            Osc133Marker::CommandExecuted => {
                if let Some(active) = self.active.as_mut() {
                    active.output_start_row = Some(row);
                }
            }
            Osc133Marker::CommandFinished { exit_code } => {
                if let Some(mut active) = self.active.take() {
                    active.end_row = Some(row);
                    active.exit_code = exit_code;
                    self.completed.push(active);
                }
            }
        }
    }

    pub fn active(&self) -> Option<&SemanticCommandBlock> {
        self.active.as_ref()
    }

    pub fn completed(&self) -> &[SemanticCommandBlock] {
        &self.completed
    }

    pub fn toggle_collapsed(&mut self, block_id: u64) -> bool {
        if let Some(blk) = self.completed.iter_mut().find(|b| b.block_id == block_id) {
            blk.collapsed = !blk.collapsed;
            return true;
        }
        if let Some(blk) = self.active.as_mut().filter(|b| b.block_id == block_id) {
            blk.collapsed = !blk.collapsed;
            return true;
        }
        false
    }
}

/// `DECSET 2026` synchronized output frame batching state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncOutputState {
    pub active: bool,
}

impl SyncOutputState {
    /// Inspects a CSI sequence string (e.g. `?2026h` or `?2026l`) and updates state.
    pub fn handle_csi(&mut self, seq: &str) -> bool {
        match seq {
            "?2026h" => {
                self.active = true;
                true
            }
            "?2026l" => {
                self.active = false;
                true
            }
            _ => false,
        }
    }
}

/// Parsed `OSC 7` working directory URI for CWD-to-SFTP synchronization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Osc7Cwd {
    pub host: String,
    pub path: String,
}

pub fn parse_osc7(payload: &str) -> Option<Osc7Cwd> {
    let body = payload.strip_prefix("7;").unwrap_or(payload).trim();
    let rest = body.strip_prefix("file://")?;
    let slash_idx = rest.find('/')?;
    let host = rest[..slash_idx].to_string();
    let raw_path = &rest[slash_idx..];
    Some(Osc7Cwd {
        host,
        path: percent_decode(raw_path),
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parsed `OSC 52` clipboard request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Osc52Clipboard {
    pub selection: String,
    pub is_query: bool,
    pub base64_data: Option<String>,
}

pub fn parse_osc52(payload: &str) -> Option<Osc52Clipboard> {
    let body = payload.strip_prefix("52;").unwrap_or(payload);
    let (sel, data) = body.split_once(';')?;
    if data == "?" {
        return Some(Osc52Clipboard {
            selection: sel.to_string(),
            is_query: true,
            base64_data: None,
        });
    }
    if data.len() > MAX_OSC52_PAYLOAD_BYTES {
        return None;
    }
    Some(Osc52Clipboard {
        selection: sel.to_string(),
        is_query: false,
        base64_data: Some(data.to_string()),
    })
}

/// Parsed terminal notification (`OSC 9`, `OSC 99`, or `OSC 777`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalNotification {
    pub title: Option<String>,
    pub body: String,
}

pub fn parse_osc_notification(osc_code: u16, payload: &str) -> Option<TerminalNotification> {
    match osc_code {
        9 => {
            let body = payload.strip_prefix("9;").unwrap_or(payload).trim();
            if body.is_empty() {
                return None;
            }
            Some(TerminalNotification {
                title: None,
                body: body.to_string(),
            })
        }
        99 => {
            let body = payload.strip_prefix("99;").unwrap_or(payload);
            let (_, text) = body.split_once(';').unwrap_or(("", body));
            let text = text.trim();
            if text.is_empty() {
                return None;
            }
            Some(TerminalNotification {
                title: None,
                body: text.to_string(),
            })
        }
        777 => {
            let body = payload.strip_prefix("777;").unwrap_or(payload);
            let rest = body.strip_prefix("notify;")?;
            let (title, msg) = rest.split_once(';')?;
            Some(TerminalNotification {
                title: Some(title.trim().to_string()),
                body: msg.trim().to_string(),
            })
        }
        _ => None,
    }
}

/// Kitty keyboard progressive enhancement flags (`CSI > flags u`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KittyKeyboardFlags(pub u8);

impl KittyKeyboardFlags {
    pub const DISAMBIGUATE_ESCAPE_CODES: u8 = 1 << 0;
    pub const REPORT_EVENT_TYPES: u8 = 1 << 1;
    pub const REPORT_ALTERNATE_KEYS: u8 = 1 << 2;
    pub const REPORT_ALL_KEYS_AS_ESCAPES: u8 = 1 << 3;
    pub const REPORT_ASSOCIATED_TEXT: u8 = 1 << 4;

    pub fn format_push_sequence(self) -> String {
        format!("\x1b[>{}u", self.0)
    }
}

// ---------------------------------------------------------------------------
// Layer 2: Opt-in Open-Source E2EE Host Companion (`kyreld`) Protocol Schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentProvider {
    ClaudeCode,
    CodexCli,
    CopilotCli,
    OpenCode,
    Custom(String),
}

impl AgentProvider {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude_code" => Self::ClaudeCode,
            "codex" | "codex-cli" | "codex_cli" => Self::CodexCli,
            "copilot" | "copilot-cli" | "copilot_cli" => Self::CopilotCli,
            "opencode" | "open-code" | "open_code" => Self::OpenCode,
            other => Self::Custom(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::CodexCli => "codex-cli",
            Self::CopilotCli => "copilot-cli",
            Self::OpenCode => "opencode",
            Self::Custom(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushRelayKind {
    UnifiedPush,
    Ntfy,
    Apns,
    Fcm,
}

impl PushRelayKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "unifiedpush" => Ok(Self::UnifiedPush),
            "ntfy" => Ok(Self::Ntfy),
            "apns" => Ok(Self::Apns),
            "fcm" => Ok(Self::Fcm),
            other => Err(format!(
                "unsupported relay '{other}' (expected unifiedpush|ntfy|apns|fcm)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UnifiedPush => "unifiedpush",
            Self::Ntfy => "ntfy",
            Self::Apns => "apns",
            Self::Fcm => "fcm",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalAction {
    Approve,
    Deny,
    ApproveOnce,
    RejectWithComment(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompanionEvent {
    ApprovalRequested {
        request_id: String,
        provider: AgentProvider,
        summary: String,
        command_preview: Option<String>,
    },
    DiffAvailable {
        session_id: String,
        provider: AgentProvider,
        files_changed: u32,
        ref_id: String,
    },
    PlanUpdated {
        session_id: String,
        provider: AgentProvider,
        title: String,
        markdown_ref_id: String,
    },
    AgentStatusChanged {
        session_id: String,
        provider: AgentProvider,
        state: AgentState,
        detail: Option<String>,
    },
}

/// Zero-knowledge hybrid E2EE envelope sent from `kyreld` through a push relay.
///
/// The relay sees only `version`, `host_id`, `key_id`, `relay_kind`, and opaque ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridE2eeEnvelope {
    pub version: u8,
    pub host_id: String,
    pub key_id: String,
    pub kem_algorithm: String,
    pub aead_algorithm: String,
    pub kem_ciphertext_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub relay_kind: PushRelayKind,
}

impl HybridE2eeEnvelope {
    pub const PROTOCOL_VERSION: u8 = 1;
    pub const DEFAULT_KEM: &'static str = "mlkem768x25519";
    pub const DEFAULT_AEAD: &'static str = "chacha20-poly1305";

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != Self::PROTOCOL_VERSION {
            return Err("unsupported envelope protocol version");
        }
        if self.host_id.trim().is_empty() || self.key_id.trim().is_empty() {
            return Err("host_id and key_id must be non-empty");
        }
        if self.kem_algorithm != Self::DEFAULT_KEM {
            return Err("kem_algorithm must be mlkem768x25519");
        }
        if self.aead_algorithm != Self::DEFAULT_AEAD {
            return Err("aead_algorithm must be chacha20-poly1305");
        }
        if self.kem_ciphertext_b64.is_empty()
            || self.nonce_b64.is_empty()
            || self.ciphertext_b64.is_empty()
        {
            return Err("ciphertext fields must be non-empty");
        }
        Ok(())
    }

    /// Deterministic compact JSON serialization with zero external dependencies.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"v\":{},\"host_id\":\"{}\",\"key_id\":\"{}\",\"kem\":\"{}\",",
                "\"aead\":\"{}\",\"kem_ct\":\"{}\",\"nonce\":\"{}\",\"ct\":\"{}\",\"relay\":\"{}\"}}"
            ),
            self.version,
            escape_json(&self.host_id),
            escape_json(&self.key_id),
            escape_json(&self.kem_algorithm),
            escape_json(&self.aead_algorithm),
            escape_json(&self.kem_ciphertext_b64),
            escape_json(&self.nonce_b64),
            escape_json(&self.ciphertext_b64),
            self.relay_kind.as_str(),
        )
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_osc7501_agent_status_full_and_shorthand() {
        let full = parse_osc7501(
            "7501;state=working;agent=claude-code;task=implement-pqc;progress=65;detail=Running cargo test",
        )
        .expect("should parse full OSC 7501");
        assert_eq!(full.state, AgentState::Working);
        assert_eq!(full.agent.as_deref(), Some("claude-code"));
        assert_eq!(full.task.as_deref(), Some("implement-pqc"));
        assert_eq!(full.progress_percent, Some(65));
        assert_eq!(full.detail.as_deref(), Some("Running cargo test"));

        let short = parse_osc7501("blocked").expect("should parse shorthand");
        assert_eq!(short.state, AgentState::Blocked);
    }

    #[test]
    fn tracks_osc133_semantic_command_blocks() {
        let mut tracker = SemanticBlockTracker::default();
        tracker.on_marker(parse_osc133("133;A").unwrap(), 10);
        tracker.on_marker(parse_osc133("133;B").unwrap(), 10);
        tracker.on_marker(parse_osc133("133;C").unwrap(), 11);
        tracker.on_marker(parse_osc133("133;D;0").unwrap(), 24);

        assert!(tracker.active().is_none());
        assert_eq!(tracker.completed().len(), 1);
        let blk = &tracker.completed()[0];
        assert_eq!(blk.prompt_row, 10);
        assert_eq!(blk.output_start_row, Some(11));
        assert_eq!(blk.end_row, Some(24));
        assert_eq!(blk.exit_code, Some(0));
    }

    #[test]
    fn tracks_decset_2026_and_osc7_and_osc52() {
        let mut sync = SyncOutputState::default();
        assert!(sync.handle_csi("?2026h"));
        assert!(sync.active);
        assert!(sync.handle_csi("?2026l"));
        assert!(!sync.active);

        let cwd = parse_osc7("7;file://devbox.local/home/derek/My%20Projects/kyrel").unwrap();
        assert_eq!(cwd.host, "devbox.local");
        assert_eq!(cwd.path, "/home/derek/My Projects/kyrel");

        let clip = parse_osc52("52;c;aGVsbG8=").unwrap();
        assert_eq!(clip.selection, "c");
        assert!(!clip.is_query);
        assert_eq!(clip.base64_data.as_deref(), Some("aGVsbG8="));

        // Oversized OSC 52 payload is rejected
        let oversized = format!("52;c;{}", "A".repeat(MAX_OSC52_PAYLOAD_BYTES + 1));
        assert!(parse_osc52(&oversized).is_none());
    }

    #[test]
    fn validates_and_serializes_kyreld_hybrid_e2ee_envelope() {
        let env = HybridE2eeEnvelope {
            version: HybridE2eeEnvelope::PROTOCOL_VERSION,
            host_id: "build-01.internal".to_string(),
            key_id: "kyrel-k1".to_string(),
            kem_algorithm: HybridE2eeEnvelope::DEFAULT_KEM.to_string(),
            aead_algorithm: HybridE2eeEnvelope::DEFAULT_AEAD.to_string(),
            kem_ciphertext_b64: "bWxrZW0tY3Q=".to_string(),
            nonce_b64: "bm9uY2UxMjM0NTY=".to_string(),
            ciphertext_b64: "ZW5jcnlwdGVkLXBheWxvYWQ=".to_string(),
            relay_kind: PushRelayKind::UnifiedPush,
        };
        assert!(env.validate().is_ok());
        let json = env.to_json();
        assert!(json.contains("\"kem\":\"mlkem768x25519\""));
        assert!(json.contains("\"relay\":\"unifiedpush\""));
    }
}
