//! Canonical `kyrel://pair?...` URI codec, deterministic 6-digit SAS verification,
//! and unified push-envelope verification for iOS Notification Service Extension & Android
//! UnifiedPush/FCM receivers.

use crate::e2ee::{
    ApprovalRequestPayload, EnvelopeError, HybridKeypairBundle, HybridPublicBundle,
    ReplayAndExpiryGuard, SignedHybridEnvelope, open_and_verify_envelope,
};
use crate::trust::{hides_content, sanitize_untrusted_text};
use crate::{CompanionEvent, PushRelayKind};
use aws_lc_rs::digest::{SHA256, digest};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};

/// Canonical `kyrel://pair` payload exchanged via terminal QR code or URI paste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingUriPayload {
    pub version: u8,
    pub host_label: String,
    pub key_id: String,
    /// Host Ed25519 sender verification public key (32 bytes, standard Base64).
    pub ed25519_pk_b64: String,
    /// Host X25519 hybrid recipient/sender public key (32 bytes, standard Base64).
    pub x25519_pk_b64: String,
    /// Host ML-KEM-768 encapsulation key (1184 bytes, standard Base64).
    pub mlkem768_ek_b64: String,
    /// Opaque rotating relay token (`rt_...`) — never exposes hostname to push relays.
    pub routing_token: String,
    /// Relay transport kind (`unifiedpush` | `ntfy` | `apns` | `fcm`).
    pub relay_kind: String,
    /// Relay endpoint URL (empty if only SSH-tunneled companion is configured).
    pub relay_url: String,
    /// Deterministic 6-digit Short Authentication String formatted as `XXX-XXX`.
    pub sas_code: String,
}

impl PairingUriPayload {
    pub const VERSION: u8 = 2;
    const ED25519_PK_LEN: usize = 32;
    const X25519_PK_LEN: usize = 32;
    const MLKEM768_EK_LEN: usize = 1184;

    /// Builds a canonical pairing payload from a host [`HybridPublicBundle`].
    pub fn from_host_bundle(
        host_label: impl Into<String>,
        host_public: &HybridPublicBundle,
        relay: PushRelayKind,
        relay_url: impl Into<String>,
    ) -> Result<Self, String> {
        let host_label = sanitize_untrusted_text(&host_label.into(), 96);
        if host_label.is_empty() {
            return Err("host_label must be non-empty".to_string());
        }
        let relay_url = relay_url.into().trim().to_string();
        validate_optional_relay_url(&relay_url)?;
        validate_key_material(
            &host_public.key_id,
            &host_public.ed25519_pk_b64,
            &host_public.x25519_pk_b64,
            &host_public.mlkem768_ek_b64,
            &host_public.routing_token,
        )?;
        let sas_code = derive_pairing_sas(
            &host_public.key_id,
            &host_public.ed25519_pk_b64,
            &host_public.x25519_pk_b64,
            &host_public.mlkem768_ek_b64,
            &host_public.routing_token,
        );
        Ok(Self {
            version: Self::VERSION,
            host_label,
            key_id: host_public.key_id.clone(),
            ed25519_pk_b64: host_public.ed25519_pk_b64.clone(),
            x25519_pk_b64: host_public.x25519_pk_b64.clone(),
            mlkem768_ek_b64: host_public.mlkem768_ek_b64.clone(),
            routing_token: host_public.routing_token.clone(),
            relay_kind: relay.as_str().to_string(),
            relay_url,
            sas_code,
        })
    }

    /// Converts the parsed pairing payload into the host's [`HybridPublicBundle`].
    pub fn host_public_bundle(&self) -> HybridPublicBundle {
        HybridPublicBundle {
            key_id: self.key_id.clone(),
            routing_token: self.routing_token.clone(),
            mlkem768_ek_b64: self.mlkem768_ek_b64.clone(),
            x25519_pk_b64: self.x25519_pk_b64.clone(),
            ed25519_pk_b64: self.ed25519_pk_b64.clone(),
        }
    }

    /// Encodes as canonical `kyrel://pair?...` URI.
    pub fn to_uri(&self) -> String {
        let mut pairs = vec![
            ("v", self.version.to_string()),
            ("host", self.host_label.clone()),
            ("key_id", self.key_id.clone()),
            ("ed25519", self.ed25519_pk_b64.clone()),
            ("x25519", self.x25519_pk_b64.clone()),
            ("mlkem768", self.mlkem768_ek_b64.clone()),
            ("token", self.routing_token.clone()),
            ("relay", self.relay_kind.clone()),
        ];
        if !self.relay_url.is_empty() {
            pairs.push(("relay_url", self.relay_url.clone()));
        }
        pairs.push(("sas", self.sas_code.clone()));

        let query = pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode(&v)))
            .collect::<Vec<_>>()
            .join("&");
        format!("kyrel://pair?{query}")
    }

    /// Parses and cryptographically validates a `kyrel://pair?...` URI.
    pub fn parse_uri(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("kyrel://pair?")
            .ok_or_else(|| "URI must start with 'kyrel://pair?'".to_string())?;

        let mut version: Option<u8> = None;
        let mut host_label: Option<String> = None;
        let mut key_id: Option<String> = None;
        let mut ed25519_pk_b64: Option<String> = None;
        let mut x25519_pk_b64: Option<String> = None;
        let mut mlkem768_ek_b64: Option<String> = None;
        let mut routing_token: Option<String> = None;
        let mut relay_kind: Option<String> = None;
        let mut relay_url = String::new();
        let mut provided_sas: Option<String> = None;

        for part in rest.split('&') {
            if part.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = part
                .split_once('=')
                .ok_or_else(|| format!("malformed query segment '{part}'"))?;
            let val = percent_decode_query(raw_v)?;
            match raw_k {
                "v" => {
                    version = Some(
                        val.parse::<u8>()
                            .map_err(|_| format!("invalid pairing URI version '{val}'"))?,
                    );
                }
                "host" => host_label = Some(sanitize_untrusted_text(&val, 96)),
                "key_id" => key_id = Some(val),
                "ed25519" => ed25519_pk_b64 = Some(val),
                "x25519" => x25519_pk_b64 = Some(val),
                "mlkem768" => mlkem768_ek_b64 = Some(val),
                "token" => routing_token = Some(val),
                "relay" => relay_kind = Some(val.to_ascii_lowercase()),
                "relay_url" => relay_url = val.trim().to_string(),
                "sas" => provided_sas = Some(val),
                _ => {}
            }
        }

        let version = version.unwrap_or(Self::VERSION);
        if version != Self::VERSION {
            return Err(format!("unsupported pairing URI version {version}"));
        }

        let host_label = host_label
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required 'host' parameter".to_string())?;
        let key_id = key_id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "missing required 'key_id' parameter".to_string())?;
        let ed25519_pk_b64 =
            ed25519_pk_b64.ok_or_else(|| "missing required 'ed25519' parameter".to_string())?;
        let x25519_pk_b64 =
            x25519_pk_b64.ok_or_else(|| "missing required 'x25519' parameter".to_string())?;
        let mlkem768_ek_b64 =
            mlkem768_ek_b64.ok_or_else(|| "missing required 'mlkem768' parameter".to_string())?;
        let routing_token =
            routing_token.ok_or_else(|| "missing required 'token' parameter".to_string())?;
        let relay_kind_raw =
            relay_kind.ok_or_else(|| "missing required 'relay' parameter".to_string())?;
        let relay = PushRelayKind::parse(&relay_kind_raw)?;

        validate_optional_relay_url(&relay_url)?;
        validate_key_material(
            &key_id,
            &ed25519_pk_b64,
            &x25519_pk_b64,
            &mlkem768_ek_b64,
            &routing_token,
        )?;

        let expected_sas = derive_pairing_sas(
            &key_id,
            &ed25519_pk_b64,
            &x25519_pk_b64,
            &mlkem768_ek_b64,
            &routing_token,
        );
        if let Some(raw_sas) = provided_sas {
            let normalized = normalize_sas(&raw_sas)
                .ok_or_else(|| format!("invalid 6-digit SAS code '{raw_sas}'"))?;
            if normalized != expected_sas {
                return Err(format!(
                    "pairing SAS verification mismatch: URI says {normalized}, derived {expected_sas}"
                ));
            }
        }

        Ok(Self {
            version,
            host_label,
            key_id,
            ed25519_pk_b64,
            x25519_pk_b64,
            mlkem768_ek_b64,
            routing_token,
            relay_kind: relay.as_str().to_string(),
            relay_url,
            sas_code: expected_sas,
        })
    }
}

/// Derives a deterministic 6-digit Short Authentication String (`XXX-XXX`) bound to the host's
/// pairing key material and opaque relay routing token.
pub fn derive_pairing_sas(
    key_id: &str,
    ed25519_pk_b64: &str,
    x25519_pk_b64: &str,
    mlkem768_ek_b64: &str,
    routing_token: &str,
) -> String {
    let material = format!(
        "kyrel-pair-sas-v2|{key_id}|{ed25519_pk_b64}|{x25519_pk_b64}|{mlkem768_ek_b64}|{routing_token}"
    );
    let hash = digest(&SHA256, material.as_bytes());
    let b = hash.as_ref();
    let num = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

fn normalize_sas(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 6 {
        return None;
    }
    Some(format!("{}-{}", &digits[0..3], &digits[3..6]))
}

fn validate_optional_relay_url(relay_url: &str) -> Result<(), String> {
    if relay_url.is_empty() {
        return Ok(());
    }
    if !(relay_url.starts_with("https://") || relay_url.starts_with("http://")) {
        return Err("relay_url must use https:// or http:// scheme".to_string());
    }
    if relay_url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("relay_url must not contain whitespace or control characters".to_string());
    }
    Ok(())
}

fn validate_key_material(
    key_id: &str,
    ed25519_pk_b64: &str,
    x25519_pk_b64: &str,
    mlkem768_ek_b64: &str,
    routing_token: &str,
) -> Result<(), String> {
    if key_id.trim().is_empty() || key_id.len() > 128 {
        return Err("key_id must be 1..=128 characters".to_string());
    }
    if !routing_token.starts_with("rt_") || routing_token.len() < 12 {
        return Err("routing_token must be an opaque 'rt_...' token".to_string());
    }
    let ed_raw = Base64::decode_vec(ed25519_pk_b64)
        .map_err(|_| "invalid ed25519 public key base64".to_string())?;
    if ed_raw.len() != PairingUriPayload::ED25519_PK_LEN {
        return Err(format!(
            "ed25519 public key must be {} bytes, got {}",
            PairingUriPayload::ED25519_PK_LEN,
            ed_raw.len()
        ));
    }
    let x_raw = Base64::decode_vec(x25519_pk_b64)
        .map_err(|_| "invalid x25519 public key base64".to_string())?;
    if x_raw.len() != PairingUriPayload::X25519_PK_LEN {
        return Err(format!(
            "x25519 public key must be {} bytes, got {}",
            PairingUriPayload::X25519_PK_LEN,
            x_raw.len()
        ));
    }
    let kem_raw = Base64::decode_vec(mlkem768_ek_b64)
        .map_err(|_| "invalid mlkem768 encapsulation key base64".to_string())?;
    if kem_raw.len() != PairingUriPayload::MLKEM768_EK_LEN {
        return Err(format!(
            "mlkem768 encapsulation key must be {} bytes, got {}",
            PairingUriPayload::MLKEM768_EK_LEN,
            kem_raw.len()
        ));
    }
    Ok(())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn percent_decode_query(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated percent-escape in pairing URI".to_string());
                }
                let hi = hex_nibble(bytes[i + 1])
                    .ok_or_else(|| "invalid hex in percent-escape".to_string())?;
                let lo = hex_nibble(bytes[i + 2])
                    .ok_or_else(|| "invalid hex in percent-escape".to_string())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "pairing URI query value is not valid UTF-8".to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Unified Push Verification & Lock-Screen Policy Enforcement (iOS NSE & Android)
// ---------------------------------------------------------------------------

/// A watch or a lock screen can show this much of a command in full.
const MAX_QUICK_APPROVAL_CHARS: usize = 160;

/// Notification category identifier for low-risk non-production approvals eligible for quick actions.
pub const NOTIFICATION_CATEGORY_APPROVAL_ACTIONABLE: &str = "KYREL_APPROVAL_ACTIONABLE";
/// Notification category identifier for Production or Destructive/Critical requests where lock-screen
/// Approve/Deny buttons MUST be stripped and device unlock + in-app biometric/hold gate is required.
pub const NOTIFICATION_CATEGORY_APPROVAL_UNLOCK_REQUIRED: &str = "KYREL_APPROVAL_UNLOCK_REQUIRED";
/// Strictly read-only informational category (zero Approve/Deny actions).
pub const NOTIFICATION_CATEGORY_INFO_ONLY: &str = "KYREL_INFO_ONLY";

/// Longest command a phone will offer for approval. Longer requests must be answered on the host.
pub const MAX_COMMAND_PREVIEW_BYTES: usize = 8 * 1024;

/// Verified, decrypted push notification content ready for native iOS/Android presentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPushNotification {
    pub key_id: String,
    pub seq: u64,
    pub new_last_seen_seq: u64,
    pub expires_at_epoch_ms: u64,
    pub title: String,
    pub body: String,
    pub notification_category: String,
    pub lock_screen_approvable: bool,
    pub requires_in_app_biometric: bool,
    /// The text a notification must show to offer Approve and Deny buttons. `None` when the
    /// request has to be reviewed in the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_approval_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_request: Option<ApprovalRequestPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub companion_event: Option<CompanionEvent>,
    pub plaintext_utf8: String,
}

/// Verifies Ed25519 sender signature, monotonic sequence replay (`last_seen_seq`), expiry, and
/// hybrid `ML-KEM-768` + `X25519` + `ChaCha20-Poly1305` decryption, then enforces the non-negotiable
/// Production / Destructive (`risk_level >= 2`) lock-screen approval block.
pub fn verify_and_decrypt_push(
    envelope: &SignedHybridEnvelope,
    recipient_keypair: &HybridKeypairBundle,
    trusted_sender_ed25519_pk_b64: &str,
    last_seen_seq: u64,
    now_epoch_ms: u64,
) -> Result<VerifiedPushNotification, EnvelopeError> {
    let mut guard = ReplayAndExpiryGuard::with_watermark(&envelope.key_id, last_seen_seq);
    let plaintext = open_and_verify_envelope(
        envelope,
        recipient_keypair,
        trusted_sender_ed25519_pk_b64,
        now_epoch_ms,
        &mut guard,
    )?;
    let new_last_seen_seq = guard.last_seq(&envelope.key_id);
    let plaintext_utf8 = String::from_utf8(plaintext.clone())
        .map_err(|_| EnvelopeError::InvalidFormat("decrypted payload is not UTF-8".to_string()))?;

    if let Ok(mut approval) = serde_json::from_slice::<ApprovalRequestPayload>(&plaintext) {
        if approval.is_expired(now_epoch_ms) {
            return Err(EnvelopeError::Expired {
                expires_at_epoch_ms: approval.expires_at_epoch_ms,
                now_epoch_ms,
            });
        }
        approval.host_label = sanitize_untrusted_text(&approval.host_label, 96);
        approval.provider = sanitize_untrusted_text(&approval.provider, 48);
        approval.summary = sanitize_untrusted_text(&approval.summary, 240);
        // The person approves exactly what they see, so never shorten or clean up the command.
        let preview = approval.command_preview.as_deref().unwrap_or_default();
        if preview.len() > MAX_COMMAND_PREVIEW_BYTES || preview.chars().any(hides_content) {
            return Err(EnvelopeError::InvalidFormat(
                "command cannot be shown in full on this device".to_string(),
            ));
        }

        let lock_screen_approvable = approval.lock_screen_approvable();
        let requires_in_app_biometric = !lock_screen_approvable;
        let category = if lock_screen_approvable {
            NOTIFICATION_CATEGORY_APPROVAL_ACTIONABLE
        } else {
            NOTIFICATION_CATEGORY_APPROVAL_UNLOCK_REQUIRED
        };

        let prefix = if approval.is_production_host {
            "[PROD] "
        } else if approval.risk_level >= 2 {
            "[HIGH RISK] "
        } else {
            ""
        };
        let title = format!(
            "{prefix}[{}] {} — Approval Requested",
            approval.host_label, approval.provider
        );
        let body = if requires_in_app_biometric {
            format!("{} (Unlock Kyrel to verify & approve)", approval.summary)
        } else {
            approval.summary.clone()
        };

        let short = !preview.trim().is_empty()
            && preview.chars().count() <= MAX_QUICK_APPROVAL_CHARS
            && !preview.contains('\n');
        let quick_approval_body =
            (lock_screen_approvable && short).then(|| format!("{}\n{preview}", approval.summary));

        return Ok(VerifiedPushNotification {
            quick_approval_body,
            key_id: envelope.key_id.clone(),
            seq: envelope.seq,
            new_last_seen_seq,
            expires_at_epoch_ms: approval
                .expires_at_epoch_ms
                .min(envelope.expires_at_epoch_ms),
            title,
            body,
            notification_category: category.to_string(),
            lock_screen_approvable,
            requires_in_app_biometric,
            approval_request: Some(approval),
            companion_event: None,
            plaintext_utf8,
        });
    }

    if let Ok(event) = serde_json::from_slice::<CompanionEvent>(&plaintext) {
        let (title, body) = match &event {
            CompanionEvent::ApprovalRequested {
                provider, summary, ..
            } => (
                format!("[kyreld] {} — Approval Requested", provider.as_str()),
                format!(
                    "{} (Unlock Kyrel to review)",
                    sanitize_untrusted_text(summary, 240)
                ),
            ),
            CompanionEvent::DiffAvailable {
                provider,
                files_changed,
                ref_id,
                ..
            } => (
                format!("[kyreld] {} — Diff Ready", provider.as_str()),
                format!(
                    "{files_changed} file(s) updated ({})",
                    sanitize_untrusted_text(ref_id, 64)
                ),
            ),
            CompanionEvent::PlanUpdated {
                provider, title, ..
            } => (
                format!("[kyreld] {} — Plan Updated", provider.as_str()),
                sanitize_untrusted_text(title, 200),
            ),
            CompanionEvent::AgentStatusChanged {
                provider,
                state,
                detail,
                ..
            } => (
                format!("[kyreld] {} — {}", provider.as_str(), state.as_str()),
                detail
                    .as_deref()
                    .map(|d| sanitize_untrusted_text(d, 200))
                    .unwrap_or_else(|| format!("Agent state changed to {}", state.as_str())),
            ),
        };

        return Ok(VerifiedPushNotification {
            key_id: envelope.key_id.clone(),
            seq: envelope.seq,
            new_last_seen_seq,
            expires_at_epoch_ms: envelope.expires_at_epoch_ms,
            title,
            body,
            notification_category: NOTIFICATION_CATEGORY_INFO_ONLY.to_string(),
            lock_screen_approvable: false,
            quick_approval_body: None,
            requires_in_app_biometric: false,
            approval_request: None,
            companion_event: Some(event),
            plaintext_utf8,
        });
    }

    Ok(VerifiedPushNotification {
        key_id: envelope.key_id.clone(),
        seq: envelope.seq,
        new_last_seen_seq,
        expires_at_epoch_ms: envelope.expires_at_epoch_ms,
        title: "Kyrel Companion Update".to_string(),
        body: sanitize_untrusted_text(&plaintext_utf8, 240),
        notification_category: NOTIFICATION_CATEGORY_INFO_ONLY.to_string(),
        lock_screen_approvable: false,
        quick_approval_body: None,
        requires_in_app_biometric: false,
        approval_request: None,
        companion_event: None,
        plaintext_utf8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentProvider;
    use crate::e2ee::{DEFAULT_APPROVAL_TTL_MS, seal_signed_envelope};

    #[test]
    fn pairing_uri_roundtrips_and_rejects_tampered_sas() {
        let host_kp = HybridKeypairBundle::generate("host-devbox-01").unwrap();
        let payload = PairingUriPayload::from_host_bundle(
            "devbox-01.internal",
            &host_kp.public_bundle(),
            PushRelayKind::Ntfy,
            "https://ntfy.sh/kyrel-opaque-topic",
        )
        .unwrap();

        let uri = payload.to_uri();
        assert!(uri.starts_with("kyrel://pair?"));
        let parsed = PairingUriPayload::parse_uri(&uri).unwrap();
        assert_eq!(parsed, payload);
        assert_eq!(parsed.host_public_bundle(), host_kp.public_bundle());
        assert_eq!(parsed.sas_code.len(), 7);
        assert_eq!(parsed.sas_code.as_bytes()[3], b'-');

        // Tampering with the SAS code fails verification.
        let tampered = uri.replace(&payload.sas_code, "000-000");
        if payload.sas_code != "000-000" {
            assert!(PairingUriPayload::parse_uri(&tampered).is_err());
        }
    }

    #[test]
    fn a_command_is_shown_in_full_or_refused() {
        let host = HybridKeypairBundle::generate("host").unwrap();
        let phone = HybridKeypairBundle::generate("phone").unwrap();
        let open = |command: &str| {
            let request = ApprovalRequestPayload::from_provider(
                "r",
                "s",
                "devbox",
                &AgentProvider::ClaudeCode,
                "Bash",
                Some(command.into()),
                false,
                0,
                1_000,
            );
            let envelope = seal_signed_envelope(
                &serde_json::to_vec(&request).unwrap(),
                &phone.public_bundle(),
                &host,
                1,
                1_000,
                DEFAULT_APPROVAL_TTL_MS,
                PushRelayKind::Apns,
            )
            .unwrap();
            verify_and_decrypt_push(&envelope, &phone, &host.ed25519_pk_b64, 0, 1_500)
                .map(|n| n.approval_request.unwrap().command_preview.unwrap())
        };
        let long = format!("# {}\n\trm -rf build", "a".repeat(500));
        assert_eq!(open(&long).unwrap(), long);
        assert!(open(&"a".repeat(MAX_COMMAND_PREVIEW_BYTES + 1)).is_err());
        for hidden in ["ls \u{202e}txt", "ls \u{200b}", "ls\rrm"] {
            assert!(open(hidden).is_err(), "{hidden:?}");
        }
    }

    #[test]
    fn verify_and_decrypt_push_enforces_prod_destructive_replay_and_sig_checks() {
        let host_kp = HybridKeypairBundle::generate("host-prod-01").unwrap();
        let phone_kp = HybridKeypairBundle::generate("iphone-18").unwrap();
        let now = 2_000_000;

        // Production request -> lock_screen_approvable MUST be false, category UNLOCK_REQUIRED.
        let prod_req = ApprovalRequestPayload::from_provider(
            "req-prod-1",
            "sess-1",
            "prod-db-01",
            &AgentProvider::ClaudeCode,
            "Run migration 0042",
            Some("sqlx migrate run".into()),
            true,
            1,
            now,
        );
        let prod_env = seal_signed_envelope(
            &serde_json::to_vec(&prod_req).unwrap(),
            &phone_kp.public_bundle(),
            &host_kp,
            1,
            now,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::Apns,
        )
        .unwrap();

        let verified =
            verify_and_decrypt_push(&prod_env, &phone_kp, &host_kp.ed25519_pk_b64, 0, now + 500)
                .unwrap();
        assert!(!verified.lock_screen_approvable);
        assert!(verified.requires_in_app_biometric);
        assert_eq!(verified.quick_approval_body, None);
        assert_eq!(
            verified.notification_category,
            NOTIFICATION_CATEGORY_APPROVAL_UNLOCK_REQUIRED
        );
        assert_eq!(verified.new_last_seen_seq, 1);

        // Replaying with watermark=1 is rejected.
        let replay = verify_and_decrypt_push(
            &prod_env,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            verified.new_last_seen_seq,
            now + 600,
        );
        assert!(matches!(
            replay,
            Err(EnvelopeError::ReplayedSequence { .. })
        ));

        // Non-production safe request (risk=0) IS lock-screen approvable.
        let safe_req = ApprovalRequestPayload::from_provider(
            "req-dev-2",
            "sess-2",
            "devbox-01",
            &AgentProvider::CodexCli,
            "Run unit tests",
            Some("cargo test".into()),
            false,
            0,
            now + 1_000,
        );
        let safe_env = seal_signed_envelope(
            &serde_json::to_vec(&safe_req).unwrap(),
            &phone_kp.public_bundle(),
            &host_kp,
            2,
            now + 1_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::Ntfy,
        )
        .unwrap();
        let verified_safe = verify_and_decrypt_push(
            &safe_env,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            1,
            now + 1_500,
        )
        .unwrap();
        assert!(verified_safe.lock_screen_approvable);
        assert!(!verified_safe.requires_in_app_biometric);
        assert_eq!(
            verified_safe.quick_approval_body.as_deref(),
            Some("Run unit tests\ncargo test")
        );
        // A command the notification might cut short has to be read in the app.
        for command in [
            None,
            Some("ls\nrm -rf build".to_string()),
            Some("a".repeat(161)),
        ] {
            let mut req = safe_req.clone();
            req.command_preview = command;
            let env = seal_signed_envelope(
                &serde_json::to_vec(&req).unwrap(),
                &phone_kp.public_bundle(),
                &host_kp,
                9,
                now + 1_000,
                DEFAULT_APPROVAL_TTL_MS,
                PushRelayKind::Ntfy,
            )
            .unwrap();
            let verified =
                verify_and_decrypt_push(&env, &phone_kp, &host_kp.ed25519_pk_b64, 1, now + 1_500)
                    .unwrap();
            assert!(verified.lock_screen_approvable);
            assert_eq!(verified.quick_approval_body, None);
        }
        assert_eq!(
            verified_safe.notification_category,
            NOTIFICATION_CATEGORY_APPROVAL_ACTIONABLE
        );

        // Non-production destructive request (risk=2) MUST NOT be lock-screen approvable.
        let destructive_req = ApprovalRequestPayload::from_provider(
            "req-dev-3",
            "sess-2",
            "devbox-01",
            &AgentProvider::CodexCli,
            "Drop staging table",
            Some("rm -rf /tmp/staging".into()),
            false,
            2,
            now + 2_000,
        );
        let destructive_env = seal_signed_envelope(
            &serde_json::to_vec(&destructive_req).unwrap(),
            &phone_kp.public_bundle(),
            &host_kp,
            3,
            now + 2_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::UnifiedPush,
        )
        .unwrap();
        let verified_destr = verify_and_decrypt_push(
            &destructive_env,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            2,
            now + 2_500,
        )
        .unwrap();
        assert!(!verified_destr.lock_screen_approvable);
        assert!(verified_destr.requires_in_app_biometric);
        assert_eq!(
            verified_destr.notification_category,
            NOTIFICATION_CATEGORY_APPROVAL_UNLOCK_REQUIRED
        );

        // Wrong sender key fails Ed25519 verification.
        let attacker = HybridKeypairBundle::generate("attacker").unwrap();
        let forged = verify_and_decrypt_push(
            &destructive_env,
            &phone_kp,
            &attacker.ed25519_pk_b64,
            0,
            now + 2_500,
        );
        assert!(matches!(forged, Err(EnvelopeError::InvalidSignature)));
    }
}
