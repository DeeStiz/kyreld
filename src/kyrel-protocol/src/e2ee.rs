//! Real Hybrid PQC E2EE (`ML-KEM-768` + `X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305`)
//! with `Ed25519` sender authentication, monotonic sequence replay protection, expiry enforcement,
//! rotating relay `routing_token` privacy, and single-use signed approval responses.
//!
//! Satisfies every security invariant in `docs/agentic-spec.md#push-approval-security-requirements`.

use crate::{AgentProvider, PushRelayKind};
use aws_lc_rs::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, PrivateKey as EcdhPrivateKey, UnparsedPublicKey, X25519},
    hkdf::{HKDF_SHA256, Salt},
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey as SigPublicKey},
};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Default expiry window for approval push envelopes (10 minutes).
pub const DEFAULT_APPROVAL_TTL_MS: u64 = 10 * 60 * 1000;

/// Serializable private/public identity key bundle for either `kyreld` (host) or a mobile device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKeypairBundle {
    pub key_id: String,
    /// Opaque rotating token exposed to push relays instead of any stable `host_id`.
    pub routing_token: String,
    pub mlkem768_dk_b64: String,
    pub mlkem768_ek_b64: String,
    pub x25519_sk_b64: String,
    pub x25519_pk_b64: String,
    pub ed25519_seed_b64: String,
    pub ed25519_pk_b64: String,
}

/// Public-only portion exchanged during `kyreld pair` (never contains secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicBundle {
    pub key_id: String,
    pub routing_token: String,
    pub mlkem768_ek_b64: String,
    pub x25519_pk_b64: String,
    pub ed25519_pk_b64: String,
}

impl HybridKeypairBundle {
    /// Host key IDs travel outside the encrypted payload. Keep them independent of labels.
    pub fn generate_host() -> Result<Self, String> {
        let mut id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| "failed to sample host key ID".to_string())?;
        Self::generate(format!("host-{:032x}", u128::from_be_bytes(id)))
    }

    /// Generates a fresh FIPS/PQC hybrid keypair (`ML-KEM-768` + `X25519` + `Ed25519`)
    /// plus a random rotating 192-bit `routing_token`.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, String> {
        let rng = SystemRandom::new();

        let dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| "failed to generate ML-KEM-768 keypair".to_string())?;
        let dk_bytes = dk
            .key_bytes()
            .map_err(|_| "failed to export ML-KEM-768 decapsulation key".to_string())?;
        let ek_bytes = dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| "failed to export ML-KEM-768 encapsulation key".to_string())?;

        let mut x25519_sk = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *x25519_sk)
            .map_err(|_| "failed to sample X25519 private key".to_string())?;
        let x25519_priv = EcdhPrivateKey::from_private_key(&X25519, &*x25519_sk)
            .map_err(|_| "failed to construct X25519 private key".to_string())?;
        let x25519_pk = x25519_priv
            .compute_public_key()
            .map_err(|_| "failed to compute X25519 public key".to_string())?;

        let mut ed_seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *ed_seed)
            .map_err(|_| "failed to sample Ed25519 seed".to_string())?;
        let ed_kp = Ed25519KeyPair::from_seed_unchecked(&*ed_seed)
            .map_err(|_| "failed to construct Ed25519 keypair".to_string())?;

        let mut routing_bytes = [0u8; 24];
        rng.fill(&mut routing_bytes)
            .map_err(|_| "failed to sample routing token".to_string())?;

        Ok(Self {
            key_id: key_id.into(),
            routing_token: format!("rt_{}", Base64::encode_string(&routing_bytes)),
            mlkem768_dk_b64: Base64::encode_string(dk_bytes.as_ref()),
            mlkem768_ek_b64: Base64::encode_string(ek_bytes.as_ref()),
            x25519_sk_b64: Base64::encode_string(&*x25519_sk),
            x25519_pk_b64: Base64::encode_string(x25519_pk.as_ref()),
            ed25519_seed_b64: Base64::encode_string(&*ed_seed),
            ed25519_pk_b64: Base64::encode_string(ed_kp.public_key().as_ref()),
        })
    }

    pub fn public_bundle(&self) -> HybridPublicBundle {
        HybridPublicBundle {
            key_id: self.key_id.clone(),
            routing_token: self.routing_token.clone(),
            mlkem768_ek_b64: self.mlkem768_ek_b64.clone(),
            x25519_pk_b64: self.x25519_pk_b64.clone(),
            ed25519_pk_b64: self.ed25519_pk_b64.clone(),
        }
    }

    /// Rotates the relay routing token without changing identity keys.
    pub fn rotate_routing_token(&mut self) -> Result<String, String> {
        let rng = SystemRandom::new();
        let mut routing_bytes = [0u8; 24];
        rng.fill(&mut routing_bytes)
            .map_err(|_| "failed to rotate routing token".to_string())?;
        self.routing_token = format!("rt_{}", Base64::encode_string(&routing_bytes));
        Ok(self.routing_token.clone())
    }
}

/// Authenticated, replay-protected, expiring Hybrid PQC E2EE envelope (v2).
///
/// Push relays observe ONLY `routing_token` (rotating, unlinkable to hostname), `key_id`,
/// `seq`, `expires_at_epoch_ms`, and opaque authenticated ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHybridEnvelope {
    pub version: u8,
    pub routing_token: String,
    pub key_id: String,
    pub seq: u64,
    pub expires_at_epoch_ms: u64,
    pub kem_algorithm: String,
    pub aead_algorithm: String,
    pub sig_algorithm: String,
    pub mlkem_ct_b64: String,
    pub x25519_epk_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub signature_b64: String,
    pub relay_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    InvalidFormat(String),
    InvalidSignature,
    Expired {
        expires_at_epoch_ms: u64,
        now_epoch_ms: u64,
    },
    ReplayedSequence {
        seq: u64,
        last_seen_seq: u64,
    },
    DecryptionFailed,
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFormat(msg) => write!(f, "invalid envelope: {msg}"),
            Self::InvalidSignature => write!(f, "envelope Ed25519 sender signature invalid"),
            Self::Expired {
                expires_at_epoch_ms,
                now_epoch_ms,
            } => write!(
                f,
                "envelope expired at {expires_at_epoch_ms} (now {now_epoch_ms})"
            ),
            Self::ReplayedSequence { seq, last_seen_seq } => write!(
                f,
                "replayed or out-of-order sequence {seq} (last accepted {last_seen_seq})"
            ),
            Self::DecryptionFailed => write!(f, "hybrid PQC AEAD decryption failed"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

impl SignedHybridEnvelope {
    pub const PROTOCOL_VERSION: u8 = 2;
    pub const KEM_ALG: &'static str = "mlkem768x25519";
    pub const AEAD_ALG: &'static str = "chacha20-poly1305";
    pub const SIG_ALG: &'static str = "ed25519";

    fn canonical_aad(&self) -> Vec<u8> {
        format!(
            "kyrel-e2ee-v{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.version,
            self.routing_token,
            self.key_id,
            self.seq,
            self.expires_at_epoch_ms,
            self.kem_algorithm,
            self.aead_algorithm,
            self.sig_algorithm,
            self.mlkem_ct_b64,
            self.x25519_epk_b64
        )
        .into_bytes()
    }

    fn signing_transcript(&self) -> Vec<u8> {
        let mut transcript = self.canonical_aad();
        transcript.push(b'|');
        transcript.extend_from_slice(self.nonce_b64.as_bytes());
        transcript.push(b'|');
        transcript.extend_from_slice(self.ciphertext_b64.as_bytes());
        transcript
    }
}

fn derive_aead_key(mlkem_ss: &[u8], x25519_ss: &[u8], aad: &[u8]) -> Result<LessSafeKey, String> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(mlkem_ss.len() + x25519_ss.len()));
    ikm.extend_from_slice(mlkem_ss);
    ikm.extend_from_slice(x25519_ss);

    let salt = Salt::new(HKDF_SHA256, b"kyrel-hybrid-e2ee-v2");
    let prk = salt.extract(&ikm);
    let info = [b"kyrel-chacha20poly1305-key".as_slice(), aad];
    let okm = prk
        .expand(&info, &CHACHA20_POLY1305)
        .map_err(|_| "HKDF expansion failed".to_string())?;
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *key_bytes)
        .map_err(|_| "HKDF key material fill failed".to_string())?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*key_bytes)
        .map_err(|_| "invalid ChaCha20-Poly1305 key".to_string())?;
    Ok(LessSafeKey::new(unbound))
}

/// Seals `plaintext` for `recipient` using `ML-KEM-768` + `X25519` + `HKDF-SHA256` +
/// `ChaCha20-Poly1305` and signs the header + ciphertext with `sender`'s `Ed25519` identity key.
#[allow(clippy::too_many_arguments)]
pub fn seal_signed_envelope(
    plaintext: &[u8],
    recipient: &HybridPublicBundle,
    sender: &HybridKeypairBundle,
    seq: u64,
    now_epoch_ms: u64,
    ttl_ms: u64,
    relay_kind: PushRelayKind,
) -> Result<SignedHybridEnvelope, String> {
    if seq == 0 {
        return Err("sequence number must be >= 1".to_string());
    }
    let rng = SystemRandom::new();

    // 1. ML-KEM-768 encapsulation
    let ek_raw = Base64::decode_vec(&recipient.mlkem768_ek_b64)
        .map_err(|_| "invalid recipient ML-KEM-768 public key base64".to_string())?;
    let ek = EncapsulationKey::new(&ML_KEM_768, &ek_raw)
        .map_err(|_| "invalid recipient ML-KEM-768 public key".to_string())?;
    let (mlkem_ct, mlkem_ss) = ek
        .encapsulate()
        .map_err(|_| "ML-KEM-768 encapsulation failed".to_string())?;

    // 2. Ephemeral X25519 ECDH
    let mut eph_sk_bytes = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *eph_sk_bytes)
        .map_err(|_| "failed to sample ephemeral X25519 secret".to_string())?;
    let eph_priv = EcdhPrivateKey::from_private_key(&X25519, &*eph_sk_bytes)
        .map_err(|_| "failed to construct ephemeral X25519 key".to_string())?;
    let eph_pk = eph_priv
        .compute_public_key()
        .map_err(|_| "failed to compute ephemeral X25519 public key".to_string())?;
    let peer_x25519_raw = Base64::decode_vec(&recipient.x25519_pk_b64)
        .map_err(|_| "invalid recipient X25519 public key base64".to_string())?;
    let x25519_ss = agreement::agree(
        &eph_priv,
        UnparsedPublicKey::new(&X25519, peer_x25519_raw),
        "X25519 agreement failed",
        |ss| Ok(Zeroizing::new(ss.to_vec())),
    )
    .map_err(str::to_string)?;

    // 3. Build envelope header for canonical AAD
    let expires_at_epoch_ms = now_epoch_ms.saturating_add(ttl_ms.max(1));
    let mut envelope = SignedHybridEnvelope {
        version: SignedHybridEnvelope::PROTOCOL_VERSION,
        routing_token: recipient.routing_token.clone(),
        key_id: recipient.key_id.clone(),
        seq,
        expires_at_epoch_ms,
        kem_algorithm: SignedHybridEnvelope::KEM_ALG.to_string(),
        aead_algorithm: SignedHybridEnvelope::AEAD_ALG.to_string(),
        sig_algorithm: SignedHybridEnvelope::SIG_ALG.to_string(),
        mlkem_ct_b64: Base64::encode_string(mlkem_ct.as_ref()),
        x25519_epk_b64: Base64::encode_string(eph_pk.as_ref()),
        nonce_b64: String::new(),
        ciphertext_b64: String::new(),
        signature_b64: String::new(),
        relay_kind: relay_kind.as_str().to_string(),
    };

    // 4. HKDF-SHA256 + ChaCha20-Poly1305 seal
    let aad = envelope.canonical_aad();
    let aead_key = derive_aead_key(mlkem_ss.as_ref(), &x25519_ss, &aad)?;
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "failed to sample AEAD nonce".to_string())?;
    let mut in_out = plaintext.to_vec();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad),
            &mut in_out,
        )
        .map_err(|_| "ChaCha20-Poly1305 seal failed".to_string())?;

    envelope.nonce_b64 = Base64::encode_string(&nonce_bytes);
    envelope.ciphertext_b64 = Base64::encode_string(&in_out);

    // 5. Ed25519 sender signature over AAD + nonce + ciphertext
    let ed_seed = Zeroizing::new(
        Base64::decode_vec(&sender.ed25519_seed_b64)
            .map_err(|_| "invalid sender Ed25519 seed base64".to_string())?,
    );
    let ed_kp = Ed25519KeyPair::from_seed_unchecked(&ed_seed)
        .map_err(|_| "invalid sender Ed25519 seed".to_string())?;
    let sig = ed_kp.sign(&envelope.signing_transcript());
    envelope.signature_b64 = Base64::encode_string(sig.as_ref());

    Ok(envelope)
}

/// Per-pairing monotonic sequence tracker preventing replay attacks across envelopes.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ReplayAndExpiryGuard {
    highest_seq_by_key: BTreeMap<String, u64>,
}

impl ReplayAndExpiryGuard {
    pub fn check_and_commit(
        &mut self,
        key_id: &str,
        seq: u64,
        expires_at_epoch_ms: u64,
        now_epoch_ms: u64,
    ) -> Result<(), EnvelopeError> {
        if now_epoch_ms > expires_at_epoch_ms {
            return Err(EnvelopeError::Expired {
                expires_at_epoch_ms,
                now_epoch_ms,
            });
        }
        let last = self.highest_seq_by_key.get(key_id).copied().unwrap_or(0);
        if seq == 0 || seq <= last {
            return Err(EnvelopeError::ReplayedSequence {
                seq,
                last_seen_seq: last,
            });
        }
        self.highest_seq_by_key.insert(key_id.to_string(), seq);
        Ok(())
    }

    pub fn last_seq(&self, key_id: &str) -> u64 {
        self.highest_seq_by_key.get(key_id).copied().unwrap_or(0)
    }

    /// Creates a guard pre-seeded with a persisted monotonic watermark for a single `key_id`.
    pub fn with_watermark(key_id: impl Into<String>, last_seen_seq: u64) -> Self {
        let mut guard = Self::default();
        if last_seen_seq > 0 {
            guard
                .highest_seq_by_key
                .insert(key_id.into(), last_seen_seq);
        }
        guard
    }
}

/// Verifies Ed25519 sender signature, checks expiry + monotonic replay guard, and opens the
/// hybrid `ML-KEM-768` + `X25519` + `ChaCha20-Poly1305` envelope.
pub fn open_and_verify_envelope(
    envelope: &SignedHybridEnvelope,
    recipient: &HybridKeypairBundle,
    trusted_sender_ed25519_pk_b64: &str,
    now_epoch_ms: u64,
    guard: &mut ReplayAndExpiryGuard,
) -> Result<Vec<u8>, EnvelopeError> {
    if envelope.version != SignedHybridEnvelope::PROTOCOL_VERSION {
        return Err(EnvelopeError::InvalidFormat(format!(
            "unsupported envelope version {}",
            envelope.version
        )));
    }
    if envelope.kem_algorithm != SignedHybridEnvelope::KEM_ALG
        || envelope.aead_algorithm != SignedHybridEnvelope::AEAD_ALG
        || envelope.sig_algorithm != SignedHybridEnvelope::SIG_ALG
    {
        return Err(EnvelopeError::InvalidFormat(
            "unexpected cryptographic suite in envelope".to_string(),
        ));
    }

    // 1. Verify Ed25519 sender signature BEFORE checking replay state or decrypting!
    let sender_pk_bytes = Base64::decode_vec(trusted_sender_ed25519_pk_b64)
        .map_err(|_| EnvelopeError::InvalidFormat("bad sender public key base64".to_string()))?;
    let sig_bytes =
        Base64::decode_vec(&envelope.signature_b64).map_err(|_| EnvelopeError::InvalidSignature)?;
    let verifier = SigPublicKey::new(&ED25519, &sender_pk_bytes);
    verifier
        .verify(&envelope.signing_transcript(), &sig_bytes)
        .map_err(|_| EnvelopeError::InvalidSignature)?;

    // 2. Enforce expiry and monotonic sequence replay protection.
    guard.check_and_commit(
        &envelope.key_id,
        envelope.seq,
        envelope.expires_at_epoch_ms,
        now_epoch_ms,
    )?;

    // 3. Decapsulate ML-KEM-768 + X25519 and open ChaCha20-Poly1305 with canonical AAD.
    let dk_raw = Zeroizing::new(
        Base64::decode_vec(&recipient.mlkem768_dk_b64)
            .map_err(|_| EnvelopeError::DecryptionFailed)?,
    );
    let dk =
        DecapsulationKey::new(&ML_KEM_768, &dk_raw).map_err(|_| EnvelopeError::DecryptionFailed)?;
    let mlkem_ct_raw =
        Base64::decode_vec(&envelope.mlkem_ct_b64).map_err(|_| EnvelopeError::DecryptionFailed)?;
    let mlkem_ss = dk
        .decapsulate(Ciphertext::from(mlkem_ct_raw.as_slice()))
        .map_err(|_| EnvelopeError::DecryptionFailed)?;

    let x25519_sk_raw = Zeroizing::new(
        Base64::decode_vec(&recipient.x25519_sk_b64)
            .map_err(|_| EnvelopeError::DecryptionFailed)?,
    );
    let x25519_priv = EcdhPrivateKey::from_private_key(&X25519, &x25519_sk_raw)
        .map_err(|_| EnvelopeError::DecryptionFailed)?;
    let epk_raw = Base64::decode_vec(&envelope.x25519_epk_b64)
        .map_err(|_| EnvelopeError::DecryptionFailed)?;
    let x25519_ss = agreement::agree(
        &x25519_priv,
        UnparsedPublicKey::new(&X25519, epk_raw),
        EnvelopeError::DecryptionFailed,
        |ss| Ok(Zeroizing::new(ss.to_vec())),
    )?;

    let aad = envelope.canonical_aad();
    let aead_key = derive_aead_key(mlkem_ss.as_ref(), &x25519_ss, &aad)
        .map_err(|_| EnvelopeError::DecryptionFailed)?;

    let nonce_raw =
        Base64::decode_vec(&envelope.nonce_b64).map_err(|_| EnvelopeError::DecryptionFailed)?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| EnvelopeError::DecryptionFailed)?;
    let mut buf = Base64::decode_vec(&envelope.ciphertext_b64)
        .map_err(|_| EnvelopeError::DecryptionFailed)?;

    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(&aad),
            &mut buf,
        )
        .map_err(|_| EnvelopeError::DecryptionFailed)?;
    Ok(plaintext.to_vec())
}

/// Plaintext payload sealed inside a Layer 2 `kyreld` approval push envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestPayload {
    pub request_id: String,
    pub session_id: String,
    pub host_label: String,
    pub provider: String,
    pub summary: String,
    pub command_preview: Option<String>,
    pub is_production_host: bool,
    /// Guardrails risk code (`0=Safe, 1=Caution, 2=Destructive, 3=Critical`).
    pub risk_level: u8,
    pub created_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

impl ApprovalRequestPayload {
    #[allow(clippy::too_many_arguments)]
    pub fn from_provider(
        request_id: impl Into<String>,
        session_id: impl Into<String>,
        host_label: impl Into<String>,
        provider: &AgentProvider,
        summary: impl Into<String>,
        command_preview: Option<String>,
        is_production_host: bool,
        risk_level: u8,
        now_epoch_ms: u64,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            session_id: session_id.into(),
            host_label: host_label.into(),
            provider: provider.as_str().to_string(),
            summary: summary.into(),
            command_preview,
            is_production_host,
            risk_level,
            created_at_epoch_ms: now_epoch_ms,
            expires_at_epoch_ms: now_epoch_ms.saturating_add(DEFAULT_APPROVAL_TTL_MS),
        }
    }

    /// Lock-screen approval is STRICTLY forbidden for Production hosts OR Destructive/Critical
    /// commands (`risk_level >= 2`): user must unlock the device and approve in-app.
    pub fn lock_screen_approvable(&self) -> bool {
        !self.is_production_host && self.risk_level < 2
    }

    pub fn is_expired(&self, now_epoch_ms: u64) -> bool {
        now_epoch_ms > self.expires_at_epoch_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedDecisionKind {
    Approve,
    ApproveOnce,
    Deny,
    RejectWithComment,
}

/// Phone-authored decision payload sealed back to `kyreld` inside a [`SignedHybridEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecisionPayload {
    pub request_id: String,
    pub decision: SignedDecisionKind,
    pub comment: Option<String>,
    pub decided_at_epoch_ms: u64,
    /// Must be `true` when approving Production or Destructive/Critical requests.
    pub unlocked_in_app_biometric_verified: bool,
}

/// Server-side single-use approval ledger ensuring each `request_id` is decided AT MOST ONCE,
/// never after expiry, and never without biometric unlock on Production/Destructive requests.
#[derive(Debug, Default)]
pub struct SingleUseApprovalLedger {
    pending: BTreeMap<String, ApprovalRequestPayload>,
    consumed: BTreeMap<String, u64>,
    resolved: BTreeMap<String, ApprovalDecisionPayload>,
}

impl SingleUseApprovalLedger {
    /// Drop expired previews. Keep decisions and replay markers through the
    /// request deadline plus one full TTL for hooks polling near expiry.
    pub fn prune(&mut self, now_epoch_ms: u64) {
        self.pending.retain(|id, req| {
            if req.is_expired(now_epoch_ms) {
                self.consumed.insert(id.clone(), req.expires_at_epoch_ms);
                false
            } else {
                true
            }
        });
        self.consumed
            .retain(|_, expiry| now_epoch_ms <= expiry.saturating_add(DEFAULT_APPROVAL_TTL_MS));
        self.resolved.retain(|id, _| self.consumed.contains_key(id));
    }

    pub fn register_request(&mut self, req: ApprovalRequestPayload) -> Result<(), String> {
        if self.consumed.contains_key(&req.request_id) || self.pending.contains_key(&req.request_id)
        {
            return Err("duplicate approval request ID".into());
        }
        self.pending.insert(req.request_id.clone(), req);
        Ok(())
    }

    pub fn pending_requests(&self, now_epoch_ms: u64) -> Vec<ApprovalRequestPayload> {
        self.pending
            .values()
            .filter(|r| !r.is_expired(now_epoch_ms))
            .cloned()
            .collect()
    }

    pub fn apply_verified_decision(
        &mut self,
        decision: ApprovalDecisionPayload,
        now_epoch_ms: u64,
    ) -> Result<ApprovalDecisionPayload, String> {
        if self.consumed.contains_key(&decision.request_id) {
            return Err(format!(
                "approval request '{}' has already been decided (duplicate ignored)",
                decision.request_id
            ));
        }
        let req = self
            .pending
            .get(&decision.request_id)
            .ok_or_else(|| format!("unknown approval request '{}'", decision.request_id))?;

        let expiry = req.expires_at_epoch_ms;
        if req.is_expired(now_epoch_ms) {
            self.pending.remove(&decision.request_id);
            self.consumed.insert(decision.request_id.clone(), expiry);
            return Err(format!(
                "approval request '{}' expired; agent remains blocked",
                decision.request_id
            ));
        }

        let is_approving = matches!(
            decision.decision,
            SignedDecisionKind::Approve | SignedDecisionKind::ApproveOnce
        );
        if is_approving
            && !req.lock_screen_approvable()
            && !decision.unlocked_in_app_biometric_verified
        {
            return Err(
                "production or destructive command cannot be approved from lock screen; unlock in-app required"
                    .to_string(),
            );
        }

        self.pending.remove(&decision.request_id);
        self.consumed.insert(decision.request_id.clone(), expiry);
        self.resolved
            .insert(decision.request_id.clone(), decision.clone());
        Ok(decision)
    }

    /// Stops a request from being decided once its agent has stopped waiting.
    pub fn withdraw(&mut self, request_id: &str) {
        if let Some(req) = self.pending.remove(request_id) {
            self.consumed
                .insert(request_id.to_string(), req.expires_at_epoch_ms);
        }
    }

    /// Withdraws a session's requests, or only those showing `command_preview` when given.
    pub fn withdraw_session(&mut self, session_id: &str, command_preview: Option<&str>) {
        let settled: Vec<String> = self
            .pending
            .values()
            .filter(|r| r.session_id == session_id)
            .filter(|r| {
                command_preview.is_none() || r.command_preview.as_deref() == command_preview
            })
            .map(|r| r.request_id.clone())
            .collect();
        for request_id in settled {
            self.withdraw(&request_id);
        }
    }

    pub fn decision_for(&self, request_id: &str) -> Option<&ApprovalDecisionPayload> {
        self.resolved.get(request_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_pqc_seal_open_verify_and_reject_forged_replayed_expired() {
        let host_kp = HybridKeypairBundle::generate("host-key-1").unwrap();
        let phone_kp = HybridKeypairBundle::generate("phone-key-1").unwrap();
        let phone_pub = phone_kp.public_bundle();

        let payload = ApprovalRequestPayload::from_provider(
            "req-101",
            "sess-1",
            "prod-db-01",
            &AgentProvider::ClaudeCode,
            "Drop staging table",
            Some("DROP TABLE staging_events;".to_string()),
            true,
            3,
            1_000_000,
        );
        assert!(!payload.lock_screen_approvable());

        let pt = serde_json::to_vec(&payload).unwrap();
        let env = seal_signed_envelope(
            &pt,
            &phone_pub,
            &host_kp,
            1,
            1_000_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::UnifiedPush,
        )
        .unwrap();

        // Relay never sees stable hostname — only rotating routing_token.
        assert!(env.routing_token.starts_with("rt_"));
        assert!(!serde_json::to_string(&env).unwrap().contains("prod-db-01"));

        // 1. Valid open succeeds.
        let mut guard = ReplayAndExpiryGuard::default();
        let opened = open_and_verify_envelope(
            &env,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            1_005_000,
            &mut guard,
        )
        .expect("valid envelope opens");
        let decoded: ApprovalRequestPayload = serde_json::from_slice(&opened).unwrap();
        assert_eq!(decoded, payload);

        // 2. Replayed exact envelope is rejected.
        let replay = open_and_verify_envelope(
            &env,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            1_006_000,
            &mut guard,
        );
        assert!(matches!(
            replay,
            Err(EnvelopeError::ReplayedSequence { .. })
        ));

        // 3. Tampered ciphertext / forged sender signature is rejected BEFORE decryption.
        let mut forged = env.clone();
        forged.seq = 2;
        let forged_res = open_and_verify_envelope(
            &forged,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            1_006_000,
            &mut guard,
        );
        assert!(matches!(forged_res, Err(EnvelopeError::InvalidSignature)));

        // 4. Expired envelope is rejected cleanly.
        let env2 = seal_signed_envelope(
            &pt,
            &phone_pub,
            &host_kp,
            2,
            1_000_000,
            60_000,
            PushRelayKind::Apns,
        )
        .unwrap();
        let expired = open_and_verify_envelope(
            &env2,
            &phone_kp,
            &host_kp.ed25519_pk_b64,
            2_000_000,
            &mut guard,
        );
        assert!(matches!(expired, Err(EnvelopeError::Expired { .. })));
    }

    #[test]
    fn ledger_releases_previews_and_bounds_decision_history() {
        let mut ledger = SingleUseApprovalLedger::default();
        let request = |id: &str, now| {
            ApprovalRequestPayload::from_provider(
                id,
                "session",
                "host",
                &AgentProvider::ClaudeCode,
                "run",
                Some("ls".into()),
                false,
                0,
                now,
            )
        };
        for id in ["pending", "withdrawn", "answered"] {
            ledger.register_request(request(id, 0)).unwrap();
        }
        let expiry = DEFAULT_APPROVAL_TTL_MS;
        ledger.withdraw("withdrawn");
        let decision = ApprovalDecisionPayload {
            request_id: "answered".into(),
            decision: SignedDecisionKind::Deny,
            comment: None,
            decided_at_epoch_ms: expiry,
            unlocked_in_app_biometric_verified: false,
        };
        ledger
            .apply_verified_decision(decision.clone(), expiry)
            .unwrap();
        ledger
            .register_request(request("recent", expiry + 1))
            .unwrap();
        ledger.prune(expiry + 1);
        assert_eq!(ledger.pending.len(), 1);
        assert!(ledger.pending.contains_key("recent"));
        assert_eq!(ledger.decision_for("answered"), Some(&decision));
        for id in ["pending", "withdrawn", "answered", "recent"] {
            assert!(ledger.register_request(request(id, expiry + 1)).is_err());
        }
        ledger.prune(3 * expiry + 2);
        assert!(
            ledger.pending.is_empty() && ledger.resolved.is_empty() && ledger.consumed.is_empty()
        );
        assert!(
            ledger
                .apply_verified_decision(decision, 2 * expiry + 2)
                .is_err()
        );
    }

    #[test]
    fn single_use_ledger_blocks_lock_screen_prod_approval_and_duplicates() {
        let mut ledger = SingleUseApprovalLedger::default();
        let req = ApprovalRequestPayload::from_provider(
            "req-prod-9",
            "sess-9",
            "prod-api",
            &AgentProvider::CodexCli,
            "Restart prod cluster",
            Some("kubectl delete pod -l app=api".to_string()),
            true,
            2,
            10_000,
        );
        ledger.register_request(req).unwrap();

        // Attempt lock-screen approval without biometric in-app unlock -> rejected, still pending!
        let lock_screen_attempt = ApprovalDecisionPayload {
            request_id: "req-prod-9".to_string(),
            decision: SignedDecisionKind::Approve,
            comment: None,
            decided_at_epoch_ms: 11_000,
            unlocked_in_app_biometric_verified: false,
        };
        assert!(
            ledger
                .apply_verified_decision(lock_screen_attempt, 11_000)
                .is_err()
        );
        assert_eq!(ledger.pending_requests(11_500).len(), 1);

        // Unlock in-app with biometric verification -> accepted once!
        let valid = ApprovalDecisionPayload {
            request_id: "req-prod-9".to_string(),
            decision: SignedDecisionKind::ApproveOnce,
            comment: Some("verified canary healthy".to_string()),
            decided_at_epoch_ms: 12_000,
            unlocked_in_app_biometric_verified: true,
        };
        assert!(
            ledger
                .apply_verified_decision(valid.clone(), 12_000)
                .is_ok()
        );

        // Duplicate decision for same request_id is rejected.
        assert!(ledger.apply_verified_decision(valid, 12_500).is_err());
    }
}
