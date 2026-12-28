//! Per-device authorization. Registry IDs are fingerprints, independent of the phone's
//! display key ID (older Android installations use the same key ID on every device).
use aws_lc_rs::digest::{SHA256, digest};
use base64ct::{Base64, Encoding};
use kyrel_protocol::{HybridPublicBundle, PairingUriPayload, PushRelayKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const MAX_DEVICES: usize = 8;
pub const WINDOW: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub bundle: HybridPublicBundle,
    pub last_received: u64,
    pub added_ms: u64,
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    #[default]
    Shared,
    Only(String),
    Paused,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Registry {
    pub members: BTreeMap<String, Device>,
    pub delivery: Delivery,
    // Removing the last device must never silently reopen initial enrollment.
    pub enrolled: bool,
}

#[derive(Clone, Debug)]
pub struct Handoff {
    pub recipient: String,
    pub session: String,
    pub deadline: Instant,
}

pub fn fingerprint(bundle: &HybridPublicBundle) -> Result<String, String> {
    // Reject unsafe transport metadata, wrong-sized keys and ambiguous encodings up front.
    PairingUriPayload::from_host_bundle("device", bundle, PushRelayKind::UnifiedPush, "")?;
    if !bundle
        .key_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || bundle.routing_token.len() > 128
        || !bundle
            .routing_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-/+=".contains(&b))
    {
        return Err("invalid device routing metadata".into());
    }
    let key =
        Base64::decode_vec(&bundle.ed25519_pk_b64).map_err(|_| "invalid device signing key")?;
    if Base64::encode_string(&key) != bundle.ed25519_pk_b64 {
        return Err("invalid signing key encoding".into());
    }
    Ok(digest(&SHA256, &key).as_ref()[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

impl Registry {
    pub fn validate(&self) -> Result<(), String> {
        if self.members.len() > MAX_DEVICES
            || (!self.members.is_empty() && !self.enrolled)
            || matches!(&self.delivery,Delivery::Only(id) if !self.members.contains_key(id))
        {
            return Err("invalid device registry".into());
        }
        let mut routes = std::collections::HashSet::new();
        let mut kem_keys = std::collections::HashSet::new();
        let mut exchange_keys = std::collections::HashSet::new();
        for (id, device) in &self.members {
            if *id != fingerprint(&device.bundle)?
                || !routes.insert(&device.bundle.routing_token)
                || !kem_keys.insert(&device.bundle.mlkem768_ek_b64)
                || !exchange_keys.insert(&device.bundle.x25519_pk_b64)
            {
                return Err("device identity or mailbox conflict".into());
            }
        }
        Ok(())
    }

    pub fn insert(&mut self, bundle: HybridPublicBundle, now: u64) -> Result<String, String> {
        let id = fingerprint(&bundle)?;
        if self.members.len() >= MAX_DEVICES {
            return Err("device limit reached. Revoke a device first".into());
        }
        if self.members.contains_key(&id)
            || self.members.values().any(|d| {
                d.bundle.routing_token == bundle.routing_token
                    || d.bundle.mlkem768_ek_b64 == bundle.mlkem768_ek_b64
                    || d.bundle.x25519_pk_b64 == bundle.x25519_pk_b64
            })
        {
            return Err("device identity or mailbox already registered".into());
        }
        self.members.insert(
            id.clone(),
            Device {
                bundle,
                last_received: 0,
                added_ms: now,
            },
        );
        self.enrolled = true;
        Ok(id)
    }

    pub fn selected(&self, id: &str) -> bool {
        self.members.contains_key(id)
            && match &self.delivery {
                Delivery::Shared => true,
                Delivery::Only(target) => target == id,
                Delivery::Paused => false,
            }
    }

    pub fn recipients(&self) -> impl Iterator<Item = &HybridPublicBundle> {
        self.members
            .iter()
            .filter_map(|(id, d)| self.selected(id).then_some(&d.bundle))
    }
}

/// Same conservative set accepted for an exact tmux session reference in Kyrel.
pub fn valid_session(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
