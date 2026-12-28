//! Persistent host pairing state (`~/.config/kyreld/pairing.json` or `--state-dir`).

use kyrel_protocol::{HybridKeypairBundle, HybridPublicBundle, PairingUriPayload, PushRelayKind};
use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};

/// Persisted `kyreld` identity and pairing configuration stored with `0o600` permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedPairingState {
    pub version: u8,
    pub host_label: String,
    pub relay: PushRelayKind,
    pub relay_url: String,
    pub host_keypair: HybridKeypairBundle,
    /// Read legacy single-device state without losing the verified host identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_phone: Option<HybridPublicBundle>,
    #[serde(default)]
    pub devices: crate::devices::Registry,
    pub sas_code: String,
    pub pair_uri: String,
    pub updated_at_epoch_ms: u64,
}

impl PersistedPairingState {
    pub const FILE_NAME: &'static str = "pairing.json";

    pub fn create_new(
        host_label: impl Into<String>,
        relay: PushRelayKind,
        relay_url: impl Into<String>,
        now_epoch_ms: u64,
    ) -> Result<Self, String> {
        let host_label = host_label.into();
        let relay_url = relay_url.into().trim().to_string();
        if !relay_url.is_empty() {
            crate::relay::validate_relay_url(&relay_url)?;
        }
        let host_keypair = HybridKeypairBundle::generate_host()?;
        let payload = PairingUriPayload::from_host_bundle(
            &host_label,
            &host_keypair.public_bundle(),
            relay,
            &relay_url,
        )?;
        let pair_uri = payload.to_uri();
        Ok(Self {
            version: PairingUriPayload::VERSION,
            host_label: payload.host_label,
            relay,
            relay_url: payload.relay_url,
            host_keypair,
            paired_phone: None,
            devices: Default::default(),
            sas_code: payload.sas_code,
            pair_uri,
            updated_at_epoch_ms: now_epoch_ms,
        })
    }

    pub fn pairing_payload(&self) -> Result<PairingUriPayload, String> {
        PairingUriPayload::from_host_bundle(
            &self.host_label,
            &self.host_keypair.public_bundle(),
            self.relay,
            &self.relay_url,
        )
    }
}

/// Resolves the default `kyreld` state directory (`$XDG_CONFIG_HOME/kyreld` or `$HOME/.config/kyreld`).
pub fn default_state_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("kyreld");
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".config").join("kyreld");
    }
    env::temp_dir().join("kyreld")
}

/// Writes `pairing.json` into `state_dir` with owner-only `0o700` dir and `0o600` file modes.
pub fn save_pairing_state(
    state_dir: &Path,
    state: &PersistedPairingState,
) -> Result<PathBuf, String> {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .recursive(true)
        .create(state_dir)
        .map_err(|e| format!("create state directory: {e}"))?;
    if !state_dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err("expected a dedicated state directory, not a link".into());
    }
    #[cfg(unix)]
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("secure state directory: {e}"))?;

    let file_path = state_dir.join(PersistedPairingState::FILE_NAME);
    let json =
        serde_json::to_vec_pretty(state).map_err(|e| format!("serialize pairing state: {e}"))?;
    // Never truncate the current identity. Publish only a complete private file.
    let tmp = state_dir.join(format!(".pairing-{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create private pairing file: {e}"))?;
    if let Err(e) = file
        .write_all(&json)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&tmp, &file_path))
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("save pairing state: {e}"));
    }
    Ok(file_path)
}

/// Loads `pairing.json` from `state_dir` if it exists.
pub fn load_pairing_state(state_dir: &Path) -> Result<Option<PersistedPairingState>, String> {
    let file_path = state_dir.join(PersistedPairingState::FILE_NAME);
    if !file_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&file_path)
        .map_err(|e| format!("failed to read '{}': {e}", file_path.display()))?;
    let mut state: PersistedPairingState = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse '{}': {e}", file_path.display()))?;
    if let Some(legacy) = state.paired_phone.take() {
        if state.devices.enrolled || !state.devices.members.is_empty() {
            return Err("ambiguous pairing state".into());
        }
        state.devices.insert(legacy, state.updated_at_epoch_ms)?;
    }
    state.devices.validate()?;
    Ok(Some(state))
}

#[test]
fn host_ids_are_opaque_and_unique_across_pairings_and_daemon_startup() {
    let label = "prod-payments-01";
    let relay = PushRelayKind::UnifiedPush;
    let pair = || PersistedPairingState::create_new(label, relay, "", 0).unwrap();
    let first = pair();
    let second = pair();
    let daemon = crate::server::DaemonState::new(label, true, relay).unwrap();
    let id = &first.host_keypair.key_id;
    assert_eq!(first.pairing_payload().unwrap().key_id, *id);
    assert!(!id.contains(label));
    assert!(!daemon.host_keypair.key_id.contains(label));
    assert_ne!(*id, second.host_keypair.key_id);
    assert_ne!(*id, daemon.host_keypair.key_id);
}
