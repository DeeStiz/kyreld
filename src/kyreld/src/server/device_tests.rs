use super::*;
use crate::pairing::load_pairing_state;
use kyrel_protocol::SignedDecisionKind;

fn new_daemon() -> DaemonState {
    DaemonState::new("host", false, PushRelayKind::UnifiedPush).unwrap()
}

fn device() -> HybridKeypairBundle {
    HybridKeypairBundle::generate("kyrel-android-device").unwrap()
}

fn register(daemon: &mut DaemonState, key: &HybridKeypairBundle) -> String {
    daemon.pair_phone(key.public_bundle()).unwrap();
    devices::fingerprint(&key.public_bundle()).unwrap()
}

fn emit(daemon: &mut DaemonState, name: &str) -> Vec<SignedHybridEnvelope> {
    daemon
        .emit_approval_request(
            name,
            "session",
            &AgentProvider::ClaudeCode,
            "a private request",
            None,
            1,
            now_epoch_ms(),
        )
        .unwrap()
        .1
}

fn signed(
    host: &HybridPublicBundle,
    key: &HybridKeypairBundle,
    name: &str,
    seq: u64,
) -> SignedHybridEnvelope {
    let now = now_epoch_ms();
    let choice = ApprovalDecisionPayload {
        request_id: name.into(),
        decision: SignedDecisionKind::ApproveOnce,
        comment: None,
        decided_at_epoch_ms: now,
        unlocked_in_app_biometric_verified: true,
    };
    seal_signed_envelope(
        &serde_json::to_vec(&choice).unwrap(),
        host,
        key,
        seq,
        now,
        DEFAULT_APPROVAL_TTL_MS,
        PushRelayKind::UnifiedPush,
    )
    .unwrap()
}

fn manage(
    daemon: &mut DaemonState,
    method: &str,
    params: Value,
) -> Result<Vec<SignedHybridEnvelope>, String> {
    let mut pushes = Vec::new();
    daemon.manage_devices(method, &params, &mut pushes)?;
    Ok(pushes)
}

#[test]
fn duplicate_labels_use_independent_mailboxes_and_sequences_with_one_winner() {
    let (a, b) = (device(), device());
    let mut daemon = new_daemon();
    let host = daemon.host_keypair.public_bundle();
    let id = register(&mut daemon, &a);
    assert!(daemon.pair_phone(b.public_bundle()).is_err());
    manage(&mut daemon, "devices.add", json!({})).unwrap();
    assert_eq!(id, register(&mut daemon, &a));
    let other = register(&mut daemon, &b);
    assert_ne!(id, other);
    let envelopes = emit(&mut daemon, "one");
    assert_eq!(envelopes.len(), 2);
    for recipient in [&a, &b] {
        let env = envelopes
            .iter()
            .find(|e| e.routing_token == recipient.routing_token)
            .unwrap();
        let opened = open_and_verify_envelope(
            env,
            recipient,
            &host.ed25519_pk_b64,
            now_epoch_ms(),
            &mut ReplayAndExpiryGuard::default(),
        )
        .unwrap();
        let request: ApprovalRequestPayload = serde_json::from_slice(&opened).unwrap();
        assert_eq!(request.request_id, "one");
    }
    let first = signed(&host, &a, "one", 8);
    daemon
        .handle_signed_approval_envelope(&first, now_epoch_ms())
        .unwrap();
    assert!(
        daemon
            .handle_signed_approval_envelope(&signed(&host, &b, "one", 1), now_epoch_ms())
            .is_err()
    );
    emit(&mut daemon, "two");
    daemon
        .handle_signed_approval_envelope(&signed(&host, &b, "two", 2), now_epoch_ms())
        .unwrap();
    assert!(
        daemon
            .handle_signed_approval_envelope(&first, now_epoch_ms())
            .unwrap_err()
            .contains("replayed")
    );
    assert_eq!(daemon.devices.members[&id].last_received, 8);
    let listing = daemon.list_devices().to_string();
    for private in [
        &a.routing_token,
        &b.routing_token,
        &a.ed25519_pk_b64,
        &host.routing_token,
    ] {
        assert!(!listing.contains(private));
    }
}

#[test]
fn handoff_reissues_pending_preserves_expiry_and_revocation_does_not_redirect() {
    let (a, b) = (device(), device());
    let mut daemon = new_daemon();
    let host = daemon.host_keypair.public_bundle();
    let id = register(&mut daemon, &a);
    manage(&mut daemon, "devices.add", json!({})).unwrap();
    let second = register(&mut daemon, &b);
    let old = emit(&mut daemon, "active");
    assert!(
        manage(
            &mut daemon,
            "devices.handoff",
            json!({"id":second,"tmux":"not;safe"})
        )
        .is_err()
    );
    let resend = manage(
        &mut daemon,
        "devices.handoff",
        json!({"id":second,"tmux":"project-3"}),
    )
    .unwrap();
    assert_eq!(resend.len(), 1);
    assert_eq!(resend[0].routing_token, b.routing_token);
    assert!(resend[0].seq > old[0].seq);
    assert_eq!(resend[0].expires_at_epoch_ms, old[0].expires_at_epoch_ms);
    assert!(manage(&mut daemon, "devices.resume", json!({"id":id})).is_err());
    let target = json!({"id":second});
    let resume = daemon
        .manage_devices("devices.resume", &target, &mut vec![])
        .unwrap();
    assert_eq!(resume["tmux"], "project-3");
    assert!(manage(&mut daemon, "devices.resume", target.clone()).is_err());
    assert!(
        daemon
            .handle_signed_approval_envelope(&signed(&host, &a, "active", 1), now_epoch_ms())
            .is_err()
    );
    daemon
        .handle_signed_approval_envelope(&signed(&host, &b, "active", 1), now_epoch_ms())
        .unwrap();
    assert_eq!(emit(&mut daemon, "next").len(), 1);
    manage(&mut daemon, "devices.revoke", target).unwrap();
    assert_eq!(daemon.devices.delivery, Delivery::Paused);
    assert!(
        daemon
            .handle_signed_approval_envelope(&signed(&host, &b, "next", 2), now_epoch_ms())
            .is_err()
    );
    assert!(daemon.pair_phone(b.public_bundle()).is_err());
    let resumed = manage(&mut daemon, "devices.share", json!({})).unwrap();
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0].routing_token, a.routing_token);
    manage(&mut daemon, "devices.revoke", json!({"id":id})).unwrap();
    assert!(daemon.pair_phone(a.public_bundle()).is_err());
}

#[test]
fn legacy_pairing_migrates_without_identity_rotation_and_restart_preserves_revocations_and_replay()
{
    let dir = std::env::temp_dir().join(format!(
        "kyrel-devices-{}-{}",
        std::process::id(),
        now_epoch_ms()
    ));
    let (a, b) = (device(), device());
    let mut persisted =
        PersistedPairingState::create_new("dev", PushRelayKind::UnifiedPush, "", now_epoch_ms())
            .unwrap();
    persisted.paired_phone = Some(a.public_bundle());
    let host = persisted.host_keypair.public_bundle();
    let path = save_pairing_state(&dir, &persisted).unwrap();
    let mut legacy = serde_json::to_value(persisted).unwrap();
    legacy.as_object_mut().unwrap().remove("devices");
    std::fs::write(path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let restart = || {
        DaemonState::from_persisted(
            load_pairing_state(&dir).unwrap().unwrap(),
            false,
            Some(dir.clone()),
        )
    };
    let mut daemon = restart();
    assert_eq!(daemon.devices.recipients().next(), Some(&a.public_bundle()));
    assert_eq!(daemon.host_keypair.public_bundle(), host);
    manage(&mut daemon, "devices.add", json!({})).unwrap();
    let second = register(&mut daemon, &b);
    emit(&mut daemon, "persisted");
    let reply = signed(&host, &b, "persisted", 10);
    daemon
        .handle_signed_approval_envelope(&reply, now_epoch_ms())
        .unwrap();
    manage(
        &mut daemon,
        "devices.handoff",
        json!({"id":second,"tmux":"work"}),
    )
    .unwrap();
    let mut daemon = restart();
    assert!(daemon.handoff.is_none());
    assert_eq!(daemon.devices.delivery, Delivery::Only(second.clone()));
    assert!(
        daemon
            .handle_signed_approval_envelope(&reply, now_epoch_ms())
            .unwrap_err()
            .contains("replayed")
    );
    manage(&mut daemon, "devices.revoke", json!({"id":second})).unwrap();
    assert_eq!(restart().devices.members.len(), 1);
    assert_eq!(restart().devices.delivery, Delivery::Paused);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn enrollment_is_bounded_and_duplicate_routes_and_partial_identities_are_refused() {
    let mut daemon = new_daemon();
    let (a, b) = (device(), device());
    let id = register(&mut daemon, &a);
    daemon.enrollment = Some(Instant::now());
    assert!(daemon.pair_phone(b.public_bundle()).is_err());
    manage(&mut daemon, "devices.add", json!({})).unwrap();
    let mut changed = b.public_bundle();
    changed.routing_token = a.routing_token.clone();
    assert!(daemon.pair_phone(changed).is_err());
    let mut invalid = a.public_bundle();
    invalid.key_id = "other".into();
    assert!(daemon.pair_phone(invalid).is_err());
    manage(&mut daemon, "devices.cancel", json!({})).unwrap();
    assert!(daemon.pair_phone(b.public_bundle()).is_err());
    manage(
        &mut daemon,
        "devices.handoff",
        json!({"id":id,"tmux":"work"}),
    )
    .unwrap();
    daemon.handoff.as_mut().unwrap().deadline = Instant::now();
    assert!(manage(&mut daemon, "devices.resume", json!({"id":id})).is_err());
    for _ in 1..devices::MAX_DEVICES {
        manage(&mut daemon, "devices.add", json!({})).unwrap();
        register(&mut daemon, &device());
    }
    assert!(manage(&mut daemon, "devices.add", json!({})).is_err());
}
