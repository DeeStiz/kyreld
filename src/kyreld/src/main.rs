//! `kyreld` — Opt-in open-source (`MIT OR Apache-2.0`) E2EE host companion daemon for Kyrel (`kyrel.app`).
//!
//! Security contract:
//! - Strictly opt-in; Kyrel clients NEVER auto-install `kyreld` on remote hosts.
//! - Native mobile Diff Viewer & Markdown Plan Viewer traffic runs over an SSH-tunneled
//!   `0o600` Unix-domain socket (never exposes a public plaintext TCP port).
//! - Push relay wakeups (UnifiedPush / ntfy / APNs / FCM) carry per-host hybrid PQC E2EE
//!   envelopes (`mlkem768x25519` + `chacha20-poly1305` + `ed25519`) with rotating routing tokens,
//!   monotonic sequence replay protection, expiry, and single-use signed responses.

mod device_cli;

use kyrel_protocol::{
    AgentProvider, AgentState, CompanionEvent, DEFAULT_APPROVAL_TTL_MS, HybridKeypairBundle,
    PushRelayKind, SignedHybridEnvelope, seal_signed_envelope,
};
use kyreld::agent_hook::{default_wait, permission_request, permission_settled};
use kyreld::pairing::{
    PersistedPairingState, default_state_dir, load_pairing_state, save_pairing_state,
};
use kyreld::qr::render_terminal_qr;
use kyreld::relay::{PushRelayClient, RelayConfig};
use kyreld::server::{DaemonState, bind_restricted_unix_listener, now_epoch_ms, serve_listener};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Devices(device_cli::Devices),
    Serve {
        socket_path: String,
        host_label: String,
        is_production_host: bool,
        relay: PushRelayKind,
        relay_url: Option<String>,
        reply_url: Option<String>,
        state_dir: Option<PathBuf>,
        poll_interval_ms: u64,
        check_only: bool,
    },
    Pair {
        host_id: String,
        relay: PushRelayKind,
        relay_url: String,
        state_dir: Option<PathBuf>,
        json_output: bool,
        rotate: bool,
    },
    Hook {
        provider: AgentProvider,
        event: String,
        session_id: String,
        detail: Option<String>,
        relay: PushRelayKind,
        relay_url: Option<String>,
        state_dir: Option<PathBuf>,
    },
    /// Asks the paired phone to answer an agent's permission request read from stdin.
    PermissionHook {
        agent: AgentProvider,
        socket_path: String,
        state_dir: Option<PathBuf>,
        wait: Duration,
        /// Withdraw what was answered on the host instead of asking.
        settled: bool,
    },
    Status,
    Help,
    Version,
}

const DEFAULT_SOCKET: &str = "/tmp/kyreld.sock";

fn parse_permission_hook(
    agent: AgentProvider,
    settled: bool,
    flags: &[String],
) -> Result<Command, String> {
    let mut socket_path = DEFAULT_SOCKET.to_string();
    let mut state_dir = None;
    let mut wait = default_wait(&agent);
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let value = flags
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        match flag.as_str() {
            "--socket" => socket_path = value.clone(),
            "--state-dir" => state_dir = Some(PathBuf::from(value)),
            "--wait" => {
                wait = value
                    .parse()
                    .map(Duration::from_secs)
                    .map_err(|_| "--wait requires whole seconds".to_string())?;
            }
            other => return Err(format!("unknown permission-request flag: {other}")),
        }
    }
    Ok(Command::PermissionHook {
        agent,
        socket_path,
        state_dir,
        wait,
        settled,
    })
}

/// Resolves when the agent stops the hook, for example after a local answer.
async fn stopped() {
    use tokio::signal::unix::{SignalKind, signal};
    match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        }
        _ => std::future::pending().await,
    }
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(Command::Help);
    };

    match sub {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "status" => Ok(Command::Status),
        "devices" => device_cli::Devices::parse(&args[1..]).map(Command::Devices),
        "serve" => {
            let mut socket_path = DEFAULT_SOCKET.to_string();
            let mut host_label = "localhost".to_string();
            let mut is_production_host = false;
            let mut relay = PushRelayKind::UnifiedPush;
            let mut relay_url = None;
            let mut reply_url = None;
            let mut state_dir = None;
            let mut poll_interval_ms = 3_000u64;
            let mut check_only = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--socket" => {
                        i += 1;
                        socket_path = args
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--socket requires a path".to_string())?;
                    }
                    "--host-label" => {
                        i += 1;
                        host_label = args
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--host-label requires a value".to_string())?;
                    }
                    "--production" => is_production_host = true,
                    "--relay" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--relay requires a value".to_string())?;
                        relay = parse_relay(val)?;
                    }
                    "--relay-url" => {
                        i += 1;
                        relay_url = Some(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--relay-url requires a URL".to_string())?,
                        );
                    }
                    "--reply-url" => {
                        i += 1;
                        reply_url = Some(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--reply-url requires a URL".to_string())?,
                        );
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir = Some(PathBuf::from(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--state-dir requires a path".to_string())?,
                        ));
                    }
                    "--poll-interval-ms" => {
                        i += 1;
                        let raw = args
                            .get(i)
                            .ok_or_else(|| "--poll-interval-ms requires a number".to_string())?;
                        poll_interval_ms = raw
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --poll-interval-ms '{raw}'"))?;
                    }
                    "--check" => check_only = true,
                    other => return Err(format!("unknown serve flag: {other}")),
                }
                i += 1;
            }
            Ok(Command::Serve {
                socket_path,
                host_label,
                is_production_host,
                relay,
                relay_url,
                reply_url,
                state_dir,
                poll_interval_ms,
                check_only,
            })
        }
        "pair" => {
            let mut host_id = "localhost".to_string();
            let mut relay = PushRelayKind::UnifiedPush;
            let mut relay_url = String::new();
            let mut state_dir = None;
            let mut json_output = false;
            let mut rotate = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--host-id" | "--host-label" => {
                        i += 1;
                        host_id = args
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--host-id requires a value".to_string())?;
                    }
                    "--relay" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--relay requires a value".to_string())?;
                        relay = parse_relay(val)?;
                    }
                    "--relay-url" => {
                        i += 1;
                        relay_url = args
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--relay-url requires a URL".to_string())?;
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir = Some(PathBuf::from(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--state-dir requires a path".to_string())?,
                        ));
                    }
                    "--json" => json_output = true,
                    "--rotate" => rotate = true,
                    other => return Err(format!("unknown pair flag: {other}")),
                }
                i += 1;
            }
            Ok(Command::Pair {
                host_id,
                relay,
                relay_url,
                state_dir,
                json_output,
                rotate,
            })
        }
        "hook"
            if args
                .get(2)
                .is_some_and(|e| e == "permission-request" || e == "permission-settled") =>
        {
            let settled = args[2] == "permission-settled";
            let agent = match args[1].as_str() {
                "claude-code" => AgentProvider::ClaudeCode,
                // Codex waits for its hook, so it never leaves a request to settle.
                "codex-cli" if !settled => AgentProvider::CodexCli,
                other => return Err(format!("{} does not support {other}", args[2])),
            };
            parse_permission_hook(agent, settled, &args[3..])
        }
        "hook" => {
            let provider_raw = args.get(1).ok_or_else(|| {
                "hook requires <provider> (claude-code|codex-cli|copilot-cli|opencode)".to_string()
            })?;
            let event = args.get(2).cloned().ok_or_else(|| {
                "hook requires <event> (approval|diff|plan|done|blocked|error)".to_string()
            })?;
            let mut session_id = "default".to_string();
            let mut detail = None;
            let mut relay = PushRelayKind::UnifiedPush;
            let mut relay_url = None;
            let mut state_dir = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--session" => {
                        i += 1;
                        session_id = args
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--session requires an id".to_string())?;
                    }
                    "--detail" => {
                        i += 1;
                        detail = Some(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--detail requires text".to_string())?,
                        );
                    }
                    "--relay" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--relay requires a value".to_string())?;
                        relay = parse_relay(val)?;
                    }
                    "--relay-url" => {
                        i += 1;
                        relay_url = Some(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--relay-url requires a URL".to_string())?,
                        );
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir = Some(PathBuf::from(
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "--state-dir requires a path".to_string())?,
                        ));
                    }
                    other => return Err(format!("unknown hook flag: {other}")),
                }
                i += 1;
            }
            Ok(Command::Hook {
                provider: AgentProvider::parse(provider_raw),
                event,
                session_id,
                detail,
                relay,
                relay_url,
                state_dir,
            })
        }
        other => Err(format!(
            "unknown subcommand '{other}'. Run `kyreld --help`."
        )),
    }
}

fn parse_relay(raw: &str) -> Result<PushRelayKind, String> {
    PushRelayKind::parse(raw)
}

fn hook_event(
    provider: AgentProvider,
    event: &str,
    session_id: &str,
    detail: Option<String>,
) -> Result<CompanionEvent, String> {
    let companion_event = match event.to_ascii_lowercase().as_str() {
        "approval" | "blocked" => CompanionEvent::ApprovalRequested {
            request_id: format!("req-{session_id}"),
            provider,
            summary: detail
                .clone()
                .unwrap_or_else(|| "Agent awaiting user approval".to_string()),
            command_preview: detail,
        },
        "diff" => CompanionEvent::DiffAvailable {
            session_id: session_id.to_string(),
            provider,
            files_changed: 1,
            ref_id: format!("diff-{session_id}"),
        },
        "plan" => CompanionEvent::PlanUpdated {
            session_id: session_id.to_string(),
            provider,
            title: detail.unwrap_or_else(|| "Implementation plan updated".to_string()),
            markdown_ref_id: format!("plan-{session_id}"),
        },
        "done" | "working" | "error" | "idle" => CompanionEvent::AgentStatusChanged {
            session_id: session_id.to_string(),
            provider,
            state: AgentState::parse(event).unwrap_or(AgentState::Idle),
            detail,
        },
        other => return Err(format!("unsupported hook event '{other}'")),
    };

    Ok(companion_event)
}

/// Normalizes a coding-agent hook event into a protocol `CompanionEvent` and seals a
/// real `ML-KEM-768` + `X25519` + `ChaCha20-Poly1305` + `Ed25519` signed envelope.
pub fn build_hook_envelope(
    provider: AgentProvider,
    event: &str,
    session_id: &str,
    detail: Option<String>,
    relay: PushRelayKind,
) -> Result<(CompanionEvent, SignedHybridEnvelope), String> {
    let companion_event = hook_event(provider, event, session_id, detail)?;
    let host_kp = HybridKeypairBundle::generate("kyreld-host")?;
    let ephemeral_recipient = HybridKeypairBundle::generate("paired-device")?;
    let payload_bytes = serde_json::to_vec(&companion_event)
        .map_err(|e| format!("failed to encode companion event: {e}"))?;
    let envelope = seal_signed_envelope(
        &payload_bytes,
        &ephemeral_recipient.public_bundle(),
        &host_kp,
        1,
        now_epoch_ms(),
        DEFAULT_APPROVAL_TTL_MS,
        relay,
    )?;

    Ok((companion_event, envelope))
}

async fn execute(cmd: Command) -> Result<String, String> {
    match cmd {
        Command::Help => Ok(concat!(
            "kyreld ",
            env!("CARGO_PKG_VERSION"),
            " — Opt-in open-source (MIT OR Apache-2.0) E2EE host companion for Kyrel (kyrel.app)\n\n",
            "USAGE:\n",
            "  kyreld status\n",
            "  kyreld devices list|add|cancel|share [--socket PATH] [--state-dir DIR]\n",
            "  kyreld devices handoff ID [--tmux NAME] [--socket PATH] [--state-dir DIR]\n",
            "  kyreld devices resume|revoke ID [--socket PATH] [--state-dir DIR]\n",
            "  kyreld pair [--host-id <id>] [--relay unifiedpush|ntfy|apns|fcm] [--relay-url <url>] [--state-dir <dir>] [--json] [--rotate]\n",
            "  kyreld hook <provider> <event> [--session <id>] [--detail <text>] [--relay <kind>] [--relay-url <url>] [--state-dir <dir>]\n",
            "  kyreld hook <claude-code|codex-cli> permission-request [--socket <path>] [--state-dir <dir>] [--wait <seconds>]\n",
            "  kyreld hook claude-code permission-settled [--socket <path>] [--state-dir <dir>]\n",
            "  kyreld serve [--socket <path>] [--host-label <name>] [--production] [--relay <kind>] [--relay-url <url>] [--reply-url <url>] [--state-dir <dir>] [--check]\n\n",
            "PROVIDERS:\n",
            "  claude-code, codex-cli, copilot-cli, opencode\n"
        )
        .to_string()),
        Command::Version => Ok(format!("kyreld {}", env!("CARGO_PKG_VERSION"))),
        Command::Devices(options) => options.run().await,
        Command::Status => Ok(format!(
            "kyreld {} (opt-in open-source host companion, MIT OR Apache-2.0)\n\
             transport: SSH-tunneled 0600 unix socket (never exposes plaintext TCP)\n\
             push_e2ee: {} + {} + {}\n\
             adapters:  claude-code, codex-cli, copilot-cli, opencode\n\
             relays:    unifiedpush, ntfy, apns, fcm\n\
             state_dir: {}",
            env!("CARGO_PKG_VERSION"),
            SignedHybridEnvelope::KEM_ALG,
            SignedHybridEnvelope::AEAD_ALG,
            SignedHybridEnvelope::SIG_ALG,
            default_state_dir().display(),
        )),
        Command::Pair {
            host_id,
            relay,
            relay_url,
            state_dir,
            json_output,
            rotate,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let path = dir.join(PersistedPairingState::FILE_NAME);
            if !rotate && path.try_exists().map_err(|e| e.to_string())? {
                return Err("pairing already exists. Use kyreld devices add, or stop the daemon and run kyreld pair --rotate to replace every pairing".into());
            }
            let persisted =
                PersistedPairingState::create_new(&host_id, relay, &relay_url, now_epoch_ms())?;
            let saved_path = save_pairing_state(&dir, &persisted)?;
            let qr_utf8 = render_terminal_qr(&persisted.pair_uri)?;

            if json_output {
                serde_json::to_string_pretty(&serde_json::json!({
                    "type": "kyreld-pair-v2",
                    "host_label": persisted.host_label,
                    "relay": persisted.relay.as_str(),
                    "relay_url": persisted.relay_url,
                    "sas_code": persisted.sas_code,
                    "pair_uri": persisted.pair_uri,
                    "state_path": saved_path.display().to_string(),
                    "kem": SignedHybridEnvelope::KEM_ALG,
                    "aead": SignedHybridEnvelope::AEAD_ALG,
                    "sig": SignedHybridEnvelope::SIG_ALG,
                    "public_bundle": persisted.host_keypair.public_bundle(),
                    "qr_utf8": qr_utf8,
                }))
                .map_err(|e| format!("failed to serialize pair bundle: {e}"))
            } else {
                Ok(format!(
                    "Kyrel Companion Pairing (ML-KEM-768 + X25519 + Ed25519)\n\
                     Host:       {}\n\
                     Key ID:     {}\n\
                     Relay:      {}{}\n\
                     SAS Code:   {}  (verify this 6-digit code in Kyrel mobile)\n\
                     State File: {} (mode 0600)\n\n\
                     {}\n\n\
                     Pairing URI:\n\
                     {}",
                    persisted.host_label,
                    persisted.host_keypair.key_id,
                    persisted.relay.as_str(),
                    if persisted.relay_url.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", persisted.relay_url)
                    },
                    persisted.sas_code,
                    saved_path.display(),
                    qr_utf8,
                    persisted.pair_uri,
                ))
            }
        }
        Command::PermissionHook {
            agent,
            socket_path,
            state_dir,
            wait,
            settled,
        } => {
            let stdin = std::io::read_to_string(std::io::stdin())
                .map_err(|e| format!("cannot read hook input: {e}"))?;
            let socket = PathBuf::from(socket_path);
            let state_dir = state_dir.unwrap_or_else(default_state_dir);
            if settled {
                permission_settled(&stdin, &socket, &state_dir).await?;
                return Ok(String::new());
            }
            let output =
                permission_request(&agent, &stdin, &socket, &state_dir, wait, stopped()).await?;
            Ok(output.map(|json| json.to_string()).unwrap_or_default())
        }
        Command::Hook {
            provider,
            event,
            session_id,
            detail,
            relay,
            relay_url,
            state_dir,
        } => {
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let persisted = load_pairing_state(&dir)?;
            let (effective_relay, effective_url) = match (&persisted, relay_url) {
                (_, Some(u)) => (relay, Some(u)),
                (Some(p), None) if !p.relay_url.is_empty() => (p.relay, Some(p.relay_url.clone())),
                _ => (relay, None),
            };
            let envelopes = if let Some(p) = persisted.filter(|p| p.devices.enrolled) {
                let event = hook_event(provider, &event, &session_id, detail)?;
                let bytes = serde_json::to_vec(&event).map_err(|e| e.to_string())?;
                let now = now_epoch_ms();
                let copies = p.devices.recipients().map(|phone| {
                    seal_signed_envelope(
                        &bytes, phone, &p.host_keypair, now.max(1), now,
                        DEFAULT_APPROVAL_TTL_MS, effective_relay,
                    )
                }).collect::<Result<Vec<_>, _>>()?;
                if copies.is_empty() {
                    return Err("no active device. Check kyreld devices list".into());
                }
                copies
            } else {
                vec![build_hook_envelope(provider, &event, &session_id, detail, effective_relay)?.1]
            };
            if let Some(url) = effective_url {
                let client = PushRelayClient::new(RelayConfig::new(effective_relay, url))?;
                let mut failed = 0;
                for env in &envelopes {
                    if client.dispatch_envelope(env).await.is_err() {
                        failed += 1;
                    }
                }
                if failed != 0 {
                    return Err(format!("relay delivery failed for {failed} device(s)"));
                }
            }
            if envelopes.len() == 1 {
                serde_json::to_string(&envelopes[0])
            } else {
                serde_json::to_string(&envelopes)
            }
            .map_err(|e| format!("failed to serialize envelope: {e}"))
        }
        Command::Serve {
            socket_path,
            host_label,
            is_production_host,
            relay,
            relay_url,
            reply_url,
            state_dir,
            poll_interval_ms,
            check_only,
        } => {
            if socket_path.trim().is_empty() {
                return Err("socket path must be non-empty".to_string());
            }
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let persisted = load_pairing_state(&dir)?;

            let effective_relay = relay_url
                .as_ref()
                .map(|_| relay)
                .or_else(|| persisted.as_ref().map(|p| p.relay))
                .unwrap_or(relay);
            let effective_relay_url = relay_url.or_else(|| {
                persisted
                    .as_ref()
                    .map(|p| p.relay_url.clone())
                    .filter(|u| !u.is_empty())
            });

            if let Some(ref url) = effective_relay_url {
                let mut cfg = RelayConfig::new(effective_relay, url);
                if let Some(ref rurl) = reply_url {
                    cfg = cfg.with_reply_url(rurl);
                }
                let _ = PushRelayClient::new(cfg)?;
            }

            if check_only {
                Ok(format!(
                    "kyreld serve config OK (socket={}, host={}, prod={}, relay={}, relay_url={}, state_dir={}, e2ee={}+{}+{})",
                    socket_path,
                    host_label,
                    is_production_host,
                    effective_relay.as_str(),
                    effective_relay_url.as_deref().unwrap_or("<none>"),
                    dir.display(),
                    SignedHybridEnvelope::KEM_ALG,
                    SignedHybridEnvelope::AEAD_ALG,
                    SignedHybridEnvelope::SIG_ALG,
                ))
            } else {
                let daemon_state = if let Some(p) = persisted {
                    DaemonState::from_persisted(p, is_production_host, Some(dir))
                } else {
                    let mut fresh = DaemonState::new(host_label, is_production_host, effective_relay)?;
                    fresh.state_dir = Some(dir);
                    fresh
                };

                let mut poller_handle = None;
                let state = Arc::new(Mutex::new(daemon_state));
                if let Some(url) = effective_relay_url {
                    let mut cfg = RelayConfig::new(effective_relay, url);
                    if let Some(rurl) = reply_url {
                        cfg = cfg.with_reply_url(rurl);
                    }
                    let client = Arc::new(PushRelayClient::new(cfg)?);
                    {
                        state.lock().await.set_relay_client(Arc::clone(&client));
                    }
                    poller_handle = Some(client.spawn_reply_poller(
                        Arc::clone(&state),
                        Duration::from_millis(poll_interval_ms),
                    ));
                }

                let listener = bind_restricted_unix_listener(&PathBuf::from(&socket_path)).await?;
                eprintln!(
                    "kyreld listening on unix://{} (0600, relay={})",
                    socket_path,
                    effective_relay.as_str()
                );
                serve_listener(listener, state).await;
                if let Some(handle) = poller_handle {
                    handle.abort();
                }
                Ok(String::new())
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(cmd) => match execute(cmd).await {
            Ok(output) => {
                if !output.is_empty() {
                    println!("{output}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("kyreld error: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("kyreld error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyrel_protocol::{
        ApprovalDecisionPayload, ApprovalRequestPayload, PairingUriPayload, ReplayAndExpiryGuard,
        SignedDecisionKind, open_and_verify_envelope,
    };
    use kyreld::server::{RpcRequest, RpcResponse};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parses_all_subcommands() {
        assert_eq!(parse_args(&s(&["status"])).unwrap(), Command::Status);
        assert_eq!(
            parse_args(&s(&[
                "serve",
                "--socket",
                "/run/kyreld.sock",
                "--host-label",
                "prod-01",
                "--production",
                "--relay",
                "ntfy",
                "--relay-url",
                "https://ntfy.example/kyrel",
                "--check"
            ]))
            .unwrap(),
            Command::Serve {
                socket_path: "/run/kyreld.sock".to_string(),
                host_label: "prod-01".to_string(),
                is_production_host: true,
                relay: PushRelayKind::Ntfy,
                relay_url: Some("https://ntfy.example/kyrel".to_string()),
                reply_url: None,
                state_dir: None,
                poll_interval_ms: 3_000,
                check_only: true,
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "pair",
                "--host-id",
                "dev-01",
                "--relay",
                "apns",
                "--relay-url",
                "https://relay.kyrel.app/apns"
            ]))
            .unwrap(),
            Command::Pair {
                host_id: "dev-01".to_string(),
                relay: PushRelayKind::Apns,
                relay_url: "https://relay.kyrel.app/apns".to_string(),
                state_dir: None,
                json_output: false,
                rotate: false,
            }
        );
    }

    #[test]
    fn parses_permission_hooks() {
        for (event, settled) in [("permission-request", false), ("permission-settled", true)] {
            assert_eq!(
                parse_args(&s(&["hook", "claude-code", event, "--wait", "5"])).unwrap(),
                Command::PermissionHook {
                    agent: AgentProvider::ClaudeCode,
                    socket_path: DEFAULT_SOCKET.to_string(),
                    state_dir: None,
                    wait: Duration::from_secs(5),
                    settled,
                }
            );
            assert!(parse_args(&s(&["hook", "opencode", event])).is_err());
            assert!(parse_args(&s(&["hook", "claude-code", event, "--wait"])).is_err());
        }
        assert!(matches!(
            parse_args(&s(&["hook", "codex-cli", "permission-request"])).unwrap(),
            Command::PermissionHook { agent: AgentProvider::CodexCli, wait, .. } if wait.as_secs() == 120
        ));
        assert!(parse_args(&s(&["hook", "codex-cli", "permission-settled"])).is_err());
    }

    #[tokio::test]
    async fn pair_command_persists_state_and_emits_canonical_uri_and_qr() {
        let dir = std::env::temp_dir().join(format!(
            "kyreld-pair-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let initial = Command::Pair {
            host_id: "mac-studio".to_string(),
            relay: PushRelayKind::Ntfy,
            relay_url: "https://ntfy.sh/kyrel-demo".to_string(),
            state_dir: Some(dir.clone()),
            json_output: false,
            rotate: false,
        };
        let output = execute(initial.clone())
            .await
            .expect("pair command should succeed");

        let before = std::fs::read(dir.join(PersistedPairingState::FILE_NAME)).unwrap();
        assert!(execute(initial).await.unwrap_err().contains("devices add"));
        assert_eq!(
            before,
            std::fs::read(dir.join(PersistedPairingState::FILE_NAME)).unwrap()
        );

        assert!(output.contains("SAS Code:"));
        assert!(output.contains("kyrel://pair?"));
        assert!(output.contains('█'));

        let loaded = load_pairing_state(&dir)
            .expect("state should load")
            .expect("pairing.json should exist");
        assert_eq!(loaded.host_label, "mac-studio");
        assert_eq!(loaded.relay, PushRelayKind::Ntfy);
        assert_eq!(loaded.relay_url, "https://ntfy.sh/kyrel-demo");

        let parsed = PairingUriPayload::parse_uri(&loaded.pair_uri).expect("URI must roundtrip");
        assert_eq!(parsed.sas_code, loaded.sas_code);
        assert_eq!(parsed.host_label, "mac-studio");
        assert_eq!(parsed.relay_url, "https://ntfy.sh/kyrel-demo");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let path = dir.join(PersistedPairingState::FILE_NAME);
            let mode =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&path), 0o600);
            let original = dir.join("original");
            std::fs::rename(&path, &original).unwrap();
            symlink(&original, &path).unwrap();
            let mut updated = loaded.clone();
            updated.host_label = "updated".into();
            save_pairing_state(&dir, &updated).unwrap();
            assert!(!path.is_symlink());
            assert_eq!(mode(&path), 0o600);
            assert_eq!(
                std::fs::read(original).unwrap(),
                serde_json::to_vec_pretty(&loaded).unwrap()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalizes_agent_hooks_into_real_signed_pqc_envelopes() {
        let (event, env) = build_hook_envelope(
            AgentProvider::ClaudeCode,
            "approval",
            "sess-42",
            Some("Run cargo test --workspace".to_string()),
            PushRelayKind::UnifiedPush,
        )
        .expect("hook should normalize cleanly");

        match event {
            CompanionEvent::ApprovalRequested {
                request_id,
                provider,
                ..
            } => {
                assert_eq!(request_id, "req-sess-42");
                assert_eq!(provider, AgentProvider::ClaudeCode);
            }
            _ => panic!("expected ApprovalRequested"),
        }
        assert_eq!(env.kem_algorithm, "mlkem768x25519");
        assert_eq!(env.aead_algorithm, "chacha20-poly1305");
        assert_eq!(env.sig_algorithm, "ed25519");
        assert!(env.routing_token.starts_with("rt_"));
    }

    async fn rpc_call(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        reader: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
        req: RpcRequest,
    ) -> RpcResponse {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        writer.write_all(line.as_bytes()).await.unwrap();
        let resp_line = reader.next_line().await.unwrap().unwrap();
        serde_json::from_str(&resp_line).unwrap()
    }

    #[tokio::test]
    async fn socket_startup_protects_existing_paths_and_recovers_stale_sockets() {
        let dir = std::env::temp_dir().join(format!("kys-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("s");
        std::fs::write(&path, b"keep").unwrap();
        assert!(bind_restricted_unix_listener(&path).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert!(bind_restricted_unix_listener(&path).await.is_err());
        assert!(path.is_symlink());
        std::fs::remove_file(&path).unwrap();
        let first = bind_restricted_unix_listener(&path).await.unwrap();
        assert!(bind_restricted_unix_listener(&path).await.is_err());
        // Consume the liveness probe, then verify a fresh client reaches the original listener.
        drop(first.accept().await.unwrap());
        let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
        client.write_all(b"ok").await.unwrap();
        let (mut peer, _) = first.accept().await.unwrap();
        let mut buf = [0; 2];
        tokio::io::AsyncReadExt::read_exact(&mut peer, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"ok");
        drop(first);
        drop(bind_restricted_unix_listener(&path).await.unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unix_socket_e2e_diff_plan_and_signed_pqc_approval_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!(
            "kyreld-test-{}-{}.sock",
            std::process::id(),
            now_epoch_ms()
        ));
        let state = Arc::new(Mutex::new(
            DaemonState::new("prod-cluster-1", true, PushRelayKind::UnifiedPush).unwrap(),
        ));
        let listener = bind_restricted_unix_listener(&sock_path).await.unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "unix socket MUST be owner-only 0600");
        }

        let server_task = tokio::spawn(serve_listener(listener, Arc::clone(&state)));

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();

        // 1. Pair phone with daemon over SSH-tunneled Unix socket.
        let phone_kp = HybridKeypairBundle::generate("iphone-18-pm").unwrap();
        let pair_resp = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "1".into(),
                method: "pair.register_phone".into(),
                params: serde_json::to_value(phone_kp.public_bundle()).unwrap(),
            },
        )
        .await;
        assert!(pair_resp.ok);
        let host_pub: kyrel_protocol::HybridPublicBundle = serde_json::from_value(
            pair_resp
                .result
                .unwrap()
                .get("host_public_bundle")
                .unwrap()
                .clone(),
        )
        .unwrap();

        // The owner CLI uses the running socket and an independent device fingerprint.
        let flags = |action| {
            s(&[
                "devices",
                action,
                "--socket",
                sock_path.to_str().unwrap(),
                "--state-dir",
                ".",
            ])
        };
        let listing = execute(parse_args(&flags("list")).unwrap()).await.unwrap();
        assert!(
            listing.contains(&kyreld::devices::fingerprint(&phone_kp.public_bundle()).unwrap())
        );
        assert!(!listing.contains(&phone_kp.routing_token));
        let code = execute(parse_args(&flags("add")).unwrap()).await.unwrap();
        assert!(code.contains("compare code") && code.contains('█'));
        let closed = execute(parse_args(&flags("cancel")).unwrap())
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&closed).unwrap()["registration_open"],
            false
        );

        // 2. Store & fetch structured Unified Diff and Markdown Plan.
        let raw_diff = "diff --git a/src/main.rs b/src/main.rs\n+++ b/src/main.rs\n@@ -1,2 +1,3 @@\n fn main() {\n+    println!(\"ok\");\n }\n";
        let diff_put = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "2".into(),
                method: "diff.put".into(),
                params: serde_json::json!({ "ref_id": "diff-1", "raw_diff": raw_diff }),
            },
        )
        .await;
        assert!(diff_put.ok);
        let diff_get = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "3".into(),
                method: "diff.get".into(),
                params: serde_json::json!({ "ref_id": "diff-1" }),
            },
        )
        .await;
        assert!(diff_get.ok);
        assert_eq!(diff_get.result.unwrap()["files"][0]["additions"], 1);

        let plan_put = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "4".into(),
                method: "plan.put".into(),
                params: serde_json::json!({
                    "ref_id": "plan-1",
                    "title": "Rollout",
                    "markdown": "# Rollout\n## Step 1\nVerify tests."
                }),
            },
        )
        .await;
        assert!(plan_put.ok);

        // 3. Emit approval request -> receive real ML-KEM-768+X25519+Ed25519 envelope.
        // The live listener prunes expired approvals against the system clock.
        let start = now_epoch_ms();
        let emit = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "5".into(),
                method: "approval.emit".into(),
                params: serde_json::json!({
                    "request_id": "req-deploy-7",
                    "session_id": "sess-7",
                    "provider": "claude-code",
                    "summary": "Apply production migration",
                    "command_preview": "sqlx migrate run",
                    "risk_level": 2,
                    "now_epoch_ms": start
                }),
            },
        )
        .await;
        assert!(emit.ok);
        let emit_res = emit.result.unwrap();
        let host_env: SignedHybridEnvelope =
            serde_json::from_value(emit_res["envelope"].clone()).unwrap();

        // Phone verifies host Ed25519 signature & decrypts approval request.
        let mut phone_guard = ReplayAndExpiryGuard::default();
        let opened = open_and_verify_envelope(
            &host_env,
            &phone_kp,
            &host_pub.ed25519_pk_b64,
            start + 1_000,
            &mut phone_guard,
        )
        .unwrap();
        let req_payload: ApprovalRequestPayload = serde_json::from_slice(&opened).unwrap();
        assert_eq!(req_payload.request_id, "req-deploy-7");
        assert!(!req_payload.lock_screen_approvable());

        // 4. Phone sends signed approval response with biometric unlock verified.
        let decision = ApprovalDecisionPayload {
            request_id: "req-deploy-7".into(),
            decision: SignedDecisionKind::ApproveOnce,
            comment: Some("Reviewed SQL diff".into()),
            decided_at_epoch_ms: start + 2_000,
            unlocked_in_app_biometric_verified: true,
        };
        let decision_env = seal_signed_envelope(
            &serde_json::to_vec(&decision).unwrap(),
            &host_pub,
            &phone_kp,
            1,
            start + 2_000,
            DEFAULT_APPROVAL_TTL_MS,
            PushRelayKind::UnifiedPush,
        )
        .unwrap();

        let resp_ok = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "6".into(),
                method: "approval.respond_signed".into(),
                params: serde_json::json!({
                    "envelope": decision_env,
                    "now_epoch_ms": start + 3_000
                }),
            },
        )
        .await;
        assert!(resp_ok.ok, "{:?}", resp_ok.error);

        // 5. Replaying the same signed decision envelope MUST fail!
        let replay_resp = rpc_call(
            &mut w,
            &mut lines,
            RpcRequest {
                id: "7".into(),
                method: "approval.respond_signed".into(),
                params: serde_json::json!({
                    "envelope": decision_env,
                    "now_epoch_ms": start + 4_000
                }),
            },
        )
        .await;
        assert!(!replay_resp.ok);

        server_task.abort();
        let _ = std::fs::remove_file(&sock_path);
    }
}
