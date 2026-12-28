//! Claude Code and Codex `PermissionRequest` hook: ask the paired phone, then answer the waiting agent.
//!
//! Only a decision signed by the paired phone produces output. Every other outcome returns `None`,
//! so the hook prints nothing and the agent keeps its normal local permission prompt.

use crate::server::{RpcRequest, RpcResponse};
use kyrel_guardrails::{RiskLevel, approval_risk};
use kyrel_protocol::{AgentProvider, ApprovalDecisionPayload, SignedDecisionKind, hides_content};
use serde::Deserialize;
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::Instant;

/// Requests above this size stay on the host, so a phone never approves text it cannot show whole.
pub const MAX_PREVIEW_BYTES: usize = 4 * 1024;

/// How long to wait for the phone unless `--wait` says otherwise.
///
/// Claude Code shows its own prompt meanwhile, so this only leaves time to withdraw the request
/// before its 600 s hook timeout. Codex holds its prompt until the hook ends, so someone at the
/// keyboard has to sit through this wait.
pub fn default_wait(agent: &AgentProvider) -> Duration {
    Duration::from_secs(match agent {
        AgentProvider::CodexCli => 120,
        _ => 540,
    })
}

const POLL_INTERVAL: Duration = Duration::from_millis(500);
const RPC_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Deserialize)]
struct PermissionRequest {
    session_id: String,
    #[serde(default)]
    cwd: String,
    hook_event_name: String,
    tool_name: String,
    #[serde(default)]
    tool_input: Value,
}

#[derive(Debug, PartialEq, Eq)]
struct ApprovalPrompt {
    session_id: String,
    summary: String,
    command_preview: String,
    risk_level: u8,
}

/// The exact command or patch, or the full input of any other tool.
fn preview(tool_name: &str, tool_input: &Value) -> Result<String, String> {
    if matches!(tool_name, "Bash" | "apply_patch") {
        return tool_input
            .get("command")
            .and_then(Value::as_str)
            .filter(|c| !c.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("{tool_name} request has no command"));
    }
    serde_json::to_string_pretty(tool_input).map_err(|e| format!("cannot show tool input: {e}"))
}

/// Builds the phone prompt, or explains why this request must be answered on the host.
fn approval_prompt(agent: &AgentProvider, stdin: &str) -> Result<ApprovalPrompt, String> {
    let request: PermissionRequest =
        serde_json::from_str(stdin).map_err(|e| format!("invalid hook input: {e}"))?;
    if request.hook_event_name != "PermissionRequest" {
        return Err(format!(
            "unsupported hook event '{}'",
            request.hook_event_name
        ));
    }
    // These tools need an answer or a plan review, which approve/deny cannot express.
    if matches!(
        request.tool_name.as_str(),
        "AskUserQuestion" | "ExitPlanMode"
    ) {
        return Err(format!("{} needs a local answer", request.tool_name));
    }

    let command_preview = preview(&request.tool_name, &request.tool_input)?;
    // Codex asks to run some commands without its sandbox, so approving allows more than usual.
    let unsandboxed = request.tool_input["sandbox_permissions"]
        .as_str()
        .is_some_and(|p| p != "use_default");
    let risk = if request.tool_name == "Bash" && !unsandboxed {
        approval_risk(&command_preview)
    } else {
        // File edits and MCP calls have no command analysis, so require an unlocked review too.
        RiskLevel::Destructive
    };
    let name = match agent {
        AgentProvider::CodexCli => "Codex",
        _ => "Claude Code",
    };
    let place = if unsandboxed {
        " outside the sandbox"
    } else {
        ""
    };
    let summary = format!("{name}: {}{place} in {}", request.tool_name, request.cwd);
    if command_preview.len() + summary.len() > MAX_PREVIEW_BYTES {
        return Err("request is too large to review on a phone".to_string());
    }
    if command_preview
        .chars()
        .chain(summary.chars())
        .any(hides_content)
    {
        return Err("request contains hidden or control characters".to_string());
    }
    Ok(ApprovalPrompt {
        session_id: request.session_id,
        summary,
        command_preview,
        risk_level: risk as u8,
    })
}

fn hook_output(decision: &ApprovalDecisionPayload) -> Value {
    let decision = match decision.decision {
        SignedDecisionKind::Approve | SignedDecisionKind::ApproveOnce => {
            json!({ "behavior": "allow" })
        }
        SignedDecisionKind::Deny | SignedDecisionKind::RejectWithComment => json!({
            "behavior": "deny",
            "message": decision.comment.as_deref().unwrap_or("Denied from Kyrel"),
        }),
    };
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": decision,
        }
    })
}

pub struct DaemonClient {
    writer: OwnedWriteHalf,
    lines: Lines<BufReader<OwnedReadHalf>>,
}

impl DaemonClient {
    /// Connects only to a daemon run by the user who owns `state_dir`. The default socket is in
    /// `/tmp`, where another local account could otherwise answer in the daemon's place.
    pub async fn connect(socket: &Path, state_dir: &Path) -> Result<Self, String> {
        let owner = std::fs::metadata(state_dir)
            .map_err(|e| format!("cannot read '{}': {e}", state_dir.display()))?
            .uid();
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|e| format!("cannot reach kyreld at '{}': {e}", socket.display()))?;
        let peer = stream
            .peer_cred()
            .map_err(|e| format!("cannot identify kyreld: {e}"))?
            .uid();
        if peer != owner {
            return Err(format!(
                "kyreld socket belongs to uid {peer}, expected {owner}"
            ));
        }
        let (reader, writer) = stream.into_split();
        Ok(Self {
            writer,
            lines: BufReader::new(reader).lines(),
        })
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let request = RpcRequest {
            id: method.to_string(),
            method: method.to_string(),
            params,
        };
        let mut line = serde_json::to_string(&request).map_err(|e| e.to_string())?;
        line.push('\n');
        let reply = tokio::time::timeout(RPC_TIMEOUT, async {
            self.writer.write_all(line.as_bytes()).await?;
            self.lines.next_line().await
        })
        .await
        .map_err(|_| format!("{method} timed out"))?
        .map_err(|e| format!("{method} failed: {e}"))?
        .ok_or_else(|| format!("kyreld closed during {method}"))?;
        let response: RpcResponse =
            serde_json::from_str(&reply).map_err(|e| format!("invalid {method} reply: {e}"))?;
        if !response.ok {
            return Err(response.error.unwrap_or_else(|| format!("{method} failed")));
        }
        Ok(response.result.unwrap_or(Value::Null))
    }
}

fn decision_in(result: &Value) -> Result<Option<ApprovalDecisionPayload>, String> {
    serde_json::from_value(result["decision"].clone())
        .map_err(|e| format!("invalid approval decision: {e}"))
}

/// Sends one permission request to the paired phone and waits for its decision.
///
/// `cancelled` resolves when the agent stops waiting. The request is then withdrawn so a late tap
/// cannot appear to approve something.
pub async fn permission_request(
    agent: &AgentProvider,
    stdin: &str,
    socket: &Path,
    state_dir: &Path,
    wait: Duration,
    cancelled: impl Future<Output = ()>,
) -> Result<Option<Value>, String> {
    let prompt = approval_prompt(agent, stdin)?;
    let mut daemon = DaemonClient::connect(socket, state_dir).await?;
    let deadline = Instant::now() + wait;
    let emitted = daemon
        .call(
            "approval.emit",
            json!({
                "session_id": prompt.session_id,
                "provider": agent.as_str(),
                "summary": prompt.summary,
                "command_preview": prompt.command_preview,
                "risk_level": prompt.risk_level,
            }),
        )
        .await?;
    let request_id = emitted["request"]["request_id"]
        .as_str()
        .ok_or("kyreld returned no request ID")?;
    let lookup = json!({ "request_id": request_id });

    if !emitted["envelope"].is_null() {
        tokio::pin!(cancelled);
        while Instant::now() < deadline {
            let result = daemon.call("approval.decision", lookup.clone()).await?;
            if let Some(decision) = decision_in(&result)? {
                return Ok(Some(hook_output(&decision)));
            }
            if result["pending"] != true {
                return Ok(None);
            }
            tokio::select! {
                () = &mut cancelled => break,
                () = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
    }
    // A decision that lands between the last poll and this call still counts.
    let withdrawn = daemon.call("approval.withdraw", lookup).await?;
    Ok(decision_in(&withdrawn)?.as_ref().map(hook_output))
}

/// Withdraws requests answered on the host. Claude Code leaves a waiting `PermissionRequest` hook
/// running after a local answer, so the phone would otherwise keep offering a dead request.
///
/// Tool events withdraw the matching request. Turn and session events withdraw all of them.
pub async fn permission_settled(
    stdin: &str,
    socket: &Path,
    state_dir: &Path,
) -> Result<(), String> {
    let event: Value =
        serde_json::from_str(stdin).map_err(|e| format!("invalid hook input: {e}"))?;
    let session_id = event["session_id"].as_str().ok_or("missing session_id")?;
    let mut params = json!({ "session_id": session_id });
    if let Some(tool_name) = event["tool_name"].as_str() {
        params["command_preview"] = preview(tool_name, &event["tool_input"])?.into();
    }
    // Requests live in the daemon's memory, so without a daemon there is nothing to withdraw.
    if UnixStream::connect(socket).await.is_err() {
        return Ok(());
    }
    DaemonClient::connect(socket, state_dir)
        .await?
        .call("approval.settle", params)
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{PushRelayClient, RelayConfig};
    use crate::server::{DaemonState, bind_restricted_unix_listener, serve_listener};
    use kyrel_protocol::{
        DEFAULT_APPROVAL_TTL_MS, HybridKeypairBundle, PushRelayKind, seal_signed_envelope,
    };
    use std::future::pending;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::Mutex;

    fn input(tool: &str, tool_input: Value) -> String {
        json!({
            "session_id": "s1", "cwd": "/work", "hook_event_name": "PermissionRequest",
            "tool_name": tool, "tool_input": tool_input,
        })
        .to_string()
    }

    struct Fixture {
        dir: PathBuf,
        socket: PathBuf,
        state: Arc<Mutex<DaemonState>>,
        phone: HybridKeypairBundle,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Fixture {
        async fn new(paired: bool) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("kyh-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("k.sock");
            let mut daemon = DaemonState::new("dev", false, PushRelayKind::Ntfy).unwrap();
            let phone = HybridKeypairBundle::generate("phone").unwrap();
            if paired {
                daemon.pair_phone(phone.public_bundle()).unwrap();
            }
            let state = Arc::new(Mutex::new(daemon));
            let listener = bind_restricted_unix_listener(&socket).await.unwrap();
            let server = tokio::spawn(serve_listener(listener, Arc::clone(&state)));
            Self {
                dir,
                socket,
                state,
                phone,
                server,
            }
        }

        async fn ask(&self, stdin: &str, wait: Duration) -> Result<Option<Value>, String> {
            permission_request(
                &AgentProvider::ClaudeCode,
                stdin,
                &self.socket,
                &self.dir,
                wait,
                pending(),
            )
            .await
        }

        /// Waits for the request to arrive, then answers as the phone would.
        async fn answer(&self, kind: SignedDecisionKind, unlocked: bool) -> Result<(), String> {
            loop {
                let now = crate::server::now_epoch_ms();
                let mut state = self.state.lock().await;
                let waiting = state.approvals.pending_requests(now);
                if let Some(request) = waiting.first() {
                    let decision = ApprovalDecisionPayload {
                        request_id: request.request_id.clone(),
                        decision: kind,
                        comment: None,
                        decided_at_epoch_ms: now,
                        unlocked_in_app_biometric_verified: unlocked,
                    };
                    let envelope = seal_signed_envelope(
                        &serde_json::to_vec(&decision).unwrap(),
                        &state.host_keypair.public_bundle(),
                        &self.phone,
                        now,
                        now,
                        DEFAULT_APPROVAL_TTL_MS,
                        PushRelayKind::Ntfy,
                    )?;
                    return state
                        .handle_signed_approval_envelope(&envelope, now)
                        .map(drop);
                }
                drop(state);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[tokio::test]
    async fn signed_decisions_reach_the_agent() {
        for (command, unlocked, kind, behavior) in [
            ("ls", false, SignedDecisionKind::ApproveOnce, "allow"),
            ("cargo test", true, SignedDecisionKind::ApproveOnce, "allow"),
            ("ls", false, SignedDecisionKind::Deny, "deny"),
        ] {
            let fixture = Fixture::new(true).await;
            let stdin = input("Bash", json!({ "command": command }));
            let (output, answered) = tokio::join!(
                fixture.ask(&stdin, Duration::from_secs(10)),
                fixture.answer(kind, unlocked)
            );
            answered.unwrap();
            let output = output.unwrap().unwrap();
            assert_eq!(
                output["hookSpecificOutput"]["decision"]["behavior"],
                behavior
            );
        }
    }

    #[tokio::test]
    async fn an_unresponsive_relay_does_not_delay_the_decision() {
        let fixture = Fixture::new(true).await;
        // Connections are queued but never answered.
        let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", relay.local_addr().unwrap());
        let client = PushRelayClient::new(RelayConfig::new(PushRelayKind::Ntfy, url)).unwrap();
        fixture
            .state
            .lock()
            .await
            .set_relay_client(Arc::new(client));
        let stdin = input("Bash", json!({ "command": "ls" }));
        let started = Instant::now();
        let (output, answered) = tokio::join!(
            fixture.ask(&stdin, Duration::from_secs(10)),
            fixture.answer(SignedDecisionKind::ApproveOnce, false)
        );
        answered.unwrap();
        assert!(output.unwrap().is_some());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn destructive_command_is_not_approved_without_unlock() {
        let fixture = Fixture::new(true).await;
        let stdin = input("Bash", json!({ "command": "rm -rf /" }));
        let (output, answered) = tokio::join!(
            fixture.ask(&stdin, Duration::from_secs(1)),
            fixture.answer(SignedDecisionKind::ApproveOnce, false)
        );
        assert!(answered.is_err());
        assert_eq!(output.unwrap(), None);
    }

    #[tokio::test]
    async fn timeout_cancellation_and_missing_phone_defer_and_withdraw() {
        let stdin = input("Bash", json!({ "command": "cargo test" }));
        for (paired, wait, cancel) in [(true, 0, false), (true, 10, true), (false, 10, false)] {
            let fixture = Fixture::new(paired).await;
            let cancelled = async move {
                if !cancel {
                    pending::<()>().await;
                }
            };
            let output = permission_request(
                &AgentProvider::CodexCli,
                &stdin,
                &fixture.socket,
                &fixture.dir,
                Duration::from_secs(wait),
                cancelled,
            )
            .await;
            assert_eq!(output.unwrap(), None);
            let state = fixture.state.lock().await;
            let now = crate::server::now_epoch_ms();
            assert!(state.approvals.pending_requests(now).is_empty());
        }
    }

    #[tokio::test]
    async fn local_answers_withdraw_only_the_settled_request() {
        let fixture = Fixture::new(true).await;
        let first = input("Bash", json!({ "command": "cargo test" }));
        let second = input("Bash", json!({ "command": "cargo build" }));
        let settle = async {
            let count = async || {
                let now = crate::server::now_epoch_ms();
                fixture
                    .state
                    .lock()
                    .await
                    .approvals
                    .pending_requests(now)
                    .len()
            };
            while count().await < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            for (event, left) in [
                (first.replace("PermissionRequest", "PostToolUse"), 1),
                (json!({ "session_id": "other" }).to_string(), 1),
                (json!({ "session_id": "s1" }).to_string(), 0),
            ] {
                permission_settled(&event, &fixture.socket, &fixture.dir)
                    .await
                    .unwrap();
                assert_eq!(count().await, left);
            }
        };
        let wait = Duration::from_secs(10);
        let (one, two, ()) = tokio::join!(
            fixture.ask(&first, wait),
            fixture.ask(&second, wait),
            settle
        );
        assert_eq!((one.unwrap(), two.unwrap()), (None, None));
    }

    #[test]
    fn requests_a_phone_cannot_review_stay_local() {
        for stdin in [
            "not json".to_string(),
            input("AskUserQuestion", json!({})),
            input("ExitPlanMode", json!({})),
            input("Bash", json!({})),
            input(
                "Bash",
                json!({ "command": "x".repeat(MAX_PREVIEW_BYTES + 1) }),
            ),
            input("Bash", json!({ "command": "echo ok\u{202e}" })),
            input("Bash", json!({ "command": "echo ok\r" })),
            input("Bash", json!({ "command": "ls" })).replace("PermissionRequest", "PreToolUse"),
        ] {
            assert!(
                approval_prompt(&AgentProvider::ClaudeCode, &stdin).is_err(),
                "{stdin}"
            );
        }
    }

    #[test]
    fn risk_comes_from_the_command_and_unknown_tools_need_unlock() {
        let risk = |tool, value| {
            approval_prompt(&AgentProvider::ClaudeCode, &input(tool, value))
                .unwrap()
                .risk_level
        };
        assert_eq!(risk("Bash", json!({ "command": "ls" })), 0);
        assert_eq!(risk("Bash", json!({ "command": "echo if then else" })), 0);
        assert!(risk("Bash", json!({ "command": "rm -rf /" })) >= 2);
        for command in [
            "rm '-rf' /tmp/project",
            r#"echo "$(rm -rf /tmp/project)""#,
            "echo \u{60}pwd\u{60}",
            "cat <(printf test)",
            "git -C /work/repo push --force",
            "sudo -u root rm -rf /tmp/project",
            "env -i rm -rf /tmp/project",
            "eval rm -rf /tmp/project",
            "builtin eval 'rm -rf /tmp/project'",
            "env bash -c 'rm -rf /tmp/project'",
            "source ./tasks.sh",
            "if true; then rm -rf /tmp/project; fi",
            "if false; then ls; elif true; then rm -rf /tmp/project; fi",
            "while true; do rm -rf /tmp/project; done",
            "for item in one two; do rm -rf /tmp/project; done",
            "! rm -rf /tmp/project",
            "time rm -rf /tmp/project",
            "nice rm -rf /tmp/project",
            "nice -n 5 rm -rf /tmp/project",
            "unknown-wrapper ls",
            "cargo test",
            "./ls",
            "ls; pwd",
            "sudo --unknown rm -rf /tmp/project",
        ] {
            assert!(risk("Bash", json!({ "command": command })) >= 2);
        }
        for separator in [" & ", "&", " && ", " || ", " | ", ";"] {
            let command = format!("true{separator}/bin/rm -rf /tmp/project");
            assert!(risk("Bash", json!({ "command": command })) >= 2);
        }
        assert_eq!(risk("Edit", json!({ "file_path": "a" })), 2);
    }

    /// Input captured from Codex 0.180.0, shortened.
    #[test]
    fn codex_requests_say_when_a_command_leaves_the_sandbox() {
        let ask =
            |tool, value| approval_prompt(&AgentProvider::CodexCli, &input(tool, value)).unwrap();
        let escalated = ask(
            "Bash",
            json!({ "command": "touch /tmp/x", "description": "Allow?", "sandbox_permissions": "require_escalated" }),
        );
        assert_eq!(escalated.command_preview, "touch /tmp/x");
        assert_eq!(
            escalated.summary,
            "Codex: Bash outside the sandbox in /work"
        );
        assert_eq!(escalated.risk_level, 2);
        let plain = ask(
            "Bash",
            json!({ "command": "ls", "sandbox_permissions": "use_default" }),
        );
        assert_eq!(
            (plain.summary.as_str(), plain.risk_level),
            ("Codex: Bash in /work", 0)
        );
        let patch = "*** Begin Patch\n*** Delete File: a\n*** End Patch";
        assert_eq!(
            ask("apply_patch", json!({ "command": patch })).command_preview,
            patch
        );
    }
}
