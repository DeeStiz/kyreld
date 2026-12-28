//! Explicit host-owner controls. Device IDs select a registration, never authenticate a CLI.
use super::{DEFAULT_SOCKET, default_state_dir, render_terminal_qr};
use kyreld::{agent_hook::DaemonClient, devices::valid_session};
use serde_json::json;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Devices {
    action: String,
    id: Option<String>,
    session: Option<String>,
    socket: PathBuf,
    state_dir: Option<PathBuf>,
}

impl Devices {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let action = args.first().map(String::as_str).unwrap_or("list");
        let mut options = Self {
            action: action.into(),
            id: None,
            session: None,
            socket: DEFAULT_SOCKET.into(),
            state_dir: None,
        };
        let mut rest = args.iter().skip(1);
        match action {
            "list" | "add" | "cancel" | "share" => {}
            "handoff" | "revoke" | "resume" => {
                let id = rest
                    .next()
                    .filter(|s| s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or("use a device fingerprint from kyreld devices list")?;
                options.id = Some(id.to_ascii_lowercase());
            }
            _ => return Err("expected list, add, cancel, revoke, handoff, resume or share".into()),
        }
        while let Some(flag) = rest.next() {
            let value = rest
                .next()
                .filter(|s| !s.is_empty())
                .ok_or("missing device option value")?;
            match flag.as_str() {
                "--socket" => options.socket = value.into(),
                "--state-dir" => options.state_dir = Some(value.into()),
                "--tmux"
                    if action == "handoff" && valid_session(value) && options.session.is_none() =>
                {
                    options.session = Some(value.clone())
                }
                _ => {
                    return Err(
                        "unknown option or invalid tmux session (use letters, numbers, _ and -)"
                            .into(),
                    );
                }
            }
        }
        Ok(options)
    }

    pub async fn run(self) -> Result<String, String> {
        use std::io::IsTerminal;
        if self.action == "resume" && !std::io::stdin().is_terminal() {
            return Err(
                "run resume from an interactive SSH terminal on the receiving device".into(),
            );
        }
        if let Some(session) = &self.session {
            let result = std::process::Command::new("tmux")
                .args(["has-session", "-t", &format!("={session}")])
                .output()
                .map_err(|_| "tmux is unavailable")?;
            if !result.status.success() {
                return Err("no matching tmux session in this account".into());
            }
        }
        let dir = self.state_dir.unwrap_or_else(default_state_dir);
        let mut client = DaemonClient::connect(&self.socket, &dir).await?;
        let response = client
            .call(
                &format!("devices.{}", self.action),
                json!({"id":self.id,"tmux":self.session}),
            )
            .await?;
        if self.action == "add" {
            let uri = response["pair_uri"].as_str().ok_or("missing pairing URI")?;
            let code = kyrel_protocol::PairingUriPayload::parse_uri(uri)?.sas_code;
            if response["sas_code"].as_str() != Some(code.as_str()) {
                return Err("pairing code mismatch".into());
            }
            let qr = render_terminal_qr(uri)?;
            return Ok(format!(
                "Scan in Kyrel, compare code {code}, then register over SSH.\nOne additional device can register within five minutes.\n{qr}"
            ));
        }
        if self.action == "resume" {
            let name = response["tmux"]
                .as_str()
                .filter(|name| valid_session(name))
                .ok_or("no valid tmux handoff")?;
            let operation = if std::env::var_os("TMUX").is_some() {
                "switch-client"
            } else {
                "attach-session"
            };
            // Exact attach only. No shell interpolation, creation or forced detachment.
            let status = std::process::Command::new("tmux")
                .args([operation, "-t", &format!("={name}")])
                .status()
                .map_err(|_| "could not start tmux. Send the handoff again")?;
            return if status.success() {
                Ok(String::new())
            } else {
                Err("tmux session unavailable. Send the handoff again".into())
            };
        }
        let mut output = serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?;
        if self.action == "handoff" && self.session.is_some() {
            output.push_str(&format!("\nOn the receiving device, connect to this account within five minutes and run kyreld devices resume {}. Use the same socket and state directory.",self.id.as_deref().unwrap_or_default()));
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_device_cli() {
        let parse =
            |s: &str| Devices::parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let id = "aaaabbbbccccddddeeeeffff";
        for bad in [
            "handoff",
            "revoke id",
            "share --tmux x",
            "add --bad value",
            "resume ../foo",
        ] {
            assert!(parse(bad).is_err());
        }
        for bad in ["-danger", "work:0", "work;echo", "=foo", "work/sub"] {
            assert!(parse(&format!("handoff {id} --tmux {bad}")).is_err());
        }
        let action = parse(&format!(
            "handoff {id} --tmux project-1 --socket /tmp/work.sock"
        ))
        .unwrap();
        assert_eq!(action.session.as_deref(), Some("project-1"));
        assert_eq!(action.socket, PathBuf::from("/tmp/work.sock"));
    }
}
