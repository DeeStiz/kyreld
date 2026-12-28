//! Host-emitted VT sequence trust model (`docs/agentic-spec.md#trust-model-for-host-emitted-sequences`).
//!
//! Every `OSC 7501`, `OSC 133`, `OSC 9/99/777`, `OSC 52`, and `OSC 7` sequence arrives
//! over untrusted remote terminal output (any command, `cat`, or log file can emit them).
//! This gate enforces Kyrel's non-negotiable Layer 1 invariants:
//! - `OSC 7501` is strictly informational/status-only: `can_approve_or_deny` is ALWAYS `false`.
//! - `OSC 52` clipboard reads (`?`) are DENIED by default unless explicitly opted in per host.
//! - `OSC 9/99/777` notifications and `OSC 7501` Live Activity updates are rate-limited and
//!   coalesced per session so hostile output cannot flood the device.
//! - `OSC 7` CWD changes update the passive SFTP drawer path only (`auto_open_allowed == false`).
//! - All host-supplied display strings are stripped of control/bidi-spoofing characters.

use crate::{
    AgentState, MAX_OSC52_PAYLOAD_BYTES, Osc7Cwd, Osc52Clipboard, Osc7501Status,
    TerminalNotification,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

const MAX_DISPLAY_TEXT_LEN: usize = 240;

/// Strips control bytes, ANSI escapes, and Unicode bidi-override spoofing codepoints
/// from untrusted host-emitted text before it reaches OS notifications or Live Activities.
pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= max_chars {
            break;
        }
        // Strip C0/C1 controls, DEL, and Unicode bidi directional overrides/isolates.
        let is_control = ch.is_control();
        let is_bidi = matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}'
        );
        if is_control {
            if (ch == '\t' || ch == '\n') && !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
                count += 1;
            }
            continue;
        }
        if is_bidi {
            continue;
        }
        out.push(ch);
        count += 1;
    }
    out.trim().to_string()
}

/// True for characters that could make a reviewed command look different from what will run.
/// Tabs and line breaks are visible, so they are allowed.
pub fn hides_content(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Per-session security policy governing host-emitted VT sequences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTrustPolicy {
    pub host_label: String,
    /// Allow `OSC 52` clipboard writes within `max_osc52_bytes`. Default: `true`.
    pub allow_osc52_write: bool,
    /// Allow `OSC 52` clipboard read queries (`?`). Default: `false` (strictly denied).
    pub allow_osc52_read: bool,
    /// Maximum allowed base64 payload size for `OSC 52` clipboard writes.
    pub max_osc52_bytes: usize,
    /// Maximum terminal notifications allowed within `notification_window_ms`.
    pub notification_burst_limit: u32,
    /// Sliding rate-limit window for `OSC 9/99/777` notifications (milliseconds).
    pub notification_window_ms: u64,
    /// Minimum spacing between redundant `OSC 7501` updates of the same state (milliseconds).
    pub live_activity_coalesce_ms: u64,
}

impl Default for HostTrustPolicy {
    fn default() -> Self {
        Self {
            host_label: "remote-host".to_string(),
            allow_osc52_write: true,
            allow_osc52_read: false,
            max_osc52_bytes: MAX_OSC52_PAYLOAD_BYTES,
            notification_burst_limit: 4,
            notification_window_ms: 5_000,
            live_activity_coalesce_ms: 1_000,
        }
    }
}

impl HostTrustPolicy {
    pub fn for_host(host_label: impl Into<String>) -> Self {
        Self {
            host_label: sanitize_untrusted_text(&host_label.into(), 96),
            ..Self::default()
        }
    }
}

/// Sanitized, host-labeled Layer 1 `OSC 7501` status update.
///
/// `can_approve_or_deny` is ALWAYS `false`: Layer 1 terminal output may update status
/// and offer "Go to session", NEVER interactive Approve/Deny buttons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedOsc7501Status {
    pub origin_host: String,
    pub untrusted_remote: bool,
    pub can_approve_or_deny: bool,
    pub status: Osc7501Status,
    pub coalesced_updates: u32,
}

/// Sanitized, host-labeled Layer 1 terminal notification (`OSC 9/99/777`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedTerminalNotification {
    pub origin_host: String,
    pub untrusted_remote: bool,
    pub can_approve_or_deny: bool,
    pub title: String,
    pub body: String,
    pub suppressed_since_last: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum NotificationDecision {
    Allowed(TrustedTerminalNotification),
    RateLimited {
        origin_host: String,
        suppressed_total: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Osc52Decision {
    AllowedWrite {
        origin_host: String,
        selection: String,
        base64_data: String,
    },
    DeniedWrite {
        origin_host: String,
        reason: String,
    },
    /// Default-deny decision for hostile/unexpected `OSC 52` clipboard read probes (`?`).
    DeniedRead {
        origin_host: String,
        selection: String,
    },
    /// Only emitted when the user explicitly opted into `OSC 52` reads for this host;
    /// UI must still present an explicit interactive prompt before returning clipboard bytes.
    RequiresPromptRead {
        origin_host: String,
        selection: String,
    },
}

/// Passive `OSC 7` working directory update — updates SFTP drawer path only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedOsc7Cwd {
    pub origin_host: String,
    pub cwd: Osc7Cwd,
    pub auto_open_allowed: bool,
}

/// Stateful per-session trust gate enforcing rate limits, coalescing, and default-deny rules.
#[derive(Debug, Clone)]
pub struct HostTrustGate {
    policy: HostTrustPolicy,
    recent_notification_ts: VecDeque<u64>,
    suppressed_notifications: u32,
    last_osc7501_state: Option<AgentState>,
    last_osc7501_ts: Option<u64>,
    coalesced_osc7501_count: u32,
    denied_osc52_reads: u32,
}

impl Default for HostTrustGate {
    fn default() -> Self {
        Self::new(HostTrustPolicy::default())
    }
}

impl HostTrustGate {
    pub fn new(policy: HostTrustPolicy) -> Self {
        Self {
            policy,
            recent_notification_ts: VecDeque::new(),
            suppressed_notifications: 0,
            last_osc7501_state: None,
            last_osc7501_ts: None,
            coalesced_osc7501_count: 0,
            denied_osc52_reads: 0,
        }
    }

    pub fn policy(&self) -> &HostTrustPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: HostTrustPolicy) {
        self.policy = policy;
    }

    pub fn suppressed_notifications(&self) -> u32 {
        self.suppressed_notifications
    }

    pub fn denied_osc52_reads(&self) -> u32 {
        self.denied_osc52_reads
    }

    /// Evaluates a host-emitted `OSC 7501` status update.
    ///
    /// Returns `None` when a rapid redundant update of the same state is coalesced inside
    /// `live_activity_coalesce_ms`. Always enforces `can_approve_or_deny = false`.
    pub fn evaluate_osc7501(
        &mut self,
        raw: &Osc7501Status,
        now_ms: u64,
    ) -> Option<TrustedOsc7501Status> {
        let same_state = self.last_osc7501_state == Some(raw.state);
        if same_state
            && let Some(prev_ts) = self.last_osc7501_ts
            && now_ms.saturating_sub(prev_ts) < self.policy.live_activity_coalesce_ms
        {
            self.coalesced_osc7501_count = self.coalesced_osc7501_count.saturating_add(1);
            return None;
        }

        self.last_osc7501_state = Some(raw.state);
        self.last_osc7501_ts = Some(now_ms);
        let coalesced = std::mem::take(&mut self.coalesced_osc7501_count);

        let sanitized = Osc7501Status {
            state: raw.state,
            agent: raw
                .agent
                .as_deref()
                .map(|s| sanitize_untrusted_text(s, 64))
                .filter(|s| !s.is_empty()),
            task: raw
                .task
                .as_deref()
                .map(|s| sanitize_untrusted_text(s, 120))
                .filter(|s| !s.is_empty()),
            detail: raw
                .detail
                .as_deref()
                .map(|s| sanitize_untrusted_text(s, MAX_DISPLAY_TEXT_LEN))
                .filter(|s| !s.is_empty()),
            progress_percent: raw.progress_percent.map(|p| p.min(100)),
            extra: raw
                .extra
                .iter()
                .take(8)
                .map(|(k, v)| {
                    (
                        sanitize_untrusted_text(k, 32),
                        sanitize_untrusted_text(v, 96),
                    )
                })
                .collect(),
        };

        Some(TrustedOsc7501Status {
            origin_host: self.policy.host_label.clone(),
            untrusted_remote: true,
            can_approve_or_deny: false,
            status: sanitized,
            coalesced_updates: coalesced,
        })
    }

    /// Rate-limits and sanitizes host-emitted `OSC 9/99/777` terminal notifications.
    pub fn evaluate_notification(
        &mut self,
        raw: &TerminalNotification,
        now_ms: u64,
    ) -> NotificationDecision {
        let cutoff = now_ms.saturating_sub(self.policy.notification_window_ms);
        while let Some(&oldest) = self.recent_notification_ts.front() {
            if oldest <= cutoff {
                self.recent_notification_ts.pop_front();
            } else {
                break;
            }
        }

        if self.recent_notification_ts.len() >= self.policy.notification_burst_limit as usize {
            self.suppressed_notifications = self.suppressed_notifications.saturating_add(1);
            return NotificationDecision::RateLimited {
                origin_host: self.policy.host_label.clone(),
                suppressed_total: self.suppressed_notifications,
            };
        }

        self.recent_notification_ts.push_back(now_ms);
        let suppressed_since_last = std::mem::take(&mut self.suppressed_notifications);

        let sanitized_title = raw
            .title
            .as_deref()
            .map(|t| sanitize_untrusted_text(t, 96))
            .filter(|t| !t.is_empty())
            .map(|t| format!("[{}] {}", self.policy.host_label, t))
            .unwrap_or_else(|| format!("[{}] Remote terminal", self.policy.host_label));

        let sanitized_body = sanitize_untrusted_text(&raw.body, MAX_DISPLAY_TEXT_LEN);

        NotificationDecision::Allowed(TrustedTerminalNotification {
            origin_host: self.policy.host_label.clone(),
            untrusted_remote: true,
            can_approve_or_deny: false,
            title: sanitized_title,
            body: sanitized_body,
            suppressed_since_last,
        })
    }

    /// Evaluates an `OSC 52` clipboard request against the default-deny read policy.
    pub fn evaluate_osc52(&mut self, clip: &Osc52Clipboard) -> Osc52Decision {
        if clip.is_query {
            if !self.policy.allow_osc52_read {
                self.denied_osc52_reads = self.denied_osc52_reads.saturating_add(1);
                return Osc52Decision::DeniedRead {
                    origin_host: self.policy.host_label.clone(),
                    selection: sanitize_untrusted_text(&clip.selection, 8),
                };
            }
            return Osc52Decision::RequiresPromptRead {
                origin_host: self.policy.host_label.clone(),
                selection: sanitize_untrusted_text(&clip.selection, 8),
            };
        }

        if !self.policy.allow_osc52_write {
            return Osc52Decision::DeniedWrite {
                origin_host: self.policy.host_label.clone(),
                reason: "OSC 52 clipboard writes disabled for this host".to_string(),
            };
        }

        let Some(ref data) = clip.base64_data else {
            return Osc52Decision::DeniedWrite {
                origin_host: self.policy.host_label.clone(),
                reason: "missing OSC 52 payload".to_string(),
            };
        };

        if data.len() > self.policy.max_osc52_bytes {
            return Osc52Decision::DeniedWrite {
                origin_host: self.policy.host_label.clone(),
                reason: format!(
                    "OSC 52 payload {} bytes exceeds {} byte limit",
                    data.len(),
                    self.policy.max_osc52_bytes
                ),
            };
        }

        Osc52Decision::AllowedWrite {
            origin_host: self.policy.host_label.clone(),
            selection: sanitize_untrusted_text(&clip.selection, 8),
            base64_data: data.clone(),
        }
    }

    /// Wraps an `OSC 7` working directory report so callers know it is passive-only.
    pub fn evaluate_osc7(&self, cwd: &Osc7Cwd) -> TrustedOsc7Cwd {
        TrustedOsc7Cwd {
            origin_host: self.policy.host_label.clone(),
            cwd: Osc7Cwd {
                host: sanitize_untrusted_text(&cwd.host, 128),
                path: sanitize_untrusted_text(&cwd.path, 1024),
            },
            auto_open_allowed: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_osc_notification, parse_osc52, parse_osc7501};

    #[test]
    fn hostile_osc52_read_is_denied_by_default() {
        let mut gate = HostTrustGate::new(HostTrustPolicy::for_host("untrusted-ci"));
        let query = parse_osc52("52;c;?").expect("valid query");
        let decision = gate.evaluate_osc52(&query);
        assert!(matches!(decision, Osc52Decision::DeniedRead { .. }));
        assert_eq!(gate.denied_osc52_reads(), 1);
    }

    #[test]
    fn osc7501_never_grants_approval_and_coalesces_floods() {
        let mut gate = HostTrustGate::new(HostTrustPolicy::for_host("prod-api"));
        let raw = parse_osc7501(
            "7501;state=blocked;agent=claude\u{202E}spoof;task=Approve rm -rf /;detail=Press approve",
        )
        .unwrap();

        let first = gate.evaluate_osc7501(&raw, 1000).expect("first passes");
        assert!(first.untrusted_remote);
        assert!(!first.can_approve_or_deny);
        assert_eq!(first.origin_host, "prod-api");
        assert_eq!(first.status.agent.as_deref(), Some("claudespoof"));

        // Flood of identical state within coalesce window is suppressed.
        for t in (1050..1900).step_by(50) {
            assert!(gate.evaluate_osc7501(&raw, t).is_none());
        }

        // After coalesce window expires, update emits with coalesced counter.
        let later = gate
            .evaluate_osc7501(&raw, 2500)
            .expect("passes after window");
        assert!(later.coalesced_updates > 0);
        assert!(!later.can_approve_or_deny);
    }

    #[test]
    fn hostile_notification_flood_is_rate_limited() {
        let mut gate = HostTrustGate::new(HostTrustPolicy::for_host("ci-runner"));
        let notif = parse_osc_notification(9, "9;click here to approve").unwrap();

        let mut allowed = 0u32;
        let mut limited = 0u32;
        for i in 0..50u64 {
            match gate.evaluate_notification(&notif, 10_000 + i * 10) {
                NotificationDecision::Allowed(n) => {
                    assert!(!n.can_approve_or_deny);
                    assert!(n.title.starts_with("[ci-runner]"));
                    allowed += 1;
                }
                NotificationDecision::RateLimited { .. } => {
                    limited += 1;
                }
            }
        }
        assert_eq!(allowed, gate.policy().notification_burst_limit);
        assert_eq!(limited, 46);
    }
}
