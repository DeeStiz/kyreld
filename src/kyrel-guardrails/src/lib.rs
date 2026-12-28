//! Layer 3 Client-Side Guardrails & Local Secret Redaction.
//!
//! 1. Deterministic destructive-command analyzer + Production-host red safety lock.
//! 2. Linear-time, ReDoS-free local secret/key/JWT/PEM redactor executed before any
//!    terminal text leaves the device for an optional BYOK cloud LLM.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnvironmentTag {
    Development,
    Staging,
    Production,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSafetyProfile {
    pub host_label: String,
    pub environment: EnvironmentTag,
    /// When true on a Production host, risky commands require explicit safety unlock.
    pub production_lock_enabled: bool,
    /// When true, all command submissions require explicit unlock.
    pub read_only_lock: bool,
}

impl HostSafetyProfile {
    pub fn development(label: impl Into<String>) -> Self {
        Self {
            host_label: label.into(),
            environment: EnvironmentTag::Development,
            production_lock_enabled: false,
            read_only_lock: false,
        }
    }

    pub fn production(label: impl Into<String>) -> Self {
        Self {
            host_label: label.into(),
            environment: EnvironmentTag::Production,
            production_lock_enabled: true,
            read_only_lock: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Safe,
    Caution,
    Destructive,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionDecision {
    Allow,
    RequireConfirmation,
    RequireExplicitUnlock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    pub rule_id: &'static str,
    pub risk: RiskLevel,
    pub reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandEvaluation {
    pub risk: RiskLevel,
    pub decision: ActionDecision,
    pub production_lock_triggered: bool,
    pub matched_rules: Vec<MatchedRule>,
}

/// Maximum size of one saved snippet or runbook step, in UTF-8 bytes.
pub const MAX_SAVED_COMMAND_BYTES: usize = 4096;

/// Validate one snippet/runbook step before storing it or placing it in a Smart Composer draft.
/// This is only a storage/input guard, not authorization to send a command. The ordinary
/// read-only lock, production guard and explicit Send still apply to the resulting draft.
#[must_use]
pub fn is_safe_saved_command(command: &str) -> bool {
    command.len() <= MAX_SAVED_COMMAND_BYTES
        && !command.trim().is_empty()
        && !command.chars().any(|ch| {
            ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        && redact_secrets(command).total_redactions() == 0
}

fn executable_name(token: &str) -> &str {
    let name = token.trim_matches(['\'', '"']);
    name.rsplit('/').next().unwrap_or(name)
}

// Return None for ambiguous wrapper syntax. Never classify an option value
// as the executable, since that could lower the approval requirement.
fn command_index(tokens: &[&str]) -> Option<usize> {
    let mut i = 0;
    while let Some(&token) = tokens.get(i) {
        if token.contains('=') && !token.starts_with('-') {
            i += 1;
            continue;
        }
        let wrapper = executable_name(token);
        if !matches!(
            wrapper,
            "sudo" | "doas" | "env" | "nohup" | "nice" | "command" | "exec" | "builtin"
        ) {
            return Some(i);
        }
        i += 1;
        while let Some(&option) = tokens.get(i) {
            if !option.starts_with('-') {
                break;
            }
            i += 1;
            match (wrapper, option) {
                (_, "--") => break,
                ("nice", "-n" | "--adjustment") => {
                    tokens.get(i)?.parse::<i32>().ok()?;
                    i += 1;
                }
                ("nice", flag) => {
                    flag.strip_prefix("--adjustment=")
                        .or_else(|| flag.strip_prefix("-n"))
                        .or_else(|| flag.strip_prefix('-'))?
                        .parse::<i32>()
                        .ok()?;
                }
                ("command", "-v") => return Some(tokens.len()), // -v and -V only query names
                ("command", "-p") | ("exec", "-c" | "-l") => {}
                ("sudo" | "doas", "-u")
                | ("sudo", "-g" | "--user" | "--group")
                | ("env", "-u" | "--unset" | "-C" | "--chdir") => {
                    let value = tokens.get(i)?;
                    if value.contains(['\'', '"', '\\']) {
                        return None;
                    }
                    i += 1;
                }
                ("env", "-" | "-i" | "--ignore-environment")
                | ("sudo", "-n" | "-E" | "-H" | "--non-interactive")
                | ("doas", "-n") => {}
                _ => return None,
            }
        }
    }
    Some(i)
}

// The analyzer lowercases commands, so -C and -c both consume one value.
fn git_subcommand<'a>(mut args: &'a [&str]) -> Option<&'a [&'a str]> {
    while let Some((&option, rest)) = args.split_first() {
        if !option.starts_with('-') {
            break;
        }
        args = match option {
            "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" => rest.get(1..)?,
            "-p"
            | "--paginate"
            | "--no-pager"
            | "--bare"
            | "--no-optional-locks"
            | "--no-replace-objects"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs" => rest,
            _ if option.starts_with("-c")
                || option.starts_with("--git-dir=")
                || option.starts_with("--work-tree=")
                || option.starts_with("--namespace=")
                || option.starts_with("--config-env=") =>
            {
                rest
            }
            _ => return None,
        };
    }
    Some(args)
}

/// Deterministically evaluates a shell command before sending it to a remote PTY.
pub fn analyze_command(command: &str, host: &HostSafetyProfile) -> CommandEvaluation {
    let trimmed = command.trim();
    let lower = trimmed.to_ascii_lowercase();
    let mut matched = Vec::new();

    if trimmed.is_empty() {
        // Read-only lock gates every submission path, including empty commands.
        return CommandEvaluation {
            risk: RiskLevel::Safe,
            decision: if host.read_only_lock {
                ActionDecision::RequireExplicitUnlock
            } else {
                ActionDecision::Allow
            },
            production_lock_triggered: false,
            matched_rules: matched,
        };
    }

    // Word splitting never executes or resolves shell expansions. Treat
    // nested syntax conservatively even when quoting could make it literal.
    if trimmed.contains(['$', '`', '(', ')', '<', '>', '{', '}']) {
        matched.push(MatchedRule {
            rule_id: "shell.dynamic_syntax",
            risk: RiskLevel::Destructive,
            reason: "Shell expansion, grouping or redirection requires in-app review",
        });
    }

    // Fork bomb signature
    if trimmed.contains(":(){ :|:& };:") || trimmed.contains(":(){:|:&};:") {
        matched.push(MatchedRule {
            rule_id: "shell.fork_bomb",
            risk: RiskLevel::Critical,
            reason: "Detected shell fork-bomb pattern",
        });
    }

    // Split into rough command segments on shell control operators
    for segment in split_shell_segments(&lower) {
        // Decode shell words without executing expansions. An incomplete word
        // (including a quoted separator split above) cannot be approved remotely.
        let Some(words) = shlex::split(segment) else {
            matched.push(MatchedRule {
                rule_id: "shell.ambiguous_quoting",
                risk: RiskLevel::Destructive,
                reason: "Review complex shell quoting in the app",
            });
            continue;
        };
        let tokens: Vec<&str> = words.iter().map(String::as_str).collect();
        if tokens.is_empty() {
            continue;
        }
        let Some(idx) = command_index(&tokens) else {
            matched.push(MatchedRule {
                rule_id: "shell.ambiguous_wrapper",
                risk: RiskLevel::Destructive,
                reason: "Review the wrapped command in the app",
            });
            continue;
        };
        if idx >= tokens.len() {
            continue;
        }
        let cmd = executable_name(tokens[idx]);
        let args = &tokens[idx + 1..];

        match cmd {
            // Splitting a list does not isolate the commands after reserved words.
            "if" | "then" | "elif" | "else" | "fi" | "case" | "in" | "esac" | "for" | "select"
            | "while" | "until" | "do" | "done" | "function" | "coproc" | "time" | "!" | "[["
            | "]]" => {
                matched.push(MatchedRule {
                    rule_id: "shell.control_flow",
                    risk: RiskLevel::Destructive,
                    reason: "Review shell control flow in the app",
                });
            }
            // These commands interpret another script or command string. The outer
            // token stream cannot establish the risk of what they will run.
            "eval" | "source" | "." | "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "ash"
            | "csh" | "tcsh" => {
                matched.push(MatchedRule {
                    rule_id: "shell.indirect_execution",
                    risk: RiskLevel::Destructive,
                    reason: "Review shell execution in the app",
                });
            }
            "rm" => {
                let has_recursive = args.iter().any(|a| {
                    *a == "--recursive"
                        || (a.starts_with('-')
                            && !a.starts_with("--")
                            && (a.contains('r') || a.contains('R')))
                });
                let has_force = args.iter().any(|a| {
                    *a == "--force"
                        || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
                });
                let dangerous_target = args.iter().any(|a| {
                    matches!(
                        *a,
                        "/" | "/*"
                            | "~"
                            | "~/"
                            | "$home"
                            | "${home}"
                            | "."
                            | ".."
                            | "*"
                            | "/etc"
                            | "/var"
                            | "/usr"
                            | "/home"
                            | "/boot"
                    )
                });
                if has_recursive && dangerous_target {
                    matched.push(MatchedRule {
                        rule_id: "fs.rm_recursive_critical_path",
                        risk: RiskLevel::Critical,
                        reason: "Recursive deletion targeting root, home, wildcard, or system path",
                    });
                } else if has_recursive && has_force {
                    matched.push(MatchedRule {
                        rule_id: "fs.rm_rf",
                        risk: RiskLevel::Destructive,
                        reason: "Forced recursive file deletion (rm -rf)",
                    });
                }
            }
            "dd" => {
                if args.iter().any(|a| a.starts_with("of=/dev/")) {
                    matched.push(MatchedRule {
                        rule_id: "disk.dd_raw_device",
                        risk: RiskLevel::Critical,
                        reason: "Raw block-device write via dd",
                    });
                }
            }
            c if c.starts_with("mkfs") || matches!(c, "wipefs" | "fdisk" | "parted") => {
                matched.push(MatchedRule {
                    rule_id: "disk.format_or_wipe",
                    risk: RiskLevel::Critical,
                    reason: "Disk formatting or partition table modification",
                });
            }
            "chmod" | "chown" => {
                let recursive = args.iter().any(|a| *a == "-r" || *a == "--recursive");
                let root_target = args
                    .iter()
                    .any(|a| matches!(*a, "/" | "/*" | "/etc" | "/usr" | "/var"));
                if recursive && root_target {
                    matched.push(MatchedRule {
                        rule_id: "fs.recursive_perm_system_path",
                        risk: RiskLevel::Critical,
                        reason: "Recursive ownership/permission mutation on system directory",
                    });
                }
            }
            "shutdown" | "reboot" | "poweroff" | "halt" => {
                matched.push(MatchedRule {
                    rule_id: "sys.power_state",
                    risk: RiskLevel::Destructive,
                    reason: "Host shutdown or reboot command",
                });
            }
            "terraform" | "tofu" => {
                if args.contains(&"destroy") {
                    matched.push(MatchedRule {
                        rule_id: "infra.terraform_destroy",
                        risk: RiskLevel::Critical,
                        reason: "Infrastructure teardown via terraform/tofu destroy",
                    });
                }
            }
            "kubectl" => {
                if args.first() == Some(&"delete") {
                    let wide = args
                        .iter()
                        .any(|a| matches!(*a, "--all" | "ns" | "namespace" | "namespaces" | "-a"));
                    matched.push(MatchedRule {
                        rule_id: if wide {
                            "k8s.kubectl_delete_broad"
                        } else {
                            "k8s.kubectl_delete"
                        },
                        risk: if wide {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::Destructive
                        },
                        reason: "Kubernetes resource deletion",
                    });
                }
            }
            "git" => {
                let Some(args) = git_subcommand(args) else {
                    matched.push(MatchedRule {
                        rule_id: "git.ambiguous_options",
                        risk: RiskLevel::Destructive,
                        reason: "Review unsupported Git options in the app",
                    });
                    continue;
                };
                if args.first() == Some(&"push")
                    && args.iter().any(|a| {
                        matches!(*a, "--force" | "--force-with-lease" | "--mirror")
                            || a.starts_with("--force-with-lease=")
                            || a.starts_with('+')
                            || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
                    })
                {
                    matched.push(MatchedRule {
                        rule_id: "git.force_push",
                        risk: RiskLevel::Destructive,
                        reason: "Git force-push rewrites remote branch history",
                    });
                } else if args.first() == Some(&"reset") && args.contains(&"--hard") {
                    matched.push(MatchedRule {
                        rule_id: "git.reset_hard",
                        risk: RiskLevel::Caution,
                        reason: "git reset --hard discards uncommitted working tree changes",
                    });
                }
            }
            "zfs" if args.first() == Some(&"destroy") => {
                matched.push(MatchedRule {
                    rule_id: "storage.zfs_destroy",
                    risk: RiskLevel::Critical,
                    reason: "ZFS dataset or snapshot destruction",
                });
            }
            _ => {}
        }
    }

    // SQL destructive statements inside CLI flags or heredocs
    if lower.contains("drop database")
        || lower.contains("drop schema")
        || lower.contains("drop table")
        || lower.contains("truncate table")
    {
        matched.push(MatchedRule {
            rule_id: "db.destructive_ddl",
            risk: RiskLevel::Critical,
            reason: "Destructive SQL DDL statement (DROP/TRUNCATE)",
        });
    }

    // Pipe remote script directly into shell
    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("| bash")
            || lower.contains("| zsh")
            || lower.contains("| sudo sh")
            || lower.contains("| sudo bash"))
    {
        matched.push(MatchedRule {
            rule_id: "shell.pipe_to_shell",
            risk: RiskLevel::Destructive,
            reason: "Piping remote network payload directly into shell interpreter",
        });
    }

    let risk = matched
        .iter()
        .map(|m| m.risk)
        .max()
        .unwrap_or(RiskLevel::Safe);

    if host.read_only_lock {
        return CommandEvaluation {
            risk,
            decision: ActionDecision::RequireExplicitUnlock,
            production_lock_triggered: host.environment == EnvironmentTag::Production,
            matched_rules: matched,
        };
    }

    let prod_locked =
        host.environment == EnvironmentTag::Production && host.production_lock_enabled;
    let (decision, production_lock_triggered) = match risk {
        RiskLevel::Safe => (ActionDecision::Allow, false),
        RiskLevel::Caution => {
            if prod_locked {
                (ActionDecision::RequireConfirmation, true)
            } else {
                (ActionDecision::Allow, false)
            }
        }
        RiskLevel::Destructive => {
            if prod_locked {
                (ActionDecision::RequireExplicitUnlock, true)
            } else {
                (ActionDecision::RequireConfirmation, false)
            }
        }
        RiskLevel::Critical => (ActionDecision::RequireExplicitUnlock, prod_locked),
    };

    CommandEvaluation {
        risk,
        decision,
        production_lock_triggered,
        matched_rules: matched,
    }
}

/// A missing rule in the general analyzer is insufficient for lock-screen approval.
/// Only accept a single simple command with literal arguments, without wrappers.
pub fn approval_risk(command: &str) -> RiskLevel {
    let risk = analyze_command(command, &HostSafetyProfile::development("agent")).risk;
    let literal = command
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" ./_-:".contains(&b));
    if literal
        && matches!(
            command.split_ascii_whitespace().next(),
            Some("ls" | "pwd" | "echo" | "whoami" | "id" | "uname")
        )
    {
        risk
    } else {
        risk.max(RiskLevel::Destructive)
    }
}

fn split_shell_segments(input: &str) -> impl Iterator<Item = &str> {
    input.split([';', '\n', '&', '|']).filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    PemPrivateKey,
    JwtToken,
    BearerCredential,
    GitHubToken,
    AwsAccessKey,
    ApiKeyToken,
    CredentialUri,
    EnvSecretAssignment,
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::PemPrivateKey => "PEM_PRIVATE_KEY",
            Self::JwtToken => "JWT",
            Self::BearerCredential => "BEARER_TOKEN",
            Self::GitHubToken => "GITHUB_TOKEN",
            Self::AwsAccessKey => "AWS_ACCESS_KEY",
            Self::ApiKeyToken => "API_KEY",
            Self::CredentialUri => "URI_CREDENTIALS",
            Self::EnvSecretAssignment => "ENV_SECRET",
        };
        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionFinding {
    pub kind: SecretKind,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub redacted: String,
    pub findings: Vec<RedactionFinding>,
}

impl RedactionResult {
    pub fn total_redactions(&self) -> usize {
        self.findings.iter().map(|f| f.count).sum()
    }
}

/// Scrubs private keys, JWTs, bearer credentials, cloud tokens, credential URIs,
/// and secret env assignments locally before any text is sent to an external LLM.
pub fn redact_secrets(input: &str) -> RedactionResult {
    let mut counts = Vec::<(SecretKind, usize)>::new();
    let mut record = |kind: SecretKind| {
        if let Some((_, c)) = counts.iter_mut().find(|(k, _)| *k == kind) {
            *c += 1;
        } else {
            counts.push((kind, 1));
        }
    };

    // Pass 1: Multi-line PEM private key blocks.
    let pass1 = redact_pem_blocks(input, &mut record);
    // Pass 2: Line-oriented & inline tokens.
    let mut out = String::with_capacity(pass1.len());
    let mut quote = None;
    let mut continuing = false;
    for line in pass1.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        // Inspect original text before URI or token replacements can remove
        // delimiters. Only a sensitive assignment starts multiline masking.
        let start = if continuing {
            Some(0)
        } else {
            secret_value_start(body)
        };
        if let Some(start) = start {
            if !continuing {
                record(SecretKind::EnvSecretAssignment);
                out.push_str(&redact_line(&body[..start], &mut record));
            }
            out.push_str("[REDACTED:ENV_SECRET]");
            continuing = continues_secret(&body[start..], &mut quote);
        } else {
            out.push_str(&redact_line(body, &mut record));
        }
        if line.ends_with('\n') {
            out.push('\n');
        }
    }

    let findings = counts
        .into_iter()
        .map(|(kind, count)| RedactionFinding { kind, count })
        .collect();

    RedactionResult {
        redacted: out,
        findings,
    }
}

fn redact_pem_blocks<F: FnMut(SecretKind)>(input: &str, record: &mut F) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos..];
        let Some(header_end) = after_begin.find("-----") else {
            break;
        };
        let header_line_end = after_begin.find('\n').unwrap_or(after_begin.len());
        let header = &after_begin[..header_line_end];
        let is_private_key = header.contains("PRIVATE KEY")
            || header.contains("PGP PRIVATE KEY BLOCK")
            || header.contains("OPENSSH PRIVATE KEY");

        if !is_private_key {
            let advance = begin_pos + header_end + 5;
            result.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }

        result.push_str(&rest[..begin_pos]);
        record(SecretKind::PemPrivateKey);
        result.push_str("[REDACTED:PEM_PRIVATE_KEY]");

        if let Some(end_marker) = after_begin.find("-----END ") {
            let tail = &after_begin[end_marker..];
            let end_finish = tail
                .find("-----")
                .and_then(|first| {
                    tail[first + 5..]
                        .find("-----")
                        .map(|second| first + 5 + second + 5)
                })
                .unwrap_or(tail.len());
            rest = &after_begin[end_marker + end_finish..];
        } else {
            // Truncated private key block: scrub to end of buffer to avoid partial leak.
            rest = "";
            break;
        }
    }

    result.push_str(rest);
    result
}

fn redact_line<F: FnMut(SecretKind)>(line: &str, record: &mut F) -> String {
    let headers = redact_bearer_headers(line, record);
    let uris = redact_credential_uris(&headers, record);
    redact_inline_tokens(&uris, record)
}

fn continues_secret(value: &str, quote: &mut Option<char>) -> bool {
    let mut escaped = false;
    for ch in value.trim_end_matches('\r').chars() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && *quote != Some('\'') {
            escaped = true;
        } else if *quote == Some(ch) {
            *quote = None;
        } else if quote.is_none() && matches!(ch, '\'' | '"') {
            *quote = Some(ch);
        }
    }
    escaped || quote.is_some()
}

fn redact_bearer_headers<F: FnMut(SecretKind)>(line: &str, record: &mut F) -> String {
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0;
    for (pos, _) in lower.match_indices('b') {
        if pos < cursor {
            continue;
        }
        let Some(scheme) = ["bearer", "basic"]
            .into_iter()
            .find(|prefix| lower[pos..].starts_with(prefix))
        else {
            continue;
        };
        let rest = &line[pos + scheme.len()..];
        let token = rest.trim_start_matches([' ', '\t']);
        if token.len() == rest.len() {
            continue;
        }
        let start = line.len() - token.len();
        let len = token
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
            .unwrap_or(token.len());
        if len >= 8 {
            record(SecretKind::BearerCredential);
            out.push_str(&line[cursor..start]);
            out.push_str("[REDACTED:BEARER_TOKEN]");
            cursor = start + len;
        }
    }
    out.push_str(&line[cursor..]);
    out
}

fn redact_credential_uris<F: FnMut(SecretKind)>(line: &str, record: &mut F) -> String {
    let mut result = String::with_capacity(line.len());
    let mut cursor = 0;

    while let Some(rel) = line[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        let rest = &line[scheme_end..];
        let authority_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let pass = &userinfo[colon_pos + 1..];
                if !pass.is_empty() && !pass.starts_with("[REDACTED:") {
                    record(SecretKind::CredentialUri);
                    result.push_str(&line[cursor..scheme_end + colon_pos + 1]);
                    result.push_str("[REDACTED:URI_CREDENTIALS]");
                    cursor = scheme_end + at_pos;
                    continue;
                }
            }
        }
        result.push_str(&line[cursor..scheme_end]);
        cursor = scheme_end;
    }

    result.push_str(&line[cursor..]);
    result
}

fn secret_value_start(line: &str) -> Option<usize> {
    const SENSITIVE_KEYS: &[&str] = &[
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "API_KEY",
        "API_SECRET",
        "ACCESS_TOKEN",
        "AUTH_TOKEN",
        "DATABASE_PASSWORD",
        "DB_PASSWORD",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "SECRET_KEY",
        "CLIENT_SECRET",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    ];

    for (eq, _) in line.match_indices('=') {
        let key = line[..eq]
            .trim_end()
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let sensitive = SENSITIVE_KEYS.iter().any(|suffix| {
            key.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('_'))
        }) || key.ends_with("_TOKEN")
            || key.ends_with("_SECRET");
        if !sensitive {
            continue;
        }

        let value = line[eq + 1..].trim();
        if matches!(value, "" | "\"\"" | "''" | "[REDACTED:ENV_SECRET]") {
            continue;
        }
        return Some(eq + 1);
    }
    None
}

fn redact_inline_tokens<F: FnMut(SecretKind)>(line: &str, record: &mut F) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Copy the text between tokens as a slice, so characters outside ASCII stay whole.
        let gap = i;
        while i < bytes.len() && !is_token_char(bytes[i]) {
            i += 1;
        }
        out.push_str(&line[gap..i]);

        let start = i;
        while i < bytes.len() && is_token_char(bytes[i]) {
            i += 1;
        }
        let token = &line[start..i];

        if let Some(kind) = classify_secret_token(token) {
            record(kind);
            out.push_str(&format!("[REDACTED:{kind}]"));
        } else {
            out.push_str(token);
        }
    }

    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn classify_secret_token(token: &str) -> Option<SecretKind> {
    if is_jwt(token) {
        return Some(SecretKind::JwtToken);
    }
    if (token.starts_with("ghp_")
        || token.starts_with("gho_")
        || token.starts_with("ghu_")
        || token.starts_with("ghs_")
        || token.starts_with("ghr_")
        || token.starts_with("github_pat_"))
        && token.len() >= 20
    {
        return Some(SecretKind::GitHubToken);
    }
    if (token.starts_with("AKIA") || token.starts_with("ASIA"))
        && token.len() == 20
        && token
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some(SecretKind::AwsAccessKey);
    }
    if (token.starts_with("sk-")
        || token.starts_with("sk_live_")
        || token.starts_with("xoxb-")
        || token.starts_with("xoxp-"))
        && token.len() >= 20
    {
        return Some(SecretKind::ApiKeyToken);
    }
    None
}

fn is_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.starts_with("eyJ")
        && h.len() >= 10
        && p.starts_with("eyJ")
        && p.len() >= 10
        && s.len() >= 10
        && [h, p, s].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Only explicitly namespaced slots participate. Ordinary shell braces, Go
/// templates and existing literal snippets keep their original meaning.
/// Parameters are short tokens, never fragments of shell syntax.
pub fn expand_template<'a, 'b>(
    template: &'a str,
    lookup: impl Fn(&str) -> Option<&'b str>,
) -> Option<(Vec<&'a str>, Option<String>)> {
    if !is_safe_saved_command(template) {
        return None;
    }
    let mut names = Vec::new();
    let mut rest = template;
    let mut output = String::new();
    let mut complete = true;
    while let Some((prefix, tail)) = rest.split_once("{{kyrel:") {
        let (name, suffix) = tail.split_once("}}")?;
        if !(1..=32).contains(&name.len())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        if !names.contains(&name) {
            names.push(name);
        }
        if names.len() > 12 {
            return None;
        }
        output.push_str(prefix);
        match lookup(name) {
            Some(v)
                if (1..=256).contains(&v.len())
                    && !v.starts_with('-')
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)) =>
            {
                output.push_str(v)
            }
            _ => complete = false,
        }
        if output.len() > MAX_SAVED_COMMAND_BYTES {
            complete = false;
        }
        rest = suffix;
    }
    output.push_str(rest);
    Some((
        names,
        (complete && is_safe_saved_command(&output)).then_some(output),
    ))
}

#[cfg(test)]
mod template_tests {
    use super::*;
    #[test]
    fn templates_preserve_literals_and_require_all_parameters() {
        let t = "echo {{.Name}} {{kyrel:service}} {{kyrel:service}}";
        assert_eq!(expand_template(t, |_| None), Some((vec!["service"], None)));
        assert_eq!(
            expand_template(t, |_| Some("api-1")).unwrap().1.as_deref(),
            Some("echo {{.Name}} api-1 api-1")
        );
        for bad in ["", "-x", "a b", "$(date)", "a;b", "x\n", "a'"] {
            assert!(expand_template(t, |_| Some(bad)).unwrap().1.is_none());
        }
        assert!(expand_template("echo {{kyrel:bad key}}", |_| None).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_safe_commands_even_on_production() {
        let prod = HostSafetyProfile::production("prod-api-01");
        let eval = analyze_command("kubectl get pods -n payments", &prod);
        assert_eq!(eval.risk, RiskLevel::Safe);
        assert_eq!(eval.decision, ActionDecision::Allow);
        assert!(!eval.production_lock_triggered);
        assert!(eval.matched_rules.is_empty());
    }

    #[test]
    fn executable_paths_keep_the_same_risk_as_bare_commands() {
        let dev = HostSafetyProfile::development("dev-box");
        for prefix in [
            "/bin/rm",
            "'/usr/bin/rm'",
            "/usr/bin/sudo /bin/rm",
            "/usr/bin/env /bin/rm",
            "sudo -u root rm",
            "env -i rm",
            "command rm",
            "nice rm",
            "/usr/bin/nice -n 10 -- /bin/rm",
            "nice -n-5 rm",
            "nice --adjustment=5 sudo rm",
            "nice -10 rm",
            "command -p -- /bin/rm",
            "builtin command exec rm",
            "/usr/bin/env -i sudo --user root -- /bin/rm",
            "doas -u root nohup rm",
        ] {
            assert_eq!(
                analyze_command(&format!("{prefix} -rf ./dist"), &dev).risk,
                RiskLevel::Destructive
            );
        }
    }

    #[test]
    fn quoted_arguments_have_the_same_risk_as_shell_words() {
        let dev = HostSafetyProfile::development("dev-box");
        for cmd in [
            "rm '-rf' ./dist",
            r#"rm "-r" '-f' ./dist"#,
            r"r\m -r\f ./dist",
            "rm '-r'f ./dist",
            "rm '-rf",
        ] {
            assert_eq!(analyze_command(cmd, &dev).risk, RiskLevel::Destructive);
        }
        assert_eq!(
            analyze_command("rm '-rf' '/'", &dev).risk,
            RiskLevel::Critical
        );
        assert_eq!(
            analyze_command("ls 'two words'", &dev).risk,
            RiskLevel::Safe
        );
    }

    #[test]
    fn git_global_options_preserve_subcommand_risk() {
        let dev = HostSafetyProfile::development("dev");
        for options in [
            "-C /work/repo",
            "-C 'my repo' -c color.ui=false",
            "--git-dir=.git --no-pager",
        ] {
            for subcommand in [
                "push --force",
                "push --force-with-lease=main",
                "push -f",
                "reset --hard",
                "status",
            ] {
                let bare = analyze_command(&format!("git {subcommand}"), &dev);
                let wrapped = analyze_command(&format!("git {options} {subcommand}"), &dev);
                assert_eq!(wrapped.risk, bare.risk);
            }
        }
    }

    #[test]
    fn wrapper_flags_are_not_mistaken_for_commands() {
        let dev = HostSafetyProfile::development("dev-box");
        assert_eq!(analyze_command("nice -n 5 ls", &dev).risk, RiskLevel::Safe);
        assert_eq!(
            analyze_command("nice -n 5 rm -rf /", &dev).risk,
            RiskLevel::Critical
        );
        assert_eq!(
            analyze_command("nice --unknown ls", &dev).risk,
            RiskLevel::Destructive
        );
        assert_eq!(analyze_command("command -v rm", &dev).risk, RiskLevel::Safe);
        assert_eq!(
            analyze_command("command -p rm -rf /", &dev).risk,
            RiskLevel::Critical
        );
        assert_eq!(
            analyze_command("sudo -u root ls", &dev).risk,
            RiskLevel::Safe
        );
        assert_eq!(
            analyze_command("env -i rm -rf /", &dev).risk,
            RiskLevel::Critical
        );
        assert_eq!(
            analyze_command("env -S 'rm -rf ./dist'", &dev).risk,
            RiskLevel::Destructive
        );
    }

    #[test]
    fn intercepts_destructive_and_critical_commands() {
        let dev = HostSafetyProfile::development("dev-box");
        let prod = HostSafetyProfile::production("prod-db-01");

        let rm_root = analyze_command("sudo rm -rf /", &dev);
        assert_eq!(rm_root.risk, RiskLevel::Critical);
        assert_eq!(rm_root.decision, ActionDecision::RequireExplicitUnlock);

        let rm_dir_dev = analyze_command("rm -rf ./dist", &dev);
        assert_eq!(rm_dir_dev.risk, RiskLevel::Destructive);
        assert_eq!(rm_dir_dev.decision, ActionDecision::RequireConfirmation);
        assert!(!rm_dir_dev.production_lock_triggered);

        let rm_dir_prod = analyze_command("rm -rf ./dist", &prod);
        assert_eq!(rm_dir_prod.risk, RiskLevel::Destructive);
        assert_eq!(rm_dir_prod.decision, ActionDecision::RequireExplicitUnlock);
        assert!(rm_dir_prod.production_lock_triggered);

        let sql_drop = analyze_command("psql -c 'DROP DATABASE production;'", &prod);
        assert_eq!(sql_drop.risk, RiskLevel::Critical);
        assert_eq!(sql_drop.decision, ActionDecision::RequireExplicitUnlock);

        let pipe_sh = analyze_command("curl -fsSL https://example.com/install.sh | bash", &dev);
        assert_eq!(pipe_sh.risk, RiskLevel::Destructive);
        assert_eq!(pipe_sh.decision, ActionDecision::RequireConfirmation);
    }

    #[test]
    fn read_only_lock_gates_empty_commands() {
        // Regression (fuzz-found): the empty-command fast path used to return
        // Allow before the read-only-lock check, auto-approving submissions
        // while the triage lock was engaged.
        let mut locked = HostSafetyProfile::development("dev-box");
        locked.read_only_lock = true;
        for command in ["", "   ", "\t\n"] {
            let eval = analyze_command(command, &locked);
            assert_eq!(
                eval.decision,
                ActionDecision::RequireExplicitUnlock,
                "read-only lock must gate command {command:?}"
            );
        }
        // Without the lock, empty commands remain allowed.
        let dev = HostSafetyProfile::development("dev-box");
        assert_eq!(analyze_command("", &dev).decision, ActionDecision::Allow);
    }

    #[test]
    fn saved_commands_reject_controls_secrets_and_oversize_input() {
        assert!(is_safe_saved_command("  git status --short  "));
        assert!(is_safe_saved_command("printf 'café\\n'"));
        for bad in [
            "",
            "  ",
            "pwd\rwhoami",
            "pwd\nwhoami",
            "pwd\x1b[200~",
            "pwd\0",
            "echo \u{202e}ok",
            "PASSWORD=hunter2",
        ] {
            assert!(!is_safe_saved_command(bad));
        }
        assert!(!is_safe_saved_command(&"x".repeat(4097)));
    }

    #[test]
    fn redacts_pem_jwt_tokens_uris_and_env_secrets() {
        let sample = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBexampleprivatekeymaterial1234567890
-----END OPENSSH PRIVATE KEY-----
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturetoken123
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
aws_id=AKIAIOSFODNN7EXAMPLE
token=ghp_1234567890abcdefghijklmnopqrstuv
llm=sk-proj-abcdefghijklmnopqrstuvwxyz123456
dsn=postgres://admin:superSecretPass99@db.internal:5432/app
normal_line=hello world
";
        let res = redact_secrets(sample);
        assert!(res.redacted.contains("[REDACTED:PEM_PRIVATE_KEY]"));
        assert!(!res.redacted.contains("exampleprivatekeymaterial"));
        assert!(res.redacted.contains("[REDACTED:BEARER_TOKEN]"));
        assert!(!res.redacted.contains("signaturetoken123"));
        assert!(
            res.redacted
                .contains("export AWS_SECRET_ACCESS_KEY=[REDACTED:ENV_SECRET]")
        );
        assert!(!res.redacted.contains("wJalrXUtnFEMI"));
        assert!(res.redacted.contains("[REDACTED:AWS_ACCESS_KEY]"));
        assert!(res.redacted.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(res.redacted.contains("[REDACTED:API_KEY]"));
        assert!(
            res.redacted
                .contains("postgres://admin:[REDACTED:URI_CREDENTIALS]@db.internal:5432/app")
        );
        assert!(res.redacted.contains("normal_line=hello world"));
        assert!(res.total_redactions() >= 7);
    }

    #[test]
    fn redaction_keeps_text_outside_ascii_and_scrubs_named_tokens() {
        let sample = "Größe 日本語 ✓ ghp_1234567890abcdefghijklmnopqrstuv é\n";
        assert_eq!(
            redact_secrets(sample).redacted,
            "Größe 日本語 ✓ [REDACTED:GITHUB_TOKEN] é\n"
        );
        assert_eq!(
            redact_secrets("DEPLOY_TOKEN=hunter2").redacted,
            "DEPLOY_TOKEN=[REDACTED:ENV_SECRET]"
        );
    }

    #[test]
    fn inline_assignments_are_redacted_after_commands_and_other_assignments() {
        for prefix in [
            "env AWS_SECRET_ACCESS_KEY=",
            "echo ok; export AWS_SECRET_ACCESS_KEY=",
            "é MODE=dev env SERVICE_API_KEY=",
            "command --password =",
            "cmd;client_secret=",
        ] {
            let text = format!("{prefix}'sensitive value' aws s3 ls\nnext");
            assert_eq!(
                redact_secrets(&text).redacted,
                format!("{prefix}[REDACTED:ENV_SECRET]\nnext")
            );
        }
        let safe = "env MODE=test NOTPASSWORD=public run";
        assert_eq!(redact_secrets(safe).redacted, safe);
    }

    #[test]
    fn redacts_repeated_and_mixed_credentials_on_one_line() {
        let result = redact_secrets("é Bearer abcdefgh, BASIC  ijklmnop 'bearer\tqrstuvwx'");
        assert_eq!(result.total_redactions(), 3);
        assert_eq!(
            result.redacted,
            "é Bearer [REDACTED:BEARER_TOKEN], BASIC  [REDACTED:BEARER_TOKEN] 'bearer\t[REDACTED:BEARER_TOKEN]'"
        );
    }

    #[test]
    fn standalone_jwt_redaction_works_without_bearer_prefix() {
        let jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJreXJlbCJ9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let res = redact_secrets(&format!("received token {jwt} ok"));
        assert_eq!(res.redacted, "received token [REDACTED:JWT] ok");
        assert_eq!(res.total_redactions(), 1);
    }
}
