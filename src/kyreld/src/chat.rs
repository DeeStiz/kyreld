//! Reads Claude Code and Codex transcripts so the phone can show a session as a conversation.
//!
//! Read-only. Sessions are found by listing the agents' own folders, never from a path the phone
//! sends. Tool output and thinking are left out, and secrets are redacted before anything is sent.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kyrel_guardrails::redact_secrets;
use kyrel_protocol::{ChatMessage, ChatRole, ChatSession, ChatTranscript, hides_content};
use serde_json::Value;

const MAX_SESSIONS: usize = 20;
const MAX_MESSAGES: usize = 80;
const MAX_TEXT_CHARS: usize = 4_000;
const RECENT: Duration = Duration::from_secs(7 * 86_400);
/// Transcripts grow to hundreds of megabytes, so only the two ends are read. The start holds the
/// folder and the first request, which Codex writes after about 200 KB of setup.
const HEAD_BYTES: u64 = 512 * 1024;
const NEWEST_TITLE_BYTES: u64 = 64 * 1024;
const MESSAGE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Claude,
    Codex,
}

/// The most recently used sessions, newest first.
pub fn list(home: &Path) -> Vec<ChatSession> {
    files(home)
        .into_iter()
        .filter_map(|file| session(&file))
        .take(MAX_SESSIONS)
        .collect()
}

pub fn read(home: &Path, id: &str) -> Option<ChatTranscript> {
    let file = files(home).into_iter().find(|file| file.id() == id)?;
    let mut messages = Vec::new();
    for record in records(&tail(&file.path, MESSAGE_BYTES)?) {
        file.format.read(&record, &mut messages);
    }
    messages.drain(..messages.len().saturating_sub(MAX_MESSAGES));
    Some(ChatTranscript {
        session: session(&file)?,
        messages,
    })
}

impl Format {
    fn read(self, record: &Value, messages: &mut Vec<ChatMessage>) {
        match self {
            Format::Claude => claude(record, messages),
            Format::Codex => codex(record, messages),
        }
    }
}

struct Transcript {
    format: Format,
    path: PathBuf,
    modified: SystemTime,
}

impl Transcript {
    fn id(&self) -> String {
        let name = self.path.file_stem().unwrap_or_default().to_string_lossy();
        match self.format {
            Format::Claude => format!("claude-code:{name}"),
            Format::Codex => format!("codex-cli:{name}"),
        }
    }
}

/// Recent transcripts, newest first. Claude Code keeps one folder per project, Codex one per day.
fn files(home: &Path) -> Vec<Transcript> {
    let mut found = Vec::new();
    collect(
        &home.join(".claude/projects"),
        1,
        Format::Claude,
        &mut found,
    );
    collect(&home.join(".codex/sessions"), 3, Format::Codex, &mut found);
    found.sort_by_key(|file| std::cmp::Reverse(file.modified));
    found
}

fn collect(dir: &Path, depth: usize, format: Format, found: &mut Vec<Transcript>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        // `DirEntry::metadata` does not follow links, so a link cannot lead outside the folder.
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if metadata.is_dir() && depth > 0 {
            collect(&path, depth - 1, format, found);
        } else if metadata.is_file()
            && depth == 0
            && path.extension().is_some_and(|e| e == "jsonl")
            && let Ok(modified) = metadata.modified()
            && modified.elapsed().unwrap_or_default() < RECENT
        {
            found.push(Transcript {
                format,
                path,
                modified,
            });
        }
    }
}

/// Describes a session, or returns `None` for one that another agent started.
fn session(file: &Transcript) -> Option<ChatSession> {
    let mut head = Vec::new();
    File::open(&file.path)
        .and_then(|f| f.take(HEAD_BYTES).read_to_end(&mut head))
        .ok()?;
    let head = String::from_utf8_lossy(&head);
    let tail = tail(&file.path, NEWEST_TITLE_BYTES)?;
    let (mut cwd, mut title, mut messages) = (None, None, Vec::new());
    for record in records(&head).chain(records(&tail)) {
        let details = &record["payload"];
        if details["source"]["subagent"] != Value::Null {
            return None;
        }
        if messages.is_empty() {
            file.format.read(&record, &mut messages);
            messages.retain(|m| m.role == ChatRole::User);
        }
        let folder = record["cwd"].as_str().or_else(|| details["cwd"].as_str());
        cwd = folder.map(clean).or(cwd);
        title = record["customTitle"].as_str().map(clean).or(title);
    }
    let title = title.or_else(|| messages.pop().map(|first| first.text));
    let title = title.as_deref().and_then(|t| t.lines().next());
    Some(ChatSession {
        id: file.id(),
        provider: match file.format {
            Format::Claude => "Claude Code".into(),
            Format::Codex => "Codex".into(),
        },
        title: title
            .unwrap_or("Untitled session")
            .chars()
            .take(80)
            .collect(),
        cwd,
        updated_at_epoch_ms: file
            .modified
            .duration_since(UNIX_EPOCH)
            .map_or(0, |age| age.as_millis() as u64),
    })
}

/// Skips lines that are cut short or not JSON.
fn records(text: &str) -> impl Iterator<Item = Value> {
    text.lines()
        .filter_map(|line| serde_json::from_str(line).ok())
}

/// Whole lines from the end of the file.
fn tail(path: &Path, limit: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let start = file.metadata().ok()?.len().saturating_sub(limit);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let whole = if start == 0 {
        &text[..]
    } else {
        text.split_once('\n').map_or("", |(_, rest)| rest)
    };
    Some(whole.to_owned())
}

fn claude(record: &Value, messages: &mut Vec<ChatMessage>) {
    let role = match record["type"].as_str() {
        Some("user") => ChatRole::User,
        Some("assistant") => ChatRole::Assistant,
        _ => return,
    };
    if record["isMeta"] == true || record["isSidechain"] == true {
        return;
    }
    let content = &record["message"]["content"];
    if let Some(text) = content.as_str() {
        push(messages, role, text);
    }
    for block in content.as_array().into_iter().flatten() {
        match block["type"].as_str() {
            Some("text") => push(messages, role, block["text"].as_str().unwrap_or_default()),
            Some("tool_use") => tool(messages, &block["name"], &block["input"]),
            _ => {}
        }
    }
}

fn codex(record: &Value, messages: &mut Vec<ChatMessage>) {
    if record["type"] != "response_item" {
        return;
    }
    let item = &record["payload"];
    match item["type"].as_str() {
        Some("message") => {
            let role = match item["role"].as_str() {
                Some("user") => ChatRole::User,
                Some("assistant") => ChatRole::Assistant,
                _ => return,
            };
            let blocks = item["content"].as_array().into_iter().flatten();
            // Injected context arrives as separate blocks.
            let text: Vec<_> = blocks
                .filter_map(|block| block["text"].as_str())
                .filter(|text| role != ChatRole::User || !is_injected(text))
                .collect();
            push(messages, role, &text.join("\n"));
        }
        // Arguments arrive as JSON inside a string.
        Some("function_call") => {
            let input = item["arguments"].as_str().unwrap_or_default();
            let input = serde_json::from_str(input).unwrap_or(Value::Null);
            tool(messages, &item["name"], &input);
        }
        Some("custom_tool_call") => tool(messages, &item["name"], &item["input"]),
        _ => {}
    }
}

fn tool(messages: &mut Vec<ChatMessage>, name: &Value, input: &Value) {
    let name = name.as_str().unwrap_or("Tool");
    let detail = [
        "command",
        "cmd",
        "file_path",
        "path",
        "pattern",
        "query",
        "description",
    ]
    .iter()
    .find_map(|key| input[key].as_str())
    .or_else(|| input.as_str())
    .map(clean)
    .unwrap_or_default();
    let detail: String = detail
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect();
    push(messages, ChatRole::Tool, format!("{name} {detail}").trim());
}

fn push(messages: &mut Vec<ChatMessage>, role: ChatRole, text: &str) {
    if text.trim().is_empty() || (role == ChatRole::User && is_injected(text)) {
        return;
    }
    messages.push(ChatMessage {
        role,
        text: clean(text),
    });
}

/// Agents store the context they add as user messages. It opens with a bare tag of two or more words,
/// such as `<system-reminder>`, so markup and pasted text in a real request are kept.
fn is_injected(text: &str) -> bool {
    let text = text.trim_start();
    let tag = text
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .map_or("", |(tag, _)| tag.trim_start_matches('/'));
    let added = ["# AGENTS.md instructions", "<image name=", "</image>"];
    added.iter().any(|start| text.starts_with(start))
        || tag.contains(['-', '_'])
            && tag
                .chars()
                .all(|c| c.is_ascii_lowercase() || matches!(c, '-' | '_'))
}

/// Redacts before shortening, so a cut cannot hide a secret from the redactor.
fn clean(text: &str) -> String {
    let redacted = redact_secrets(text.trim()).redacted;
    let mut out: String = redacted
        .chars()
        .take(MAX_TEXT_CHARS)
        .map(|c| if hides_content(c) { '\u{fffd}' } else { c })
        .collect();
    if redacted.chars().nth(MAX_TEXT_CHARS).is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_masks_continued_assignments_until_the_value_ends() {
        for value in [
            "\\\ncredential",
            "\\\r\nfirst\\\r\ncredential",
            "'first\ncredential'",
            "\"first\\\"\ncredential\"",
            "\\\n'first\ncredential'",
        ] {
            let text = clean(&format!("before\nenv AWS_SECRET_ACCESS_KEY={value}\nafter"));
            assert!(text.starts_with("before\nenv AWS_SECRET_ACCESS_KEY=[REDACTED:ENV_SECRET]"));
            assert!(!text.contains("first") && !text.contains("credential"));
            assert!(text.ends_with("\nafter"));
        }
        assert!(!clean("PASSWORD='start\ncredential").contains("credential"));
    }

    fn write(home: &Path, path: &str, lines: &[&str]) {
        let path = home.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, lines.join("\n")).unwrap();
    }

    fn texts(chat: &ChatTranscript) -> Vec<(ChatRole, &str)> {
        chat.messages
            .iter()
            .map(|m| (m.role, &m.text[..]))
            .collect()
    }

    #[test]
    fn reads_both_agents_and_leaves_out_what_the_phone_should_not_see() {
        let home = std::env::temp_dir().join(format!("kyreld-chat-{}", std::process::id()));
        write(
            &home,
            ".claude/projects/app/one.jsonl",
            &[
                r#"{"type":"user","cwd":"/work/app","message":{"content":"Fix the build\nplease"}}"#,
                r#"{"type":"user","isMeta":true,"message":{"content":"hidden"}}"#,
                r#"{"type":"user","message":{"content":"<system-reminder>hidden</system-reminder>"}}"#,
                r#"{"type":"assistant","isSidechain":true,"message":{"content":[{"type":"text","text":"hidden"}]}}"#,
                r#"{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"hidden"},{"type":"text","text":"On it with ghp_1234567890abcdefghijklmnopqrstuv"},{"type":"tool_use","name":"Bash","input":{"command":"make\necho two"}}]}}"#,
                r#"{"type":"user","message":{"content":[{"type":"tool_result","content":"hidden"}]}}"#,
                r#"{"type":"assistant","message":{"cont"#,
            ],
        );
        write(
            &home,
            ".claude/projects/app/one/subagents/two.jsonl",
            &["{}"],
        );
        write(
            &home,
            ".codex/sessions/2026/12/27/rollout-a.jsonl",
            &[
                r#"{"type":"session_meta","payload":{"cwd":"/work/api"}}"#,
                r#"{"type":"response_item","payload":{"type":"message","role":"developer","content":[{"text":"hidden"}]}}"#,
                r##"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"text":"# AGENTS.md instructions for /work/api\nhidden"},{"text":"<environment_context>hidden</environment_context>"},{"text":"Run tests"},{"text":"twice"}]}}"##,
                r#"{"type":"response_item","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"cargo test\"}"}}"#,
            ],
        );
        let padding = "x".repeat(180);
        let command = format!("{padding} https://u:secretvalue@example.com");
        let mut messages = Vec::new();
        tool(&mut messages, &"Bash".into(), &command.into());
        assert!(!messages[0].text.contains("secretvalue"));
        write(
            &home,
            ".codex/sessions/2026/12/27/rollout-b.jsonl",
            &[r#"{"type":"session_meta","payload":{"source":{"subagent":{}}}}"#],
        );

        let sessions = list(&home);
        assert_eq!(sessions.len(), 2);
        let claude = read(&home, "claude-code:one").unwrap();
        assert_eq!(claude.session.title, "Fix the build");
        assert_eq!(claude.session.cwd.as_deref(), Some("/work/app"));
        assert_eq!(
            texts(&claude),
            [
                (ChatRole::User, "Fix the build\nplease"),
                (ChatRole::Assistant, "On it with [REDACTED:GITHUB_TOKEN]"),
                (ChatRole::Tool, "Bash make"),
            ]
        );
        let codex = read(&home, "codex-cli:rollout-a").unwrap();
        assert_eq!(codex.session.cwd.as_deref(), Some("/work/api"));
        assert_eq!(codex.session.title, "Run tests");
        assert!(read(&home, "codex-cli:rollout-b").is_none());
        assert_eq!(
            texts(&codex),
            [
                (ChatRole::User, "Run tests\ntwice"),
                (ChatRole::Tool, "exec_command cargo test"),
            ]
        );
        assert!(read(&home, "claude-code:../../secret").is_none());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn markup_and_pasted_text_in_a_request_are_kept() {
        for text in [
            "<div class=\"my-box\">",
            "<div>",
            "<my_type",
            "<pasted_content id=\"a\">",
        ] {
            assert!(!is_injected(text), "{text}");
        }
        for text in ["<system-reminder>x", " <environment_context>x", "</image>"] {
            assert!(is_injected(text), "{text}");
        }
    }

    #[test]
    fn a_long_transcript_is_read_from_its_end() {
        let path = std::env::temp_dir().join(format!("kyreld-tail-{}", std::process::id()));
        fs::write(&path, "first line\nsecond é\nthird").unwrap();
        assert_eq!(tail(&path, 1_000).unwrap(), "first line\nsecond é\nthird");
        assert_eq!(tail(&path, 9).unwrap(), "third");
        fs::remove_file(path).unwrap();
    }
}
