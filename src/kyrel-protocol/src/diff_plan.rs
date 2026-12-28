//! Structured Unified Diff & Markdown Plan schemas shared between `kyreld`, `kyrel-ffi`,
//! Apple SwiftUI, and Android Jetpack Compose native companion viewers.
//!
//! Enables syntax-highlighted hunk folding and tap-to-quote `file:line` insertion directly
//! into Kyrel's Smart Composer Bar.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub text: String,
}

impl DiffLine {
    /// Formats a tap-to-quote reference (`path:line`) for insertion into the Smart Composer Bar.
    pub fn quote_reference(&self, file_path: &str) -> String {
        let line_no = self.new_line.or(self.old_line).unwrap_or(1);
        format!("{file_path}:{line_no}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub header: String,
    pub old_start: u32,
    pub new_start: u32,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFile {
    pub path: String,
    pub additions: u32,
    pub deletions: u32,
    pub hunks: Vec<DiffHunk>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedDiffDocument {
    pub ref_id: String,
    pub summary: String,
    pub files: Vec<DiffFile>,
}

// Git escapes non-ASCII filenames one byte at a time, not one character.
fn quoted_path(raw: &str) -> Option<(String, &str)> {
    let mut bytes = raw.strip_prefix('"')?.bytes();
    let mut decoded = Vec::new();
    while let Some(b) = bytes.next() {
        match b {
            b'"' => {
                return Some((
                    String::from_utf8(decoded).ok()?,
                    &raw[raw.len() - bytes.len()..],
                ));
            }
            b'\\' => decoded.push(match bytes.next()? {
                c @ (b'"' | b'\\') => c,
                a @ b'0'..=b'3' => {
                    let b @ b'0'..=b'7' = bytes.next()? else {
                        return None;
                    };
                    let c @ b'0'..=b'7' = bytes.next()? else {
                        return None;
                    };
                    (a - b'0') * 64 + (b - b'0') * 8 + (c - b'0')
                }
                // Keep control characters escaped in composer references.
                _ => return None,
            }),
            c => decoded.push(c),
        }
    }
    None
}

fn git_path(raw: &str, prefix: &str) -> String {
    let decoded = quoted_path(raw);
    let name = match &decoded {
        Some((path, "")) if !path.chars().any(crate::trust::hides_content) => path.as_str(),
        _ => raw,
    };
    name.strip_prefix(prefix).unwrap_or(name).to_owned()
}

/// Parses standard `git diff` / unified diff output into structured files, hunks, and line numbers.
pub fn parse_unified_diff(ref_id: impl Into<String>, raw_diff: &str) -> UnifiedDiffDocument {
    let mut files: Vec<DiffFile> = Vec::new();
    let mut current_file: Option<DiffFile> = None;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut old_path = None;
    let mut old_ln = 0u32;
    let mut new_ln = 0u32;
    let mut remaining = (0u32, 0u32);

    let flush_hunk = |file: &mut Option<DiffFile>, hunk: &mut Option<DiffHunk>| {
        if let (Some(f), Some(h)) = (file.as_mut(), hunk.take()) {
            f.hunks.push(h);
        }
    };
    let flush_file =
        |files: &mut Vec<DiffFile>, file: &mut Option<DiffFile>, hunk: &mut Option<DiffHunk>| {
            flush_hunk(file, hunk);
            if let Some(f) = file.take() {
                files.push(f);
            }
        };

    for line in raw_diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(&mut files, &mut current_file, &mut current_hunk);
            old_path = None;
            let destination = if rest.starts_with('"') {
                quoted_path(rest).map(|(_, tail)| tail.trim_start())
            } else {
                rest.split_once(" \"b/")
                    .map(|(old, _)| &rest[old.len() + 1..])
                    .or_else(|| {
                        rest.split_once(" b/")
                            .map(|(old, _)| &rest[old.len() + 1..])
                    })
                    .or_else(|| rest.split_once(' ').map(|(_, new)| new))
            };
            let path = git_path(destination.unwrap_or("unknown"), "b/");
            current_file = Some(DiffFile {
                path,
                additions: 0,
                deletions: 0,
                hunks: Vec::new(),
            });
        } else if current_hunk.is_none()
            && let Some(rest) = line.strip_prefix("+++ ")
        {
            let path = git_path(rest.split('\t').next().unwrap_or(rest), "b/");
            // Plain unified deletions have no Git preamble or destination.
            let old = old_path.take();
            let path = if path == "/dev/null" {
                let Some(old) = old else { continue };
                git_path(old, "a/")
            } else {
                path
            };
            if path != "/dev/null" {
                if let Some(ref mut f) = current_file {
                    f.path = path;
                } else {
                    current_file = Some(DiffFile {
                        path,
                        additions: 0,
                        deletions: 0,
                        hunks: Vec::new(),
                    });
                }
            }
        } else if current_hunk.is_none()
            && let Some(rest) = line.strip_prefix("--- ")
        {
            if current_file
                .as_ref()
                .is_some_and(|file| !file.hunks.is_empty())
            {
                flush_file(&mut files, &mut current_file, &mut current_hunk);
            }
            old_path = Some(rest.split('\t').next().unwrap_or(rest));
        } else if line.starts_with("@@ ") {
            flush_hunk(&mut current_file, &mut current_hunk);
            let mut ranges = line.split_whitespace().skip(1).map(parse_hunk_range);
            let (os, old_count) = ranges.next().unwrap_or((1, 1));
            let (ns, new_count) = ranges.next().unwrap_or((1, 1));
            remaining = (old_count, new_count);
            old_ln = os;
            new_ln = ns;
            current_hunk = Some(DiffHunk {
                header: line.to_string(),
                old_start: os,
                new_start: ns,
                lines: Vec::new(),
            });
        } else if let Some(ref mut hunk) = current_hunk {
            if let Some(added) = line.strip_prefix('+') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Added,
                    old_line: None,
                    new_line: Some(new_ln),
                    text: added.to_string(),
                });
                remaining.1 = remaining.1.saturating_sub(1);
                new_ln = new_ln.saturating_add(1);
                if let Some(ref mut f) = current_file {
                    f.additions = f.additions.saturating_add(1);
                }
            } else if let Some(removed) = line.strip_prefix('-') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Removed,
                    old_line: Some(old_ln),
                    new_line: None,
                    text: removed.to_string(),
                });
                remaining.0 = remaining.0.saturating_sub(1);
                old_ln = old_ln.saturating_add(1);
                if let Some(ref mut f) = current_file {
                    f.deletions = f.deletions.saturating_add(1);
                }
            } else if let Some(ctx) = line.strip_prefix(' ') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Context,
                    old_line: Some(old_ln),
                    new_line: Some(new_ln),
                    text: ctx.to_string(),
                });
                remaining.0 = remaining.0.saturating_sub(1);
                old_ln = old_ln.saturating_add(1);
                remaining.1 = remaining.1.saturating_sub(1);
                new_ln = new_ln.saturating_add(1);
            }
        }
        if current_hunk.is_some() && remaining == (0, 0) {
            flush_hunk(&mut current_file, &mut current_hunk);
        }
    }

    flush_file(&mut files, &mut current_file, &mut current_hunk);
    let total_add: u32 = files.iter().map(|f| f.additions).sum();
    let total_del: u32 = files.iter().map(|f| f.deletions).sum();
    let summary = format!("{} files (+{}, -{})", files.len(), total_add, total_del);

    UnifiedDiffDocument {
        ref_id: ref_id.into(),
        summary,
        files,
    }
}

fn parse_hunk_range(token: &str) -> (u32, u32) {
    let mut parts = token.trim_start_matches(['-', '+']).split(',');
    let mut number = || parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
    (number(), number())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSection {
    pub index: usize,
    pub heading: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownPlanDocument {
    pub ref_id: String,
    pub title: String,
    pub markdown: String,
    pub sections: Vec<PlanSection>,
}

/// Splits a Markdown implementation plan into reviewable heading sections.
pub fn parse_markdown_plan(
    ref_id: impl Into<String>,
    fallback_title: impl Into<String>,
    markdown: &str,
) -> MarkdownPlanDocument {
    let mut title = fallback_title.into();
    let mut sections = Vec::new();
    let mut cur_heading = String::new();
    let mut cur_body = Vec::new();

    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(h1) = trimmed.strip_prefix("# ") {
            title = h1.trim().to_string();
        } else if let Some(h2) = trimmed
            .strip_prefix("## ")
            .or_else(|| trimmed.strip_prefix("### "))
        {
            if !cur_heading.is_empty() || !cur_body.is_empty() {
                sections.push(PlanSection {
                    index: sections.len(),
                    heading: if cur_heading.is_empty() {
                        "Overview".to_string()
                    } else {
                        std::mem::take(&mut cur_heading)
                    },
                    body: cur_body.join("\n").trim().to_string(),
                });
                cur_body.clear();
            }
            cur_heading = h2.trim().to_string();
        } else {
            cur_body.push(line);
        }
    }

    if !cur_heading.is_empty() || !cur_body.is_empty() {
        sections.push(PlanSection {
            index: sections.len(),
            heading: if cur_heading.is_empty() {
                "Overview".to_string()
            } else {
                cur_heading
            },
            body: cur_body.join("\n").trim().to_string(),
        });
    }

    MarkdownPlanDocument {
        ref_id: ref_id.into(),
        title,
        markdown: markdown.to_string(),
        sections,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_quoted_paths_decode_before_building_references() {
        let headers = r#"diff --git "a/caf\303\251 file.txt" "b/caf\303\251 file.txt""#;
        let doc = parse_unified_diff("fallback", headers);
        assert_eq!(doc.files[0].path, "café file.txt");
        let raw = "--- /dev/null\n+++ \"b/caf\\303\\251 file.txt\"\t\n@@ -0,0 +1 @@\n+hi";
        let doc = parse_unified_diff("added", raw);
        let file = &doc.files[0];
        assert_eq!(
            file.hunks[0].lines[0].quote_reference(&file.path),
            "café file.txt:1"
        );
        assert_eq!(git_path(r#""b/a\"b\\c""#, "b/"), "a\"b\\c");
        assert_eq!(git_path(r#""b/\377""#, "b/"), r#""b/\377""#);
    }

    #[test]
    fn ordinary_deletions_keep_the_old_path_and_lines() {
        let raw = "--- old.txt\told\n+++ /dev/null\tnew\n@@ -1 +0,0 @@\n-removed\n--- a/next\n+++ /dev/null\n@@ -3 +0,0 @@\n-gone";
        let doc = parse_unified_diff("deleted", raw);
        assert_eq!(doc.summary, "2 files (+0, -2)");
        assert_eq!(doc.files[0].path, "old.txt");
        assert_eq!(doc.files[1].path, "next");
        let line = &doc.files[1].hunks[0].lines[0];
        assert_eq!((line.old_line, line.new_line), (Some(3), None));
        assert_eq!(line.text, "gone");
    }

    #[test]
    fn header_like_changes_stay_in_their_hunk() {
        let raw = "--- a/one\n+++ b/one\n@@ -2,2 +3,2 @@\n--- old\n+++ new\n keep\n--- a/two\n+++ b/two\n@@ -0,0 +1 @@\n+next";
        let doc = parse_unified_diff("headers", raw);
        assert_eq!(doc.files.len(), 2);
        let first = &doc.files[0];
        assert_eq!(first.path, "one");
        assert_eq!((first.additions, first.deletions), (1, 1));
        let lines = &first.hunks[0].lines;
        assert_eq!(lines[0].text, "-- old");
        assert_eq!(lines[1].text, "++ new");
        assert_eq!((lines[2].old_line, lines[2].new_line), (Some(3), Some(4)));
        assert_eq!(doc.files[1].path, "two");
        assert_eq!(doc.files[1].additions, 1);
    }

    #[test]
    fn parses_git_unified_diff_and_generates_file_line_quotes() {
        let raw = "\
diff --git a/src/auth.rs b/src/auth.rs
index 1111111..2222222 100644
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -10,3 +10,4 @@ fn verify() {
     let ok = true;
-    return false;
+    assert!(ok);
+    return ok;
 }
";
        let doc = parse_unified_diff("diff-1", raw);
        assert_eq!(doc.files.len(), 1);
        assert_eq!(doc.files[0].path, "src/auth.rs");
        assert_eq!(doc.files[0].additions, 2);
        assert_eq!(doc.files[0].deletions, 1);
        let added = &doc.files[0].hunks[0].lines[2];
        assert_eq!(added.kind, DiffLineKind::Added);
        assert_eq!(added.new_line, Some(11));
        assert_eq!(added.quote_reference(&doc.files[0].path), "src/auth.rs:11");
    }

    #[test]
    fn parses_markdown_plan_sections() {
        let md = "# Phase 5 Plan\n## Crypto\nUse ML-KEM-768.\n## Rollout\nShip canary.\n";
        let plan = parse_markdown_plan("plan-1", "Fallback", md);
        assert_eq!(plan.title, "Phase 5 Plan");
        assert_eq!(plan.sections.len(), 2);
        assert_eq!(plan.sections[0].heading, "Crypto");
        assert_eq!(plan.sections[1].heading, "Rollout");
    }
}
