//! Author-side check that every changed production hunk is witnessed (#3987).
//!
//! Parses `git diff -U0 <base> <head>` (or `--patch <file>`), checks out
//! `<head>` in a verified scratch `git worktree` sharing a Cargo `target` dir,
//! verifies baseline witness tests actually execute and pass, and
//! reverse-applies each production hunk alone.
//!
//! ## Fail-closed classification rules
//! 1. Every file under `crates/<crate>/` outside Cargo's top-level
//!    `{tests, benches, examples}/` target directories (and non-`.md` docs) is
//!    treated as production — including `src/fixtures/`, `src/tests/` (unless
//!    proven `#[cfg(test)]` by AST/module-tree), and non-Rust production files
//!    (`.c`, `.h`, `.s`, `.S`, `.ld`, `Cargo.toml`, etc.). Non-hunk structural
//!    changes (binary files, renames without hunks, mode-only changes, empty
//!    file additions/deletions) are surfaced and fail non-zero.
//! 2. Rust test-only skipping requires strict token-level AST proof on BOTH
//!    sides of the diff (base and head): no line with production tokens can
//!    share a test-only exemption, and adding `#[cfg(test)]` to a production
//!    item is retained as production.
//! 3. Rust comment/whitespace-only skipping uses `proc_macro2` + `syn` on BOTH
//!    sides so multiline string literals containing `//` are retained, and
//!    both ```` ``` ```` and `~~~` Rustdoc code fences are preserved.
//! 4. Waivers (`witness-waiver: <path>:<hunk> @<40-char-head-sha> <reason>`)
//!    are accepted only from visible Markdown (never fenced code, HTML
//!    comments, blockquotes, or indented code) and only when bound to the
//!    tested head SHA (`--pr` also verifies `headRefOid == head_sha`).
//! 5. Compilation (`--no-run --message-format=json`) is separated from test
//!    execution: `KillKind::CompileError` requires a structured rustc
//!    `compiler-message` with `level == "error"`; `KillKind::TestFailed`
//!    requires a named failing test (`test ... FAILED`); any other command
//!    failure aborts the run instead of counting as a kill.

use clap::{Args, ValueEnum};
use proc_macro2::{TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use thiserror::Error;

use crate::command::{self, CommandError, CommandOutput};
use crate::executor_census::{
    TestSpan, analyze_crate_src_map, collect_test_spans, discover_crate_src_files,
};

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Markdown,
    Json,
    Both,
}

#[derive(Args, Debug, Clone)]
pub struct WitnessHunksArgs {
    /// Git base revision for `git diff -U0 <base> <head>`.
    #[arg(long, conflicts_with = "patch")]
    pub base: Option<String>,
    /// Git head revision checked out in the scratch worktree.
    #[arg(long, default_value = "HEAD")]
    pub head: String,
    /// Optional unified diff file to test against `--head` instead of `--base`.
    #[arg(long, conflicts_with = "base")]
    pub patch: Option<PathBuf>,
    /// Cargo package(s) to test (default: packages touched by the diff).
    #[arg(short = 'p', long = "package", num_args = 1..)]
    pub packages: Vec<String>,
    /// Witness test filter(s) passed to `cargo test -- <filters...>`.
    #[arg(long = "tests", num_args = 1.., required = true)]
    pub tests: Vec<String>,
    /// Optional file containing `witness-waiver: <path>:<hunk> @<head-sha> <reason>` lines.
    #[arg(long)]
    pub waivers: Option<PathBuf>,
    /// Optional PR number whose body is fetched via `gh pr view` for waivers.
    #[arg(long)]
    pub pr: Option<u64>,
    /// Output format written to stdout.
    #[arg(long, value_enum, default_value_t = OutputFormat::Markdown)]
    pub format: OutputFormat,
    /// Optional path to also write the JSON report.
    #[arg(long)]
    pub json: Option<PathBuf>,
    /// Shared Cargo target dir (default: CARGO_TARGET_DIR or `<repo>/target`).
    #[arg(long)]
    pub target_dir: Option<PathBuf>,
    /// Extra arguments passed to `cargo test` before `--`.
    #[arg(long = "cargo-arg", allow_hyphen_values = true)]
    pub cargo_args: Vec<String>,
}

#[derive(Debug, Error)]
pub enum WitnessHunksError {
    #[error("{0} unwaived production hunk(s) survived")]
    Survived(usize),
    #[error("{0} unsupported production change(s) cannot be evaluated by hunk revert")]
    Unsupported(usize),
    #[error("{0}")]
    Msg(String),
    #[error("command failed: {0}")]
    Command(#[from] CommandError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Remove inherited `GIT_*` repository/worktree/index/config overrides so no
/// child process can ever read or mutate the caller's checkout or index.
pub(crate) fn sanitize_git_env(cmd: &mut Command) {
    for (name, _) in std::env::vars_os() {
        if let Some(s) = name.to_str()
            && s.starts_with("GIT_")
            && !matches!(s, "GIT_EXEC_PATH" | "GIT_TEMPLATE_DIR")
        {
            cmd.env_remove(&name);
        }
    }
}

fn git_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    sanitize_git_env(&mut cmd);
    cmd.arg("-C").arg(cwd).current_dir(cwd);
    cmd
}

fn git_checked<S, I>(cwd: &Path, argv: I) -> Result<CommandOutput, WitnessHunksError>
where
    S: AsRef<OsStr>,
    I: IntoIterator<Item = S>,
{
    let out = git_cmd(cwd)
        .args(argv)
        .output()
        .map_err(|source| CommandError::Spawn {
            program: "git".into(),
            source,
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(CommandError::NonZeroExit {
            program: "git".into(),
            status: out.status,
            stdout,
            stderr,
        }
        .into());
    }
    Ok(CommandOutput {
        status: out.status,
        stdout,
        stderr,
    })
}

/// Resolve the repository root with inherited `GIT_*` overrides stripped, so
/// `GIT_DIR` / `GIT_WORK_TREE` in the caller's environment can neither fail
/// discovery nor redirect `--root` to a different checkout.
pub(crate) fn resolve_repo_root(root: Option<&Path>) -> Result<PathBuf, WitnessHunksError> {
    let start = match root {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let out = git_checked(&start, ["rev-parse", "--show-toplevel"])?;
    Ok(fs::canonicalize(out.stdout.trim())?)
}

fn validate_relative_repo_path(path: &str) -> Result<(), WitnessHunksError> {
    if path.is_empty() {
        return Err(WitnessHunksError::Msg("empty diff path".into()));
    }
    let p = Path::new(path);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(WitnessHunksError::Msg(format!(
                    "refusing non-relative or traversing diff path: {path}"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub old_path: String,
    pub path: String,
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub changed_old_start: usize,
    pub changed_old_count: usize,
    pub changed_new_start: usize,
    pub changed_new_count: usize,
    pub is_new_file: bool,
    pub is_deleted_file: bool,
    pub is_rename: bool,
    pub old_mode: Option<String>,
    pub new_mode: Option<String>,
    pub body_lines: Vec<String>,
}

impl DiffHunk {
    pub fn id(&self) -> String {
        if self.changed_new_count > 1 {
            let end = self.changed_new_start + self.changed_new_count - 1;
            format!("{}:{}-{end}", self.path, self.changed_new_start)
        } else {
            format!("{}:{}", self.path, self.changed_new_start)
        }
    }

    pub fn crate_dir_name(&self) -> Option<&str> {
        crate_dir_of_path(&self.path)
    }

    pub fn old_crate_dir_name(&self) -> Option<&str> {
        crate_dir_of_path(&self.old_path)
    }

    /// Standalone unified diff normalized to `<head>` coordinates so
    /// `git apply -R --unidiff-zero` reverts ONLY this hunk even after earlier
    /// hunks shifted line numbers in the same file.
    pub fn single_hunk_patch(&self) -> String {
        let old = match (self.is_new_file, self.is_deleted_file) {
            (true, _) => 0,
            (_, true) => 1,
            _ if self.new_count == 0 => self.new_start + 1,
            _ if self.old_count == 0 => self.new_start.saturating_sub(1),
            _ => self.new_start,
        };
        let a_path = quote_git_path(&format!("a/{}", self.path));
        let b_path = quote_git_path(&format!("b/{}", self.path));
        let hdr = if self.is_new_file {
            let mode = self.new_mode.as_deref().unwrap_or("100644");
            format!(
                "diff --git {a_path} {b_path}\nnew file mode {mode}\n--- /dev/null\n+++ {b_path}\n"
            )
        } else if self.is_deleted_file {
            let mode = self.old_mode.as_deref().unwrap_or("100644");
            format!(
                "diff --git {a_path} {b_path}\ndeleted file mode {mode}\n--- {a_path}\n+++ /dev/null\n"
            )
        } else {
            format!("--- {a_path}\n+++ {b_path}\n")
        };
        let (oc, ns, nc) = (self.old_count, self.new_start, self.new_count);
        let mut out = format!("{hdr}@@ -{old},{oc} +{ns},{nc} @@\n");
        for line in &self.body_lines {
            out.push_str(line);
            out.push('\n');
        }
        out
    }
}

fn crate_dir_of_path(path: &str) -> Option<&str> {
    let dir = path.strip_prefix("crates/")?.split('/').next()?;
    (!dir.is_empty()).then_some(dir)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedChangeKind {
    BinaryFile,
    RenameWithoutHunks,
    RenameAcrossBoundary,
    ModeOnlyChange,
    ModeChangeWithHunks,
    EmptyFileChange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsupportedChange {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub kind: UnsupportedChangeKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDiff {
    pub hunks: Vec<DiffHunk>,
    pub structural_changes: Vec<UnsupportedChange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HunkStatus {
    Killed,
    Survived,
    Waived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KillKind {
    TestFailed,
    CompileError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HunkResult {
    pub id: String,
    pub path: String,
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub status: HunkStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kill_kind: Option<KillKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiver_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_waiver_sha: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaleWaiver {
    pub id: String,
    pub bound_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WitnessHunksReport {
    pub schema_version: u32,
    pub head: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    pub packages: Vec<String>,
    pub tests: Vec<String>,
    pub skipped_test_hunks: usize,
    pub skipped_comment_hunks: usize,
    pub killed: usize,
    pub survived: usize,
    pub waived: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_waivers: Vec<StaleWaiver>,
    pub unsupported_changes: Vec<UnsupportedChange>,
    pub duration_ms: u64,
    pub hunks: Vec<HunkResult>,
}

/// Decode a Git C-quoted path (`"..."` with octal `\NNN` and C escapes) or
/// return an unquoted path unchanged.
pub fn unquote_git_path(raw: &str) -> Result<String, WitnessHunksError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Ok(trimmed.to_owned());
    };
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(WitnessHunksError::Msg(format!(
                "unterminated escape in quoted git path: {raw}"
            )));
        }
        match bytes[i] {
            b'a' => {
                out.push(0x07);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'v' => {
                out.push(0x0b);
                i += 1;
            }
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'0'..=b'7' => {
                if i + 2 >= bytes.len()
                    || !(b'0'..=b'7').contains(&bytes[i + 1])
                    || !(b'0'..=b'7').contains(&bytes[i + 2])
                {
                    return Err(WitnessHunksError::Msg(format!(
                        "invalid octal escape in quoted git path: {raw}"
                    )));
                }
                let val = ((bytes[i] - b'0') as u16) * 64
                    + ((bytes[i + 1] - b'0') as u16) * 8
                    + ((bytes[i + 2] - b'0') as u16);
                let byte = u8::try_from(val).map_err(|_| {
                    WitnessHunksError::Msg(format!(
                        "octal escape out of byte range in quoted git path: {raw}"
                    ))
                })?;
                out.push(byte);
                i += 3;
            }
            _ => {
                return Err(WitnessHunksError::Msg(format!(
                    "unsupported escape in quoted git path: {raw}"
                )));
            }
        }
    }
    String::from_utf8(out)
        .map_err(|e| WitnessHunksError::Msg(format!("non-UTF-8 decoded git path in {raw}: {e}")))
}

fn quote_git_path(path: &str) -> String {
    let needs_quote = path
        .bytes()
        .any(|b| !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\');
    if !needs_quote {
        return path.to_owned();
    }
    let mut out = String::with_capacity(path.len() + 2);
    out.push('"');
    for b in path.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{:03o}", b)),
        }
    }
    out.push('"');
    out
}

fn parse_header_path(raw: &str, prefix: &str) -> Result<String, WitnessHunksError> {
    let before_tab = if raw.trim_start().starts_with('"') {
        // Quoted path ends at the closing unescaped quote; anything after is timestamp.
        let s = raw.trim_start();
        let bytes = s.as_bytes();
        let mut i = 1;
        let mut end = s.len();
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                end = i + 1;
                break;
            }
            i += 1;
        }
        &s[..end]
    } else {
        raw.split('\t').next().unwrap_or(raw).trim()
    };
    let decoded = unquote_git_path(before_tab)?;
    Ok(decoded.strip_prefix(prefix).unwrap_or(&decoded).to_owned())
}

fn parse_diff_git_pair(rest: &str) -> Result<(Option<String>, Option<String>), WitnessHunksError> {
    let s = rest.trim();
    if s.starts_with('"') {
        // First path is C-quoted.
        let bytes = s.as_bytes();
        let mut i = 1;
        let mut first_end = None;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                first_end = Some(i + 1);
                break;
            }
            i += 1;
        }
        let Some(end) = first_end else {
            return Err(WitnessHunksError::Msg(format!(
                "unterminated quoted path in diff --git header: {rest}"
            )));
        };
        let a = unquote_git_path(&s[..end])?;
        let b_raw = s[end..].trim();
        let b = unquote_git_path(b_raw)?;
        return Ok((
            Some(a.strip_prefix("a/").unwrap_or(&a).to_owned()),
            Some(b.strip_prefix("b/").unwrap_or(&b).to_owned()),
        ));
    }
    if let Some(i) = s.find(" \"b/") {
        let a = unquote_git_path(&s[..i])?;
        let b = unquote_git_path(&s[i + 1..])?;
        return Ok((
            Some(a.strip_prefix("a/").unwrap_or(&a).to_owned()),
            Some(b.strip_prefix("b/").unwrap_or(&b).to_owned()),
        ));
    }
    if let Some(i) = s.find(" b/") {
        let a = unquote_git_path(&s[..i])?;
        let b = unquote_git_path(&s[i + 1..])?;
        return Ok((
            Some(a.strip_prefix("a/").unwrap_or(&a).to_owned()),
            Some(b.strip_prefix("b/").unwrap_or(&b).to_owned()),
        ));
    }
    Ok((None, None))
}

fn parse_hunk_header(line: &str) -> Result<(usize, usize, usize, usize), WitnessHunksError> {
    let err = || WitnessHunksError::Msg(format!("bad hunk header: {line}"));
    let head = line.strip_prefix("@@ ").and_then(|r| r.split_once(" @@"));
    let mut parts = head.ok_or_else(err)?.0.split_whitespace();
    let pair = |s: &str| -> Result<(usize, usize), WitnessHunksError> {
        let (a, b) = s.split_once(',').unwrap_or((s, "1"));
        Ok((a.parse().map_err(|_| err())?, b.parse().map_err(|_| err())?))
    };
    let (os, oc) = pair(
        parts
            .next()
            .and_then(|s| s.strip_prefix('-'))
            .ok_or_else(err)?,
    )?;
    let (ns, nc) = pair(
        parts
            .next()
            .and_then(|s| s.strip_prefix('+'))
            .ok_or_else(err)?,
    )?;
    Ok((os, oc, ns, nc))
}

fn finalize_hunk(mut h: DiffHunk) -> Result<DiffHunk, WitnessHunksError> {
    if h.old_count == 0 && h.new_count == 0 {
        return Err(WitnessHunksError::Msg(format!(
            "truncated or malformed hunk in {} (@@ -{},0 +{},0 @@): zero old and new line counts",
            h.path, h.old_start, h.new_start
        )));
    }
    let (mut cur_old, mut old_first, mut old_last, mut old_ins) = (h.old_start, None, None, None);
    let (mut cur_new, mut new_first, mut new_last, mut new_del) = (h.new_start, None, None, None);
    let (mut seen_old, mut seen_new) = (0usize, 0usize);
    for line in &h.body_lines {
        if line.starts_with('+') {
            new_first.get_or_insert(cur_new);
            new_last = Some(cur_new);
            cur_new += 1;
            seen_new += 1;
            old_ins.get_or_insert(cur_old.saturating_sub(1).max(h.old_start));
        } else if line.starts_with('-') {
            old_first.get_or_insert(cur_old);
            old_last = Some(cur_old);
            cur_old += 1;
            seen_old += 1;
            new_del.get_or_insert(cur_new.saturating_sub(1).max(h.new_start));
        } else if line.starts_with(' ') {
            cur_old += 1;
            cur_new += 1;
            seen_old += 1;
            seen_new += 1;
        } else if line.starts_with("\\ ") {
            // `\ No newline at end of file` metadata line; does not count
            // toward old or new line totals.
        } else {
            return Err(WitnessHunksError::Msg(format!(
                "truncated or malformed hunk body line in {}: {line}",
                h.path
            )));
        }
    }
    if seen_old != h.old_count || seen_new != h.new_count {
        return Err(WitnessHunksError::Msg(format!(
            "truncated or malformed hunk in {} (@@ -{},{} +{},{} @@): expected {}/{} old/new lines, got {}/{}",
            h.path,
            h.old_start,
            h.old_count,
            h.new_start,
            h.new_count,
            h.old_count,
            h.new_count,
            seen_old,
            seen_new
        )));
    }
    if let (Some(a), Some(b)) = (old_first, old_last) {
        (h.changed_old_start, h.changed_old_count) = (a, b - a + 1);
    } else if let Some(anchor) = old_ins {
        (h.changed_old_start, h.changed_old_count) = (anchor, 0);
    }
    if let (Some(a), Some(b)) = (new_first, new_last) {
        (h.changed_new_start, h.changed_new_count) = (a, b - a + 1);
    } else if let Some(anchor) = new_del {
        (h.changed_new_start, h.changed_new_count) = (anchor, 0);
    }
    Ok(h)
}

#[derive(Default)]
struct FileBlockState {
    active: bool,
    old_p: Option<String>,
    new_p: Option<String>,
    old_mode: Option<String>,
    new_mode: Option<String>,
    is_new: bool,
    is_del: bool,
    is_bin: bool,
    is_rename: bool,
    saw_file_headers: bool,
    hunk_count: usize,
}

impl FileBlockState {
    fn flush_structural(
        &mut self,
        out: &mut Vec<UnsupportedChange>,
    ) -> Result<(), WitnessHunksError> {
        if !self.active {
            return Ok(());
        }
        let chosen = if self.is_del {
            self.old_p.clone().or_else(|| self.new_p.clone())
        } else {
            self.new_p.clone().or_else(|| self.old_p.clone())
        };
        let Some(path) = chosen else {
            return Err(WitnessHunksError::Msg(
                "truncated or malformed diff block without file path (not a valid unified diff)"
                    .into(),
            ));
        };
        let old_path = self.old_p.clone().filter(|p| p != &path);
        if self.is_bin {
            out.push(UnsupportedChange {
                path,
                old_path,
                kind: UnsupportedChangeKind::BinaryFile,
                detail: "binary file diff cannot be evaluated by hunk revert".into(),
            });
        } else if self.hunk_count == 0 {
            if self.saw_file_headers {
                return Err(WitnessHunksError::Msg(format!(
                    "truncated or malformed diff for {path}: file headers without hunks (not a valid unified diff)"
                )));
            } else if self.is_rename {
                let from = self.old_p.as_deref().unwrap_or(&path);
                out.push(UnsupportedChange {
                    detail: format!("renamed from {from} to {path} without textual hunks"),
                    path,
                    old_path,
                    kind: UnsupportedChangeKind::RenameWithoutHunks,
                });
            } else if self.old_mode.is_some()
                && self.new_mode.is_some()
                && self.old_mode != self.new_mode
            {
                let om = self.old_mode.as_deref().unwrap_or("?");
                let nm = self.new_mode.as_deref().unwrap_or("?");
                out.push(UnsupportedChange {
                    path,
                    old_path,
                    kind: UnsupportedChangeKind::ModeOnlyChange,
                    detail: format!("file mode changed from {om} to {nm} without textual hunks"),
                });
            } else if self.is_new || self.is_del {
                let action = if self.is_new { "added" } else { "deleted" };
                out.push(UnsupportedChange {
                    path,
                    old_path,
                    kind: UnsupportedChangeKind::EmptyFileChange,
                    detail: format!("empty file {action} without textual hunks"),
                });
            } else {
                return Err(WitnessHunksError::Msg(format!(
                    "truncated or malformed diff for {path}: diff block without hunks or structural changes (not a valid unified diff)"
                )));
            }
        } else {
            if self.is_rename
                && let Some(ref from) = old_path
                && is_candidate_production_path(from) != is_candidate_production_path(&path)
            {
                out.push(UnsupportedChange {
                    detail: format!(
                        "renamed across production/test boundary from {from} to {path} (hunk revert cannot undo the move)"
                    ),
                    path: path.clone(),
                    old_path: old_path.clone(),
                    kind: UnsupportedChangeKind::RenameAcrossBoundary,
                });
            }
            if self.old_mode.is_some() && self.new_mode.is_some() && self.old_mode != self.new_mode
            {
                let om = self.old_mode.as_deref().unwrap_or("?");
                let nm = self.new_mode.as_deref().unwrap_or("?");
                out.push(UnsupportedChange {
                    path,
                    old_path,
                    kind: UnsupportedChangeKind::ModeChangeWithHunks,
                    detail: format!(
                        "file mode changed from {om} to {nm} alongside textual hunks (hunk revert does not undo mode change)"
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Parse unified diff (`-U0` or with context) into [`DiffHunk`]s and
/// structural/non-hunk file changes. Fails closed on any truncated or overlong
/// hunk body or header-only truncated file block.
pub fn parse_diff(diff: &str) -> Result<ParsedDiff, WitnessHunksError> {
    let mut hunks = Vec::new();
    let mut structural_changes = Vec::new();
    let mut st = FileBlockState::default();
    let mut cur: Option<DiffHunk> = None;

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(h) = cur.take() {
                hunks.push(finalize_hunk(h)?);
            }
            st.flush_structural(&mut structural_changes)?;
            let (old_p, new_p) = parse_diff_git_pair(rest)?;
            st = FileBlockState {
                active: true,
                old_p,
                new_p,
                ..FileBlockState::default()
            };
        } else if line.starts_with("@@ ") {
            if let Some(h) = cur.take() {
                hunks.push(finalize_hunk(h)?);
            }
            if st.is_bin {
                continue;
            }
            let (old_start, old_count, new_start, new_count) = parse_hunk_header(line)?;
            let chosen = if st.is_del {
                &st.old_p
            } else {
                st.new_p.as_ref().map_or(&st.old_p, |_| &st.new_p)
            };
            let path = chosen
                .clone()
                .ok_or_else(|| WitnessHunksError::Msg(format!("no file: {line}")))?;
            let old_path = st.old_p.clone().unwrap_or_else(|| path.clone());
            st.hunk_count += 1;
            cur = Some(DiffHunk {
                old_path,
                path,
                old_start,
                old_count,
                new_start,
                new_count,
                changed_old_start: old_start,
                changed_old_count: old_count,
                changed_new_start: new_start,
                changed_new_count: new_count,
                is_new_file: st.is_new,
                is_deleted_file: st.is_del,
                is_rename: st.is_rename,
                old_mode: st.old_mode.clone(),
                new_mode: st.new_mode.clone(),
                body_lines: Vec::new(),
            });
        } else if let Some(h) = cur.as_mut() {
            if line.starts_with(['+', '-', ' ', '\\']) {
                h.body_lines.push(line.to_string());
            } else if let Some(done) = cur.take() {
                let path = done.path.clone();
                hunks.push(finalize_hunk(done)?);
                if !line.is_empty() {
                    return Err(WitnessHunksError::Msg(format!(
                        "truncated or malformed diff after hunk in {path}: unexpected line: {line}"
                    )));
                }
            }
        } else if let Some(mode) = line.strip_prefix("new file mode ") {
            st.is_new = true;
            st.new_mode = Some(mode.trim().to_owned());
        } else if let Some(mode) = line.strip_prefix("deleted file mode ") {
            st.is_del = true;
            st.old_mode = Some(mode.trim().to_owned());
        } else if let Some(mode) = line.strip_prefix("old mode ") {
            st.old_mode = Some(mode.trim().to_owned());
        } else if let Some(mode) = line.strip_prefix("new mode ") {
            st.new_mode = Some(mode.trim().to_owned());
        } else if let Some(from) = line.strip_prefix("rename from ") {
            st.is_rename = true;
            st.old_p = Some(unquote_git_path(from.trim())?);
        } else if let Some(to) = line.strip_prefix("rename to ") {
            st.is_rename = true;
            st.new_p = Some(unquote_git_path(to.trim())?);
        } else if line.starts_with("Binary files ") || line == "GIT binary patch" {
            st.is_bin = true;
        } else if let Some(p) = line.strip_prefix("--- ") {
            st.saw_file_headers = true;
            let p = parse_header_path(p, "a/")?;
            if p == "/dev/null" {
                st.is_new = true;
            } else {
                st.old_p = Some(p);
                st.active = true;
            }
        } else if let Some(p) = line.strip_prefix("+++ ") {
            st.saw_file_headers = true;
            let p = parse_header_path(p, "b/")?;
            if p == "/dev/null" {
                st.is_del = true;
            } else {
                st.new_p = Some(p);
                st.active = true;
            }
        }
    }
    if let Some(h) = cur.take() {
        hunks.push(finalize_hunk(h)?);
    }
    st.flush_structural(&mut structural_changes)?;
    Ok(ParsedDiff {
        hunks,
        structural_changes,
    })
}

/// Convenience wrapper returning only parsed [`DiffHunk`]s.
pub fn parse_diff_hunks(diff: &str) -> Result<Vec<DiffHunk>, WitnessHunksError> {
    Ok(parse_diff(diff)?.hunks)
}

/// True if `path` is a candidate production path under `crates/<crate>/`:
/// includes Rust and non-Rust production files (`.rs`, `.c`, `.h`, `.s`, `.S`,
/// `.ld`, `Cargo.toml`, etc.), excluding only Cargo's top-level
/// `crates/<crate>/{tests,benches,examples}/` target directories and `.md`
/// documentation. Under `src/`, test-only status is never decided by directory
/// name; it requires both-sides AST / `#[cfg(test)]` module-tree proof.
pub fn is_candidate_production_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("crates/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let Some(crate_dir) = parts.next() else {
        return false;
    };
    if crate_dir.is_empty() {
        return false;
    }
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || is_test_only_path(path) {
        return false;
    }
    !path.ends_with(".md")
}

/// True ONLY for paths inside Cargo's top-level non-production target
/// directories: `crates/<crate>/{tests,benches,examples}/...`. Never skips
/// `src/fixtures/`, `src/tests/`, `src/benches/`, `src/examples/`, or
/// `fixtures/` directories by name.
fn is_test_only_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("crates/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let Some(crate_dir) = parts.next() else {
        return false;
    };
    let Some(top_dir) = parts.next() else {
        return false;
    };
    !crate_dir.is_empty()
        && matches!(top_dir, "tests" | "benches" | "examples")
        && parts.next().is_some()
}

fn is_rust_path(path: &str) -> bool {
    path.ends_with(".rs")
}

#[derive(Debug, Clone)]
pub(crate) struct FileSyntaxInfo {
    proven_file: bool,
    strict_test_lines: Vec<bool>,
    has_prod_token: Vec<bool>,
    multiline_prod_tokens: Vec<(usize, usize)>,
    test_line_spans: Vec<(usize, usize)>,
    has_non_doc_token: Vec<bool>,
    multiline_non_doc_tokens: Vec<(usize, usize)>,
    blank_lines: Vec<bool>,
    doc_fenced_lines: BTreeSet<usize>,
}

fn span_contained_in_any(start: (usize, usize), end: (usize, usize), spans: &[TestSpan]) -> bool {
    spans.iter().any(|s| start >= s.start && end <= s.end)
}

fn walk_tokens(stream: TokenStream, visit: &mut impl FnMut(proc_macro2::Span)) {
    for tt in stream {
        match tt {
            TokenTree::Group(g) => {
                visit(g.span_open());
                walk_tokens(g.stream(), visit);
                visit(g.span_close());
            }
            TokenTree::Ident(t) => visit(t.span()),
            TokenTree::Punct(t) => visit(t.span()),
            TokenTree::Literal(t) => visit(t.span()),
        }
    }
}

struct LineDocAttrCollector<'a> {
    lines: &'a [&'a str],
    spans: Vec<TestSpan>,
}

impl<'ast> Visit<'ast> for LineDocAttrCollector<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if attr.path().is_ident("doc") {
            let sp = attr.span();
            let s = sp.start();
            let e = sp.end();
            if s.line > 0
                && s.line == e.line
                && let Some(line) = self.lines.get(s.line - 1)
            {
                let prefix: String = line.chars().skip(s.column).take(3).collect();
                if prefix == "///" || prefix == "//!" {
                    self.spans.push(TestSpan {
                        start: (s.line, s.column),
                        end: (e.line, e.column),
                    });
                }
            }
        }
        visit::visit_attribute(self, attr);
    }
}

fn parse_fence_run(s: &str) -> Option<(char, usize, &str)> {
    // CommonMark / Rustdoc allows 0..=3 leading spaces before a fence.
    let mut spaces = 0usize;
    let mut rest = s;
    while spaces < 3 {
        if let Some(after) = rest.strip_prefix(' ') {
            spaces += 1;
            rest = after;
        } else {
            break;
        }
    }
    let ch = rest.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = rest.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return None;
    }
    Some((ch, count, &rest[count..]))
}

fn compute_doc_fenced_lines(lines: &[&str], has_non_doc_token: &[bool]) -> BTreeSet<usize> {
    let mut fenced = BTreeSet::new();
    let mut active_fence: Option<(char, usize)> = None;
    for (idx, line) in lines.iter().enumerate() {
        if has_non_doc_token.get(idx).copied().unwrap_or(true) {
            active_fence = None;
            continue;
        }
        let trimmed = line.trim_start();
        let Some(doc) = trimmed
            .strip_prefix("///")
            .or_else(|| trimmed.strip_prefix("//!"))
        else {
            active_fence = None;
            continue;
        };
        let body = doc.strip_prefix(' ').unwrap_or(doc);
        match active_fence {
            None => {
                if let Some((ch, count, info)) = parse_fence_run(body)
                    && (ch == '~' || !info.contains('`'))
                {
                    fenced.insert(idx + 1);
                    active_fence = Some((ch, count));
                } else if body.starts_with("    ") || body.starts_with('\t') {
                    // Indented Rustdoc code block.
                    fenced.insert(idx + 1);
                }
            }
            Some((open_ch, open_len)) => {
                fenced.insert(idx + 1);
                if let Some((ch, count, trailing)) = parse_fence_run(body)
                    && ch == open_ch
                    && count >= open_len
                    && trailing.trim().is_empty()
                {
                    active_fence = None;
                }
            }
        }
    }
    fenced
}

impl FileSyntaxInfo {
    pub(crate) fn analyze(source: &str, ast: &syn::File, proven_file: bool) -> Option<Self> {
        let lines: Vec<&str> = source.lines().collect();
        let total = lines.len();
        let tokens: TokenStream = source.parse().ok()?;
        let test_spans = collect_test_spans(ast);
        let mut doc_collector = LineDocAttrCollector {
            lines: &lines,
            spans: Vec::new(),
        };
        doc_collector.visit_file(ast);
        let doc_spans = doc_collector.spans;

        let mut in_test_span = vec![false; total];
        let mut test_line_spans = Vec::with_capacity(test_spans.len());
        for ts in &test_spans {
            test_line_spans.push((ts.start.0, ts.end.0));
            if ts.start.0 > 0 && ts.end.0 >= ts.start.0 && total > 0 {
                let lo = ts.start.0.saturating_sub(1).min(total);
                let hi = ts.end.0.min(total);
                for slot in &mut in_test_span[lo..hi] {
                    *slot = true;
                }
            }
        }

        let mut has_prod_token = vec![false; total];
        let mut multiline_prod_tokens = Vec::new();
        let mut has_non_doc_token = vec![false; total];
        let mut multiline_non_doc_tokens = Vec::new();

        walk_tokens(tokens, &mut |span| {
            let s = (span.start().line, span.start().column);
            let e = (span.end().line, span.end().column);
            if s.0 == 0 || e.0 < s.0 || total == 0 {
                return;
            }
            let lo = s.0.saturating_sub(1).min(total);
            let hi = e.0.min(total);
            if !proven_file && !span_contained_in_any(s, e, &test_spans) {
                for slot in &mut has_prod_token[lo..hi] {
                    *slot = true;
                }
                if e.0 > s.0 {
                    multiline_prod_tokens.push((s.0, e.0));
                }
            }
            if !span_contained_in_any(s, e, &doc_spans) {
                for slot in &mut has_non_doc_token[lo..hi] {
                    *slot = true;
                }
                if e.0 > s.0 {
                    multiline_non_doc_tokens.push((s.0, e.0));
                }
            }
        });

        let strict_test_lines = (0..total)
            .map(|i| proven_file || (in_test_span[i] && !has_prod_token[i]))
            .collect();
        let blank_lines = lines.iter().map(|l| l.trim().is_empty()).collect();
        let doc_fenced_lines = compute_doc_fenced_lines(&lines, &has_non_doc_token);

        Some(Self {
            proven_file,
            strict_test_lines,
            has_prod_token,
            multiline_prod_tokens,
            test_line_spans,
            has_non_doc_token,
            multiline_non_doc_tokens,
            blank_lines,
            doc_fenced_lines,
        })
    }

    fn strict_test_at(&self, line: usize) -> bool {
        line > 0
            && self
                .strict_test_lines
                .get(line - 1)
                .copied()
                .unwrap_or(false)
    }

    fn has_prod_token_at(&self, line: usize) -> bool {
        line > 0 && self.has_prod_token.get(line - 1).copied().unwrap_or(true)
    }

    fn is_blank_at(&self, line: usize) -> bool {
        line > 0 && self.blank_lines.get(line - 1).copied().unwrap_or(false)
    }

    fn has_non_doc_token_at(&self, line: usize) -> bool {
        line > 0
            && self
                .has_non_doc_token
                .get(line - 1)
                .copied()
                .unwrap_or(true)
    }

    fn prod_token_crosses_after(&self, anchor: usize) -> bool {
        anchor > 0
            && self
                .multiline_prod_tokens
                .iter()
                .any(|&(s, e)| s <= anchor && e > anchor)
    }

    fn non_doc_token_crosses_after(&self, anchor: usize) -> bool {
        anchor > 0
            && self
                .multiline_non_doc_tokens
                .iter()
                .any(|&(s, e)| s <= anchor && e > anchor)
    }

    /// True when every line in `start..=end` is either strictly test-only or
    /// an isolated blank line (not inside a multiline prod token), and at
    /// least one line in the range is strictly test-only.
    fn range_is_strictly_test(&self, start: usize, count: usize) -> bool {
        if count == 0 || start == 0 {
            return false;
        }
        let end = start + count - 1;
        let mut saw_test = false;
        for l in start..=end {
            if self.strict_test_at(l) {
                saw_test = true;
            } else if self.is_blank_at(l) && !self.has_prod_token_at(l) {
                continue;
            } else {
                return false;
            }
        }
        saw_test
    }

    /// True when `start..=start+count-1` lies strictly inside the interior of a
    /// single test span (not touching its opening or closing delimiter line),
    /// proving that deleting/inserting these lines cannot open or close a
    /// `#[cfg(test)]` block around adjacent production code.
    fn strictly_inside_single_test_span(&self, start: usize, count: usize) -> bool {
        if count == 0 || start == 0 {
            return false;
        }
        let end = start + count - 1;
        self.test_line_spans
            .iter()
            .any(|&(ts_start, ts_end)| ts_start < start && ts_end > end)
    }

    /// True when the zero-line gap immediately after `anchor` lies strictly
    /// inside a single test span (between `anchor` and `anchor + 1`, both
    /// strictly test-only inside the same span).
    fn gap_inside_single_test_span(&self, anchor: usize) -> bool {
        anchor > 0
            && self.strict_test_at(anchor)
            && self.strict_test_at(anchor + 1)
            && self
                .test_line_spans
                .iter()
                .any(|&(ts_start, ts_end)| ts_start <= anchor && ts_end > anchor)
    }

    /// True when every `test_line_spans` entry overlapping `start..=end` lies
    /// completely inside `start..=end` (proving the hunk added/deleted whole
    /// self-contained test items rather than attaching/stripping `#[cfg(test)]`
    /// on a pre-existing or surviving item).
    fn range_contains_all_overlapping_test_spans(&self, start: usize, count: usize) -> bool {
        if count == 0 || start == 0 {
            return false;
        }
        let end = start + count - 1;
        let mut saw_any = false;
        for &(ts_start, ts_end) in &self.test_line_spans {
            if ts_end >= start && ts_start <= end {
                saw_any = true;
                if ts_start < start || ts_end > end {
                    return false;
                }
            }
        }
        saw_any
    }
}

pub(crate) struct CrateSyntaxSnapshot {
    files: BTreeMap<String, FileSyntaxInfo>,
}

impl CrateSyntaxSnapshot {
    pub(crate) fn from_worktree_crate(worktree: &Path, crate_dir: &str) -> Option<Self> {
        let cdir = worktree.join("crates").join(crate_dir);
        let (parsed, proven) = discover_crate_src_files(worktree, &cdir).ok()?;
        Self::from_parsed(parsed, proven)
    }

    fn from_git_rev_crate(repo_root: &Path, rev: &str, crate_dir: &str) -> Option<Self> {
        let prefix = format!("crates/{crate_dir}/src");
        let list = git_cmd(repo_root)
            .args(["ls-tree", "-r", "-z", rev, "--", &prefix])
            .output()
            .ok()?;
        if !list.status.success() {
            return None;
        }
        let mut entries: Vec<(String, String)> = Vec::new();
        for rec in list.stdout.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let tab = rec.iter().position(|&b| b == b'\t')?;
            let meta = std::str::from_utf8(&rec[..tab]).ok()?;
            let path = std::str::from_utf8(&rec[tab + 1..]).ok()?;
            let mut parts = meta.split_whitespace();
            let _mode = parts.next()?;
            let kind = parts.next()?;
            let oid = parts.next()?;
            if kind == "blob" && path.ends_with(".rs") {
                entries.push((oid.to_owned(), path.to_owned()));
            }
        }
        if entries.is_empty() {
            return Some(Self {
                files: BTreeMap::new(),
            });
        }
        let mut child = git_cmd(repo_root)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            for (oid, _) in &entries {
                writeln!(stdin, "{oid}").ok()?;
            }
        }
        let out = child.wait_with_output().ok()?;
        if !out.status.success() {
            return None;
        }
        let mut cursor = 0usize;
        let bytes = &out.stdout;
        let mut sources = BTreeMap::new();
        for (_, path) in entries {
            let nl = bytes[cursor..].iter().position(|&b| b == b'\n')?;
            let header = std::str::from_utf8(&bytes[cursor..cursor + nl]).ok()?;
            cursor += nl + 1;
            let mut hp = header.split_whitespace();
            let _oid = hp.next()?;
            let kind = hp.next()?;
            if kind != "blob" {
                return None;
            }
            let size: usize = hp.next()?.parse().ok()?;
            if cursor + size + 1 > bytes.len() {
                return None;
            }
            let content = std::str::from_utf8(&bytes[cursor..cursor + size]).ok()?;
            cursor += size + 1; // skip trailing '\n'
            sources.insert(path, content.to_owned());
        }
        let (parsed, proven) = analyze_crate_src_map(sources).ok()?;
        Self::from_parsed(parsed, proven)
    }

    fn from_parsed(
        parsed: BTreeMap<String, (String, syn::File)>,
        proven: BTreeSet<String>,
    ) -> Option<Self> {
        let mut files = BTreeMap::new();
        for (rel, (src, ast)) in parsed {
            let info = FileSyntaxInfo::analyze(&src, &ast, proven.contains(&rel))?;
            files.insert(rel, info);
        }
        Some(Self { files })
    }

    fn get(&self, path: &str) -> Option<&FileSyntaxInfo> {
        self.files.get(path)
    }
}

fn analyze_standalone_rust_file(source: &str) -> Option<FileSyntaxInfo> {
    let ast = syn::parse_file(source).ok()?;
    let proven = ast.attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.parse_args::<syn::Meta>()
                .ok()
                .is_some_and(|m| crate::terminal_custody::absent_in_production(&m))
    });
    FileSyntaxInfo::analyze(source, &ast, proven)
}

/// Strict both-sides test-only classification for a Rust hunk.
/// Returns `true` ONLY when both base and head prove no production code was
/// added, removed, or hidden (fail-closed on any uncertainty).
pub(crate) fn is_strictly_test_only_hunk(
    hunk: &DiffHunk,
    base_info: Option<&FileSyntaxInfo>,
    head_info: Option<&FileSyntaxInfo>,
) -> bool {
    if !is_rust_path(&hunk.path) || (!hunk.is_new_file && !is_rust_path(&hunk.old_path)) {
        return false;
    }
    // Check base-path vs head-path transitions.
    let base_is_test_path = !hunk.is_new_file && is_test_only_path(&hunk.old_path);
    let head_is_test_path = !hunk.is_deleted_file && is_test_only_path(&hunk.path);

    if hunk.is_new_file {
        if head_is_test_path {
            return true;
        }
        let Some(head) = head_info else {
            return false;
        };
        return head.proven_file
            || head.range_is_strictly_test(hunk.changed_new_start, hunk.changed_new_count);
    }
    if hunk.is_deleted_file {
        if base_is_test_path {
            return true;
        }
        let Some(base) = base_info else {
            return false;
        };
        return base.proven_file
            || base.range_is_strictly_test(hunk.changed_old_start, hunk.changed_old_count);
    }
    if base_is_test_path && head_is_test_path {
        return true;
    }
    if base_is_test_path != head_is_test_path {
        // Renamed between production path and test path: production changed.
        return false;
    }
    let (Some(base), Some(head)) = (base_info, head_info) else {
        return false;
    };
    // File-level `#![cfg(test)]` or `#[cfg(test)] mod` must match on BOTH sides.
    if base.proven_file != head.proven_file {
        return false;
    }
    if base.proven_file && head.proven_file {
        return true;
    }

    // Both sides must prove every touched line is strictly test-only.
    let head_ok = if hunk.changed_new_count > 0 {
        head.range_is_strictly_test(hunk.changed_new_start, hunk.changed_new_count)
    } else {
        // Pure deletion on head side: either strictly interior to a single
        // test span on BOTH base and head (so deleting a closing `}` cannot
        // swallow following production items), or whole self-contained test
        // item(s) removed from base without crossing a multiline prod token.
        (base.strictly_inside_single_test_span(hunk.changed_old_start, hunk.changed_old_count)
            && head.gap_inside_single_test_span(hunk.changed_new_start))
            || (!head.prod_token_crosses_after(hunk.changed_new_start)
                && base.range_contains_all_overlapping_test_spans(
                    hunk.changed_old_start,
                    hunk.changed_old_count,
                ))
    };
    if !head_ok {
        return false;
    }

    if hunk.changed_old_count > 0 {
        base.range_is_strictly_test(hunk.changed_old_start, hunk.changed_old_count)
    } else {
        // Pure insertion on base side: either strictly interior to a single
        // existing test span on BOTH base and head, or brand-new whole
        // self-contained test item(s) added on head without capturing
        // pre-existing base lines (e.g. adding `#[cfg(test)]` above an
        // existing prod fn fails this check!).
        (base.gap_inside_single_test_span(hunk.changed_old_start)
            && head
                .strictly_inside_single_test_span(hunk.changed_new_start, hunk.changed_new_count))
            || (!base.prod_token_crosses_after(hunk.changed_old_start)
                && head.range_contains_all_overlapping_test_spans(
                    hunk.changed_new_start,
                    hunk.changed_new_count,
                ))
    }
}

/// Syntax-aware both-sides check for Rust comment/whitespace-only hunks.
/// Multiline string literals containing `//` and Rustdoc ```` ``` ```` / `~~~`
/// fences are retained as production.
pub(crate) fn is_comment_or_whitespace_only_hunk(
    hunk: &DiffHunk,
    base_info: Option<&FileSyntaxInfo>,
    head_info: Option<&FileSyntaxInfo>,
) -> bool {
    if !is_rust_path(&hunk.path) || (!hunk.is_new_file && !is_rust_path(&hunk.old_path)) {
        return false;
    }
    let mut saw = false;
    for line in &hunk.body_lines {
        let Some(body) = line.strip_prefix('+').or_else(|| line.strip_prefix('-')) else {
            continue;
        };
        saw = true;
        let t = body.trim();
        if !t.is_empty() && (!t.starts_with("//") || t.contains("```") || t.contains("~~~")) {
            return false;
        }
    }
    if !saw {
        return false;
    }

    let side_is_comment_only = |info: &FileSyntaxInfo, start: usize, count: usize| -> bool {
        if count > 0 {
            if start == 0 {
                return false;
            }
            let end = start + count - 1;
            (start..=end)
                .all(|l| !info.has_non_doc_token_at(l) && !info.doc_fenced_lines.contains(&l))
        } else {
            let in_fence = info.doc_fenced_lines.contains(&start)
                && info.doc_fenced_lines.contains(&(start + 1));
            !info.non_doc_token_crosses_after(start) && !in_fence
        }
    };

    if !hunk.is_deleted_file {
        let Some(head) = head_info else {
            return false;
        };
        if !side_is_comment_only(head, hunk.changed_new_start, hunk.changed_new_count) {
            return false;
        }
    }
    if !hunk.is_new_file {
        let Some(base) = base_info else {
            return false;
        };
        if !side_is_comment_only(base, hunk.changed_old_start, hunk.changed_old_count) {
            return false;
        }
    }
    true
}

pub(crate) enum BaseSource<'a> {
    GitRev {
        repo_root: &'a Path,
        rev: &'a str,
    },
    #[cfg(test)]
    Worktree(&'a Path),
    Unavailable,
}

pub(crate) fn filter_production_hunks(
    head_worktree: &Path,
    base_source: BaseSource<'_>,
    hunks: Vec<DiffHunk>,
) -> (Vec<DiffHunk>, usize, usize) {
    let (mut skipped_test, mut skipped_comment) = (0, 0);
    let mut head_cache: BTreeMap<String, Option<CrateSyntaxSnapshot>> = BTreeMap::new();
    let mut base_cache: BTreeMap<String, Option<CrateSyntaxSnapshot>> = BTreeMap::new();
    let mut head_standalone: BTreeMap<String, Option<FileSyntaxInfo>> = BTreeMap::new();
    let mut base_standalone: BTreeMap<String, Option<FileSyntaxInfo>> = BTreeMap::new();
    let mut out = Vec::new();

    for hunk in hunks {
        let head_prod = !hunk.is_deleted_file && is_candidate_production_path(&hunk.path);
        let base_prod = !hunk.is_new_file && is_candidate_production_path(&hunk.old_path);
        if !head_prod && !base_prod {
            if is_test_only_path(&hunk.path) || is_test_only_path(&hunk.old_path) {
                skipped_test += 1;
            }
            continue;
        }

        if is_rust_path(&hunk.path) && (hunk.is_new_file || is_rust_path(&hunk.old_path)) {
            let head_info = if hunk.is_deleted_file {
                None
            } else if let Some(dir) = hunk.crate_dir_name()
                && hunk.path.contains("/src/")
            {
                let snap = head_cache.entry(dir.to_owned()).or_insert_with(|| {
                    CrateSyntaxSnapshot::from_worktree_crate(head_worktree, dir)
                });
                snap.as_ref().and_then(|s| s.get(&hunk.path))
            } else {
                head_standalone
                    .entry(hunk.path.clone())
                    .or_insert_with(|| {
                        let src = fs::read_to_string(head_worktree.join(&hunk.path)).ok()?;
                        analyze_standalone_rust_file(&src)
                    })
                    .as_ref()
            };

            let base_info = if hunk.is_new_file {
                None
            } else if let Some(dir) = hunk.old_crate_dir_name()
                && hunk.old_path.contains("/src/")
            {
                match base_source {
                    BaseSource::GitRev { repo_root, rev } => {
                        let snap = base_cache.entry(dir.to_owned()).or_insert_with(|| {
                            CrateSyntaxSnapshot::from_git_rev_crate(repo_root, rev, dir)
                        });
                        snap.as_ref().and_then(|s| s.get(&hunk.old_path))
                    }
                    #[cfg(test)]
                    BaseSource::Worktree(base_wt) => {
                        let snap = base_cache.entry(dir.to_owned()).or_insert_with(|| {
                            CrateSyntaxSnapshot::from_worktree_crate(base_wt, dir)
                        });
                        snap.as_ref().and_then(|s| s.get(&hunk.old_path))
                    }
                    BaseSource::Unavailable => None,
                }
            } else {
                match base_source {
                    BaseSource::GitRev { repo_root, rev } => base_standalone
                        .entry(hunk.old_path.clone())
                        .or_insert_with(|| {
                            let spec = format!("{rev}:{}", hunk.old_path);
                            let out = git_checked(repo_root, ["show", &spec]).ok()?;
                            analyze_standalone_rust_file(&out.stdout)
                        })
                        .as_ref(),
                    #[cfg(test)]
                    BaseSource::Worktree(base_wt) => base_standalone
                        .entry(hunk.old_path.clone())
                        .or_insert_with(|| {
                            let src = fs::read_to_string(base_wt.join(&hunk.old_path)).ok()?;
                            analyze_standalone_rust_file(&src)
                        })
                        .as_ref(),
                    BaseSource::Unavailable => None,
                }
            };

            if is_strictly_test_only_hunk(&hunk, base_info, head_info) {
                skipped_test += 1;
                continue;
            }
            if is_comment_or_whitespace_only_hunk(&hunk, base_info, head_info) {
                skipped_comment += 1;
                continue;
            }
        }

        out.push(hunk);
    }
    (out, skipped_test, skipped_comment)
}

pub fn normalize_hunk_key(spec: &str) -> Option<String> {
    let (path, range) = spec.trim().trim_matches('`').rsplit_once(':')?;
    if path.is_empty() || range.is_empty() {
        return None;
    }
    match range.split_once('-') {
        Some((a, b)) => {
            let (s, e): (usize, usize) = (a.parse().ok()?, b.parse().ok()?);
            (e >= s).then(|| {
                if s == e {
                    format!("{path}:{s}")
                } else {
                    format!("{path}:{s}-{e}")
                }
            })
        }
        None => Some(format!("{path}:{}", range.parse::<usize>().ok()?)),
    }
}

fn is_full_hex_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extract only visible Markdown lines outside fenced code blocks (```` ``` ````
/// and `~~~`), HTML comments (`<!-- ... -->`), blockquotes (`>`), and indented
/// code blocks (4+ spaces or leading tab).
fn visible_waiver_lines(text: &str) -> Vec<(usize, String)> {
    let mut visible = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    let mut in_html_comment = false;
    let mut in_blockquote = false;

    for (idx, raw) in text.lines().enumerate() {
        if let Some((open_ch, open_len)) = fence {
            if let Some((ch, count, trailing)) = parse_fence_run(raw)
                && ch == open_ch
                && count >= open_len
                && trailing.trim().is_empty()
            {
                fence = None;
            }
            continue;
        }

        if !in_html_comment {
            // Indented code block (4+ spaces or leading tab).
            if raw.starts_with("    ") || raw.starts_with('\t') {
                continue;
            }
            // Opening a fenced code block.
            if let Some((ch, count, info)) = parse_fence_run(raw)
                && (ch == '~' || !info.contains('`'))
            {
                in_blockquote = false;
                fence = Some((ch, count));
                continue;
            }
        }

        // Strip HTML comments (single-line, multi-line, or unclosed to EOF).
        let mut cleaned = String::with_capacity(raw.len());
        let mut rest = raw;
        while !rest.is_empty() {
            if in_html_comment {
                if let Some(close) = rest.find("-->") {
                    in_html_comment = false;
                    rest = &rest[close + 3..];
                } else {
                    rest = "";
                }
            } else if let Some(open) = rest.find("<!--") {
                cleaned.push_str(&rest[..open]);
                in_html_comment = true;
                rest = &rest[open + 4..];
            } else {
                cleaned.push_str(rest);
                rest = "";
            }
        }

        if cleaned.trim_start().starts_with('>') {
            in_blockquote = true;
            continue;
        }
        if in_blockquote {
            if cleaned.trim().is_empty() {
                in_blockquote = false;
            }
            continue;
        }
        visible.push((idx + 1, cleaned));
    }
    visible
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedWaivers {
    pub active: BTreeMap<String, String>,
    pub stale: BTreeMap<String, String>,
}

impl ParsedWaivers {
    fn extend(&mut self, other: Self) {
        self.active.extend(other.active);
        self.stale.extend(other.stale);
    }
}

/// Parse visible `witness-waiver: <path>:<hunk> @<40-char-head-sha> <reason>`
/// directives bound to `expected_head_sha`.
///
/// Directives inside fenced code blocks, HTML comments, blockquotes, or
/// indented code blocks are ignored. Visible directives bound to a different
/// valid 40-char SHA are recorded in `stale` (leaving the hunk unwaived and
/// surfaced as `stale waiver (bound to <sha>)` if it survives). Malformed
/// visible directives return an error.
pub fn parse_waivers(
    text: &str,
    expected_head_sha: &str,
) -> Result<ParsedWaivers, WitnessHunksError> {
    let mut waivers = ParsedWaivers::default();
    for (line_no, cleaned) in visible_waiver_lines(text) {
        let mut trimmed = cleaned.trim();
        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            trimmed = rest.trim_start();
        }
        if !trimmed
            .get(..15)
            .is_some_and(|p| p.eq_ignore_ascii_case("witness-waiver:"))
        {
            continue;
        }
        let rest = trimmed[15..].trim();
        let err = |m: &str| WitnessHunksError::Msg(format!("waiver line {line_no}: {m}"));
        let (target, after_target) = rest
            .split_once(char::is_whitespace)
            .ok_or_else(|| err("expected `<path>:<hunk> @<40-char-head-sha> <reason>`"))?;
        let key = normalize_hunk_key(target).ok_or_else(|| err("invalid hunk specifier"))?;
        let after_target = after_target.trim_start();
        let (sha_tok, reason) = after_target
            .split_once(char::is_whitespace)
            .ok_or_else(|| err("expected `@<40-char-head-sha> <reason>`"))?;
        let sha = sha_tok
            .trim_matches('`')
            .strip_prefix('@')
            .ok_or_else(|| err("missing `@<40-char-head-sha>` head binding"))?;
        if !is_full_hex_sha(sha) {
            return Err(err("head binding must be a full 40-character hex SHA"));
        }
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(err("reason must not be empty"));
        }
        if sha.eq_ignore_ascii_case(expected_head_sha) {
            waivers.active.insert(key, reason.to_string());
        } else {
            waivers.stale.insert(key, sha.to_ascii_lowercase());
        }
    }
    Ok(waivers)
}

#[derive(Deserialize)]
struct PrViewJson {
    body: String,
    #[serde(rename = "headRefOid")]
    head_ref_oid: String,
}

/// Validate that a PR's `headRefOid` matches `expected_head_sha` and parse
/// visible waivers from its body.
pub fn parse_pr_waivers_json(
    pr: u64,
    json_text: &str,
    expected_head_sha: &str,
) -> Result<ParsedWaivers, WitnessHunksError> {
    let view: PrViewJson = serde_json::from_str(json_text)?;
    if !view.head_ref_oid.eq_ignore_ascii_case(expected_head_sha) {
        return Err(WitnessHunksError::Msg(format!(
            "PR #{pr} headRefOid {} does not match tested head {expected_head_sha}",
            view.head_ref_oid
        )));
    }
    parse_waivers(&view.body, expected_head_sha)
}

pub(crate) struct ScratchWorktree {
    repo_root: PathBuf,
    canon_wt: PathBuf,
    dir: tempfile::TempDir,
}

impl ScratchWorktree {
    pub(crate) fn create(repo_root: &Path, head_sha: &str) -> Result<Self, WitnessHunksError> {
        let canon_repo = fs::canonicalize(repo_root)?;
        let dir = tempfile::Builder::new()
            .prefix("carrick-witness-hunks-")
            .tempdir()?;
        let p = dir.path().to_string_lossy().into_owned();
        git_checked(
            &canon_repo,
            ["worktree", "add", "--detach", "--force", &p, head_sha],
        )?;
        let canon_wt = fs::canonicalize(dir.path())?;
        if canon_wt == canon_repo
            || canon_repo.starts_with(&canon_wt)
            || canon_wt.starts_with(&canon_repo)
        {
            return Err(WitnessHunksError::Msg(format!(
                "refusing overlapping scratch worktree {} for repo {}",
                canon_wt.display(),
                canon_repo.display()
            )));
        }
        if !canon_wt.join(".git").is_file() {
            return Err(WitnessHunksError::Msg(format!(
                "scratch worktree {} missing linked .git file",
                canon_wt.display()
            )));
        }
        let wt_top = fs::canonicalize(
            git_checked(&canon_wt, ["rev-parse", "--show-toplevel"])?
                .stdout
                .trim(),
        )?;
        if wt_top != canon_wt {
            return Err(WitnessHunksError::Msg(format!(
                "scratch worktree toplevel mismatch: expected {}, got {}",
                canon_wt.display(),
                wt_top.display()
            )));
        }
        let wt_gitdir = fs::canonicalize(
            git_checked(&canon_wt, ["rev-parse", "--absolute-git-dir"])?
                .stdout
                .trim(),
        )?;
        let repo_gitdir = fs::canonicalize(
            git_checked(&canon_repo, ["rev-parse", "--absolute-git-dir"])?
                .stdout
                .trim(),
        )?;
        if wt_gitdir == repo_gitdir {
            return Err(WitnessHunksError::Msg(format!(
                "scratch worktree resolved to caller git-dir {}",
                repo_gitdir.display()
            )));
        }
        let wt_head = git_checked(&canon_wt, ["rev-parse", "HEAD"])?;
        if wt_head.stdout.trim() != head_sha {
            return Err(WitnessHunksError::Msg(format!(
                "scratch worktree HEAD {} does not match requested {head_sha}",
                wt_head.stdout.trim()
            )));
        }
        Ok(Self {
            repo_root: canon_repo,
            canon_wt,
            dir,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.canon_wt
    }

    fn verify_bound(&self) -> Result<(), WitnessHunksError> {
        if !self.canon_wt.join(".git").is_file() {
            return Err(WitnessHunksError::Msg(format!(
                "scratch worktree {} is no longer a linked worktree",
                self.canon_wt.display()
            )));
        }
        let wt_top = fs::canonicalize(
            git_checked(&self.canon_wt, ["rev-parse", "--show-toplevel"])?
                .stdout
                .trim(),
        )?;
        if wt_top != self.canon_wt {
            return Err(WitnessHunksError::Msg(format!(
                "scratch worktree binding drifted: expected {}, got {}",
                self.canon_wt.display(),
                wt_top.display()
            )));
        }
        Ok(())
    }

    pub(crate) fn apply_reverse_hunk(&self, hunk: &DiffHunk) -> Result<(), WitnessHunksError> {
        self.verify_bound()?;
        validate_relative_repo_path(&hunk.path)?;
        let mut child = git_cmd(&self.canon_wt)
            .args(["apply", "-R", "--unidiff-zero"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(hunk.single_hunk_patch().as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let d = String::from_utf8_lossy(&out.stderr);
            return Err(WitnessHunksError::Msg(format!(
                "revert '{}' failed: {}",
                hunk.id(),
                d.trim()
            )));
        }
        Ok(())
    }

    pub(crate) fn restore_hunk_file(&self, hunk: &DiffHunk) -> Result<(), WitnessHunksError> {
        self.verify_bound()?;
        validate_relative_repo_path(&hunk.path)?;
        if hunk.is_deleted_file {
            match fs::remove_file(self.canon_wt.join(&hunk.path)) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            }
        } else {
            git_checked(
                &self.canon_wt,
                ["checkout", "--force", "HEAD", "--", &hunk.path],
            )?;
            Ok(())
        }
    }
}

impl Drop for ScratchWorktree {
    fn drop(&mut self) {
        let p = self.dir.path().to_string_lossy().into_owned();
        let _ = git_checked(&self.repo_root, ["worktree", "remove", "--force", &p]);
        let _ = git_checked(&self.repo_root, ["worktree", "prune"]);
    }
}

fn crate_pkg_name(worktree: &Path, dir: &str) -> Option<String> {
    let raw = fs::read_to_string(worktree.join("crates").join(dir).join("Cargo.toml")).ok()?;
    raw.parse::<toml::Value>()
        .ok()?
        .get("package")?
        .get("name")?
        .as_str()
        .map(str::to_owned)
}

fn platform_feature_args(worktree: &Path, pkg: &str, extra: &[String]) -> Vec<String> {
    let host = if cfg!(target_os = "linux") {
        "platform-linux"
    } else if cfg!(target_os = "freebsd") {
        "platform-freebsd"
    } else if cfg!(target_os = "netbsd") {
        "platform-netbsd"
    } else {
        return Vec::new();
    };
    if extra
        .iter()
        .any(|a| a == "--no-default-features" || a == "--features" || a.starts_with("--features="))
    {
        return Vec::new();
    }
    let raw = fs::read_to_string(worktree.join("crates").join(pkg).join("Cargo.toml")).ok();
    let doc = raw.and_then(|r| r.parse::<toml::Value>().ok());
    let arr = doc
        .as_ref()
        .and_then(|d| d.get("features")?.get("default")?.as_array());
    let feats: Vec<&str> = arr
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .collect();
    if !feats.contains(&"platform-macos") {
        return Vec::new();
    }
    let mapped: Vec<&str> = feats
        .into_iter()
        .map(|f| if f == "platform-macos" { host } else { f })
        .collect();
    vec![
        "--no-default-features".into(),
        "--features".into(),
        mapped.join(","),
    ]
}

#[derive(Debug, Clone)]
struct ActiveTarget {
    pkg: String,
    target_args: Vec<String>,
}

fn cargo_test_cmd(wt: &Path, target_dir: &Path, pkg: &str, extra: &[String]) -> Command {
    let mut cmd = command::locked_cargo();
    command::sanitize_cargo_package_env(&mut cmd);
    sanitize_git_env(&mut cmd);
    cmd.current_dir(wt)
        .env("CARGO_TARGET_DIR", target_dir)
        .args(["test", "-p", pkg])
        .args(platform_feature_args(wt, pkg, extra))
        .args(extra);
    cmd
}

fn apply_target_scope(cmd: &mut Command, t: &ActiveTarget, extra: &[String]) {
    let scoped = extra.iter().any(|a| {
        matches!(a.as_str(), "--lib" | "--test" | "--bin" | "--doc")
            || a.starts_with("--test=")
            || a.starts_with("--bin=")
    });
    if !scoped {
        cmd.args(&t.target_args);
    }
}

fn discover_targets(
    wt: &Path,
    td: &Path,
    pkg: &str,
    filters: &[String],
    extra: &[String],
) -> Result<Vec<ActiveTarget>, WitnessHunksError> {
    let out = cargo_test_cmd(wt, td, pkg, extra)
        .args(["--no-run", "--message-format=json"])
        .output()?;
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    if !out.status.success() {
        return Err(WitnessHunksError::Msg(format!(
            "baseline build failed in {pkg}:\n{stdout}\n{stderr}"
        )));
    }
    let (mut targets, mut seen) = (Vec::new(), BTreeSet::new());
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["reason"] != "compiler-artifact" || v["profile"]["test"] != true {
            continue;
        }
        let (Some(exe), Some(name)) = (v["executable"].as_str(), v["target"]["name"].as_str())
        else {
            continue;
        };
        let kinds: Vec<&str> = v["target"]["kind"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let ta = if kinds
            .iter()
            .any(|k| matches!(*k, "lib" | "rlib" | "proc-macro"))
        {
            vec!["--lib".into()]
        } else if kinds.contains(&"test") {
            vec!["--test".into(), name.into()]
        } else if kinds.contains(&"bin") {
            vec!["--bin".into(), name.into()]
        } else {
            continue;
        };
        let mut list_cmd = Command::new(exe);
        sanitize_git_env(&mut list_cmd);
        let list = list_cmd
            .args(filters)
            .arg("--list")
            .current_dir(wt)
            .output()?;
        let listed = String::from_utf8_lossy(&list.stdout)
            .lines()
            .filter(|l| l.trim_end().ends_with(": test"))
            .count();
        if list.status.success() && listed > 0 && seen.insert(ta.clone()) {
            targets.push(ActiveTarget {
                pkg: pkg.into(),
                target_args: ta,
            });
        }
    }
    Ok(targets)
}

/// Extract a confirmed rustc compiler error from Cargo `--message-format=json`
/// output. Returns `None` if Cargo failed for a non-compiler reason (lockfile,
/// bad argument, missing runner, I/O, etc.).
pub(crate) fn extract_rustc_compile_error(json_stdout: &str) -> Option<String> {
    for line in json_stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["reason"] == "compiler-message" && v["message"]["level"] == "error" {
            let msg = v["message"]["message"].as_str().unwrap_or("").trim();
            if msg.is_empty() {
                continue;
            }
            if let Some(code) = v["message"]["code"]["code"].as_str() {
                return Some(format!("error[{code}]: {msg}"));
            }
            return Some(format!("error: {msg}"));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TestSummary {
    pub saw_summary: bool,
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
}

pub(crate) fn parse_test_summary(stdout: &str) -> TestSummary {
    let mut sum = TestSummary::default();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("test result: ok.")
            .or_else(|| trimmed.strip_prefix("test result: FAILED."))
        else {
            continue;
        };
        sum.saw_summary = true;
        for part in rest.split(';') {
            let mut it = part.split_whitespace();
            let Some(num_s) = it.next() else { continue };
            let Some(label) = it.next() else { continue };
            let Ok(n) = num_s.parse::<usize>() else {
                continue;
            };
            match label {
                "passed" => sum.passed += n,
                "failed" => sum.failed += n,
                "ignored" => sum.ignored += n,
                _ => {}
            }
        }
    }
    sum
}

pub(crate) fn extract_named_test_failure(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|l| {
        Some(
            l.trim()
                .strip_prefix("test ")?
                .strip_suffix(" ... FAILED")?
                .trim()
                .to_string(),
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TestRunOutcome {
    Passed { passed: usize, ignored: usize },
    Failed { witness: String },
}

fn compile_target(
    wt: &Path,
    td: &Path,
    t: &ActiveTarget,
    extra: &[String],
) -> Result<Result<(), String>, WitnessHunksError> {
    let mut cmd = cargo_test_cmd(wt, td, &t.pkg, extra);
    apply_target_scope(&mut cmd, t, extra);
    let out = cmd.args(["--no-run", "--message-format=json"]).output()?;
    if out.status.success() {
        return Ok(Ok(()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if let Some(diag) = extract_rustc_compile_error(&stdout) {
        return Ok(Err(diag));
    }
    Err(WitnessHunksError::Msg(format!(
        "cargo build failed without a confirmed rustc compiler error in {} (exit {}):\n{}",
        t.pkg,
        out.status,
        stderr.trim()
    )))
}

fn exec_target(
    wt: &Path,
    td: &Path,
    t: &ActiveTarget,
    filters: &[String],
    extra: &[String],
) -> Result<TestRunOutcome, WitnessHunksError> {
    let mut cmd = cargo_test_cmd(wt, td, &t.pkg, extra);
    apply_target_scope(&mut cmd, t, extra);
    let out = cmd.arg("--").args(filters).output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let summary = parse_test_summary(&stdout);
    if out.status.success() {
        if !summary.saw_summary {
            return Err(WitnessHunksError::Msg(format!(
                "test harness in {} exited 0 without a `test result:` summary",
                t.pkg
            )));
        }
        return Ok(TestRunOutcome::Passed {
            passed: summary.passed,
            ignored: summary.ignored,
        });
    }
    if let Some(failed_test) = extract_named_test_failure(&stdout)
        && summary.failed > 0
    {
        return Ok(TestRunOutcome::Failed {
            witness: format!("{}::{failed_test}", t.pkg),
        });
    }
    Err(WitnessHunksError::Msg(format!(
        "test command failed without an established witness failure in {} (exit {}):\nstdout:\n{}\nstderr:\n{}",
        t.pkg,
        out.status,
        stdout.trim(),
        stderr.trim()
    )))
}

fn md_code(s: &str) -> String {
    let e = s.replace('|', "\\|");
    if e.contains('`') {
        format!("`` {e} ``")
    } else {
        format!("`{e}`")
    }
}

pub fn render_markdown(report: &WitnessHunksReport) -> String {
    let mut out = String::from("| Hunk | Status | Witness / Reason |\n| --- | --- | --- |\n");
    for h in &report.hunks {
        let status = match (h.status, h.kill_kind) {
            (HunkStatus::Killed, Some(KillKind::CompileError)) => "KILLED (compile)",
            (HunkStatus::Killed, _) => "KILLED",
            (HunkStatus::Survived, _) => "SURVIVED",
            (HunkStatus::Waived, _) => "WAIVED",
        };
        let detail = match h.status {
            HunkStatus::Killed => h
                .witness
                .as_deref()
                .map(md_code)
                .unwrap_or_else(|| "—".into()),
            HunkStatus::Survived => h
                .stale_waiver_sha
                .as_deref()
                .map(|sha| format!("stale waiver (bound to `{sha}`)"))
                .unwrap_or_else(|| "—".into()),
            HunkStatus::Waived => h
                .waiver_reason
                .as_deref()
                .unwrap_or("waived")
                .replace('|', "\\|"),
        };
        out.push_str(&format!("| `{}` | {status} | {detail} |\n", h.id));
    }
    if !report.stale_waivers.is_empty() {
        out.push_str(&format!(
            "\nNote: ignored {} stale waiver(s) not bound to `{}`:\n",
            report.stale_waivers.len(),
            report.head
        ));
        for sw in &report.stale_waivers {
            out.push_str(&format!("- `{}` (bound to `{}`)\n", sw.id, sw.bound_sha));
        }
    }
    if !report.unsupported_changes.is_empty() {
        out.push_str("\n| Unsupported production change | Kind | Detail |\n| --- | --- | --- |\n");
        for u in &report.unsupported_changes {
            out.push_str(&format!(
                "| `{}` | `{:?}` | {} |\n",
                u.path,
                u.kind,
                u.detail.replace('|', "\\|")
            ));
        }
    }
    let secs = report.duration_ms as f64 / 1000.0;
    if report.unsupported_changes.is_empty() {
        out.push_str(&format!(
            "\nSummary: {} killed, {} survived, {} waived ({} test-only skipped, {} comment-only skipped) in {secs:.2}s\n",
            report.killed,
            report.survived,
            report.waived,
            report.skipped_test_hunks,
            report.skipped_comment_hunks
        ));
    } else {
        out.push_str(&format!(
            "\nSummary: {} killed, {} survived, {} waived, {} unsupported ({} test-only skipped, {} comment-only skipped) in {secs:.2}s\n",
            report.killed,
            report.survived,
            report.waived,
            report.unsupported_changes.len(),
            report.skipped_test_hunks,
            report.skipped_comment_hunks
        ));
    }
    out
}

fn to_result(
    h: &DiffHunk,
    status: HunkStatus,
    kill_kind: Option<KillKind>,
    witness: Option<String>,
    waiver_reason: Option<String>,
    duration_ms: u64,
) -> HunkResult {
    HunkResult {
        id: h.id(),
        path: h.path.clone(),
        old_start: h.old_start,
        old_count: h.old_count,
        new_start: h.changed_new_start,
        new_count: h.changed_new_count,
        status,
        kill_kind,
        witness,
        waiver_reason,
        stale_waiver_sha: None,
        duration_ms,
    }
}

fn eval_hunk(
    scratch: &ScratchWorktree,
    td: &Path,
    hunk: &DiffHunk,
    targets: &[ActiveTarget],
    args: &WitnessHunksArgs,
) -> Result<HunkResult, WitnessHunksError> {
    let t0 = Instant::now();
    scratch.apply_reverse_hunk(hunk)?;
    let own = hunk
        .crate_dir_name()
        .and_then(|d| crate_pkg_name(scratch.path(), d));
    let ordered = targets
        .iter()
        .filter(|t| own.as_ref() == Some(&t.pkg))
        .chain(targets.iter().filter(|t| own.as_ref() != Some(&t.pkg)));
    let (mut killed, mut run_err) = (None, None);
    for t in ordered {
        match compile_target(scratch.path(), td, t, &args.cargo_args) {
            Ok(Err(diag)) => {
                killed = Some((KillKind::CompileError, format!("compile error: {diag}")));
                break;
            }
            Err(e) => {
                run_err = Some(e);
                break;
            }
            Ok(Ok(())) => {}
        }
        match exec_target(scratch.path(), td, t, &args.tests, &args.cargo_args) {
            Ok(TestRunOutcome::Passed { passed, .. }) if passed > 0 => {}
            Ok(TestRunOutcome::Passed { ignored, .. }) => {
                run_err = Some(WitnessHunksError::Msg(format!(
                    "witness target {} executed 0 tests after reverting '{}' ({ignored} ignored)",
                    t.pkg,
                    hunk.id()
                )));
                break;
            }
            Ok(TestRunOutcome::Failed { witness }) => {
                killed = Some((KillKind::TestFailed, witness));
                break;
            }
            Err(e) => {
                run_err = Some(e);
                break;
            }
        }
    }
    let restore = scratch.restore_hunk_file(hunk);
    if let Some(e) = run_err {
        return Err(e);
    }
    restore?;
    let dur = t0.elapsed().as_millis() as u64;
    Ok(match killed {
        Some((k, w)) => to_result(hunk, HunkStatus::Killed, Some(k), Some(w), None, dur),
        None => to_result(hunk, HunkStatus::Survived, None, None, None, dur),
    })
}

pub fn run(
    repo_root: &Path,
    args: &WitnessHunksArgs,
    writer: &mut dyn Write,
) -> Result<(), WitnessHunksError> {
    if args.base.is_none() && args.patch.is_none() {
        return Err(WitnessHunksError::Msg(
            "either --base or --patch is required".into(),
        ));
    }
    let started = Instant::now();
    let rev = |r: &str| -> Result<String, WitnessHunksError> {
        let out = git_checked(
            repo_root,
            ["rev-parse", "--verify", &format!("{r}^{{commit}}")],
        )?;
        Ok(out.stdout.trim().to_string())
    };
    let head_sha = rev(&args.head)?;
    let (diff_text, base_sha, patch_display) = match &args.patch {
        Some(p) => (fs::read_to_string(p)?, None, Some(p.display().to_string())),
        None => {
            let b = rev(args.base.as_deref().unwrap_or("HEAD~1"))?;
            let out = git_checked(
                repo_root,
                [
                    "diff",
                    "-U0",
                    "--no-color",
                    "--no-ext-diff",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    &b,
                    &head_sha,
                ],
            )?;
            (out.stdout, Some(b), None)
        }
    };

    let parsed = parse_diff(&diff_text)?;
    if args.patch.is_some() && parsed.hunks.is_empty() && parsed.structural_changes.is_empty() {
        return Err(WitnessHunksError::Msg(
            "patch does not contain a valid unified diff".into(),
        ));
    }

    let unsupported_changes: Vec<UnsupportedChange> = parsed
        .structural_changes
        .into_iter()
        .filter(|u| {
            is_candidate_production_path(&u.path)
                || u.old_path
                    .as_deref()
                    .is_some_and(is_candidate_production_path)
        })
        .collect();

    let mut waivers = ParsedWaivers::default();
    if let Some(p) = &args.waivers {
        waivers.extend(parse_waivers(&fs::read_to_string(p)?, &head_sha)?);
    }
    if let Some(pr) = args.pr {
        let mut gh = Command::new("gh");
        sanitize_git_env(&mut gh);
        let out = gh
            .args(["pr", "view", &pr.to_string(), "--json", "body,headRefOid"])
            .current_dir(repo_root)
            .output()
            .map_err(|source| CommandError::Spawn {
                program: "gh".into(),
                source,
            })?;
        if !out.status.success() {
            return Err(CommandError::NonZeroExit {
                program: "gh".into(),
                status: out.status,
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }
            .into());
        }
        let body_json = String::from_utf8_lossy(&out.stdout);
        waivers.extend(parse_pr_waivers_json(pr, &body_json, &head_sha)?);
    }

    let scratch = ScratchWorktree::create(repo_root, &head_sha)?;
    let td = args
        .target_dir
        .clone()
        .or_else(|| std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from))
        .unwrap_or_else(|| repo_root.join("target"));

    let base_source = match base_sha.as_deref() {
        Some(rev) => BaseSource::GitRev { repo_root, rev },
        None => BaseSource::Unavailable,
    };
    let all_hunks = parsed.hunks;
    let (prod_hunks, skipped_test_hunks, skipped_comment_hunks) =
        filter_production_hunks(scratch.path(), base_source, all_hunks.clone());

    let mut active_targets = Vec::new();
    if prod_hunks
        .iter()
        .any(|h| !waivers.active.contains_key(&h.id()))
    {
        let mut seen = BTreeSet::new();
        let candidates: Vec<String> = if !args.packages.is_empty() {
            args.packages
                .iter()
                .filter(|p| seen.insert((*p).clone()))
                .cloned()
                .collect()
        } else {
            all_hunks
                .iter()
                .filter_map(|h| crate_pkg_name(scratch.path(), h.crate_dir_name()?))
                .filter(|p| seen.insert(p.clone()))
                .collect()
        };
        if candidates.is_empty() {
            return Err(WitnessHunksError::Msg(
                "no packages via -p and none inferred".into(),
            ));
        }
        let mut discovered = Vec::new();
        for pkg in &candidates {
            discovered.extend(discover_targets(
                scratch.path(),
                &td,
                pkg,
                &args.tests,
                &args.cargo_args,
            )?);
        }
        if discovered.is_empty() {
            return Err(WitnessHunksError::Msg(format!(
                "no tests matched {:?} in {:?}",
                args.tests, candidates
            )));
        }
        let mut total_ignored = 0usize;
        for t in discovered {
            match exec_target(scratch.path(), &td, &t, &args.tests, &args.cargo_args)? {
                TestRunOutcome::Passed { passed, ignored } if passed > 0 => {
                    total_ignored += ignored;
                    active_targets.push(t);
                }
                TestRunOutcome::Passed { ignored, .. } => {
                    total_ignored += ignored;
                }
                TestRunOutcome::Failed { witness } => {
                    return Err(WitnessHunksError::Msg(format!(
                        "baseline failed in {}: {witness}",
                        t.pkg
                    )));
                }
            }
        }
        if active_targets.is_empty() {
            return Err(WitnessHunksError::Msg(format!(
                "baseline executed 0 tests for {:?} in {:?} ({total_ignored} ignored; select runnable witnesses)",
                args.tests, candidates
            )));
        }
    }

    let mut results = Vec::with_capacity(prod_hunks.len());
    for (idx, h) in prod_hunks.iter().enumerate() {
        let r = match waivers.active.get(&h.id()) {
            Some(reason) => to_result(h, HunkStatus::Waived, None, None, Some(reason.clone()), 0),
            None => {
                let mut r = eval_hunk(&scratch, &td, h, &active_targets, args)?;
                if r.status == HunkStatus::Survived {
                    r.stale_waiver_sha = waivers.stale.get(&h.id()).cloned();
                }
                eprintln!(
                    "witness-hunks: [{}/{}] {} -> {:?} ({}ms)",
                    idx + 1,
                    prod_hunks.len(),
                    r.id,
                    r.status,
                    r.duration_ms
                );
                r
            }
        };
        results.push(r);
    }

    let cnt = |st| results.iter().filter(|r| r.status == st).count();
    let (killed, survived, waived) = (
        cnt(HunkStatus::Killed),
        cnt(HunkStatus::Survived),
        cnt(HunkStatus::Waived),
    );
    let packages = active_targets
        .iter()
        .map(|t| t.pkg.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let stale_waivers: Vec<StaleWaiver> = waivers
        .stale
        .iter()
        .map(|(id, bound_sha)| {
            eprintln!(
                "witness-hunks: note: ignoring stale waiver for {id} (bound to {bound_sha}, head is {head_sha})"
            );
            StaleWaiver {
                id: id.clone(),
                bound_sha: bound_sha.clone(),
            }
        })
        .collect();
    let unsupported_count = unsupported_changes.len();
    let report = WitnessHunksReport {
        schema_version: 1,
        head: head_sha,
        base: base_sha,
        patch: patch_display,
        packages,
        tests: args.tests.clone(),
        skipped_test_hunks,
        skipped_comment_hunks,
        killed,
        survived,
        waived,
        stale_waivers,
        unsupported_changes,
        duration_ms: started.elapsed().as_millis() as u64,
        hunks: results,
    };
    let json_text = serde_json::to_string_pretty(&report)?;
    if let Some(path) = &args.json {
        fs::write(path, format!("{json_text}\n"))?;
    }
    let md = render_markdown(&report);
    match args.format {
        OutputFormat::Markdown => write!(writer, "{md}")?,
        OutputFormat::Json => writeln!(writer, "{json_text}")?,
        OutputFormat::Both => write!(writer, "{md}\n```json\n{json_text}\n```\n")?,
    }
    if survived > 0 {
        return Err(WitnessHunksError::Survived(survived));
    }
    if unsupported_count > 0 {
        return Err(WitnessHunksError::Unsupported(unsupported_count));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn git_commit(root: &Path, msg: &str) -> String {
        git_checked(root, ["add", "."]).unwrap();
        git_checked(root, ["commit", "-q", "-m", msg]).unwrap();
        git_checked(root, ["rev-parse", "HEAD"])
            .unwrap()
            .stdout
            .trim()
            .to_string()
    }

    fn init_git(root: &Path) {
        git_checked(root, ["init", "-q"]).unwrap();
        git_checked(root, ["config", "user.email", "t@e"]).unwrap();
        git_checked(root, ["config", "user.name", "t@e"]).unwrap();
    }

    fn setup_mini_repo(root: &Path, base_lib: &str, head_lib: &str) -> (String, String) {
        init_git(root);
        fs::create_dir_all(root.join("crates/mini/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/mini\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/Cargo.toml"),
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("crates/mini/src/lib.rs"), base_lib).unwrap();
        let mut lock_cmd = Command::new("cargo");
        sanitize_git_env(&mut lock_cmd);
        command::sanitize_cargo_package_env(&mut lock_cmd);
        let st = lock_cmd
            .arg("generate-lockfile")
            .current_dir(root)
            .status()
            .unwrap();
        assert!(st.success());
        let base = git_commit(root, "base");
        fs::write(root.join("crates/mini/src/lib.rs"), head_lib).unwrap();
        let head = git_commit(root, "head");
        (base, head)
    }

    #[test]
    fn parses_u0_hunks_add_modify_delete_and_new_file() {
        let diff = concat!(
            "diff --git a/crates/foo/src/lib.rs b/crates/foo/src/lib.rs\n",
            "--- a/crates/foo/src/lib.rs\n",
            "+++ b/crates/foo/src/lib.rs\n",
            "@@ -10,0 +11,2 @@\n",
            "+    let x = 1;\n",
            "+    let y = 2;\n",
            "@@ -20 +22 @@\n",
            "-    old();\n",
            "+    new();\n",
            "@@ -30,2 +31,0 @@\n",
            "-    dead1();\n",
            "-    dead2();\n",
            "diff --git a/crates/foo/src/added.rs b/crates/foo/src/added.rs\n",
            "new file mode 100755\n",
            "--- /dev/null\n",
            "+++ b/crates/foo/src/added.rs\n",
            "@@ -0,0 +1,2 @@\n",
            "+pub fn hi() {}\n",
            "+pub fn lo() {}\n",
            "diff --git \"a/crates/foo/src/caf\\303\\251.rs\" \"b/crates/foo/src/caf\\303\\251.rs\"\n",
            "--- \"a/crates/foo/src/caf\\303\\251.rs\"\n",
            "+++ \"b/crates/foo/src/caf\\303\\251.rs\"\n",
            "@@ -1 +1 @@\n",
            "-pub fn x() -> u8 { 1 }\n",
            "+pub fn x() -> u8 { 2 }\n",
        );
        let h = parse_diff_hunks(diff).unwrap();
        assert_eq!(h.len(), 5);
        assert_eq!(h[0].id(), "crates/foo/src/lib.rs:11-12");
        assert_eq!(h[1].id(), "crates/foo/src/lib.rs:22");
        assert_eq!(
            (h[2].id(), h[2].changed_new_count),
            ("crates/foo/src/lib.rs:31".into(), 0)
        );
        assert!(h[3].is_new_file && h[3].id() == "crates/foo/src/added.rs:1-2");
        assert_eq!(h[3].new_mode.as_deref(), Some("100755"));
        assert!(h[3].single_hunk_patch().contains("new file mode 100755\n"));
        assert_eq!(h[4].path, "crates/foo/src/café.rs");
    }

    #[test]
    fn skips_test_paths_cfg_test_items_and_comments_but_keeps_doctests() {
        assert!(is_candidate_production_path("crates/a/src/lib.rs"));
        assert!(is_candidate_production_path(
            "crates/carrick-vmm-hvf/csrc/carrick_shim.c"
        ));
        assert!(is_candidate_production_path(
            "crates/carrick-el1-linux/link.ld"
        ));
        assert!(!is_candidate_production_path("crates/a/tests/it.rs"));
        assert!(!is_candidate_production_path("crates/README.md"));

        let base_dir = tempfile::tempdir().unwrap();
        let head_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(base_dir.path().join("crates/demo/src")).unwrap();
        fs::create_dir_all(head_dir.path().join("crates/demo/src")).unwrap();

        let base_src = concat!(
            "/// Old doc\n",                                         // 1
            "/// ```\n",                                             // 2
            "/// assert_eq!(1, 2);\n",                               // 3
            "/// ```\n",                                             // 4
            "/// ~~~\n",                                             // 5
            "/// assert_eq!(2, 3);\n",                               // 6
            "/// ~~~\n",                                             // 7
            "pub const S: &str = \"a\n",                             // 8
            "// old string data\n",                                  // 9
            "b\";\n",                                                // 10
            "pub fn p() -> u32 {\n",                                 // 11
            "    0\n",                                               // 12
            "}\n",                                                   // 13
            "pub fn mixed() -> u32 { 1 } #[cfg(test)] fn mt() {}\n", // 14
            "#[cfg(test)]\n",                                        // 15
            "mod t {\n",                                             // 16
            "    #[test]\n",                                         // 17
            "    fn bad() {}\n",                                     // 18
            "}\n",                                                   // 19
        );
        let head_src = concat!(
            "/// New doc\n",                                         // 1
            "/// ```\n",                                             // 2
            "/// assert_eq!(1, 1);\n",                               // 3
            "/// ```\n",                                             // 4
            "/// ~~~\n",                                             // 5
            "/// assert_eq!(2, 2);\n",                               // 6
            "/// ~~~\n",                                             // 7
            "pub const S: &str = \"a\n",                             // 8
            "// new string data\n",                                  // 9
            "b\";\n",                                                // 10
            "pub fn p() -> u32 {\n",                                 // 11
            "    1\n",                                               // 12
            "}\n",                                                   // 13
            "pub fn mixed() -> u32 { 2 } #[cfg(test)] fn mt() {}\n", // 14
            "#[cfg(test)]\n",                                        // 15
            "mod t {\n",                                             // 16
            "    #[test]\n",                                         // 17
            "    fn ok() {}\n",                                      // 18
            "}\n",                                                   // 19
        );
        fs::write(base_dir.path().join("crates/demo/src/lib.rs"), base_src).unwrap();
        fs::write(head_dir.path().join("crates/demo/src/lib.rs"), head_src).unwrap();

        let mk = |l: usize, b: &[&str]| DiffHunk {
            old_path: "crates/demo/src/lib.rs".into(),
            path: "crates/demo/src/lib.rs".into(),
            old_start: l,
            old_count: 1,
            new_start: l,
            new_count: 1,
            changed_old_start: l,
            changed_old_count: 1,
            changed_new_start: l,
            changed_new_count: 1,
            is_new_file: false,
            is_deleted_file: false,
            is_rename: false,
            old_mode: None,
            new_mode: None,
            body_lines: b.iter().map(|s| (*s).to_owned()).collect(),
        };
        let list = vec![
            mk(1, &["-/// Old doc", "+/// New doc"]),
            mk(3, &["-/// assert_eq!(1, 2);", "+/// assert_eq!(1, 1);"]),
            mk(6, &["-/// assert_eq!(2, 3);", "+/// assert_eq!(2, 2);"]),
            mk(9, &["-// old string data", "+// new string data"]),
            mk(12, &["-    0", "+    1"]),
            mk(
                14,
                &[
                    "-pub fn mixed() -> u32 { 1 } #[cfg(test)] fn mt() {}",
                    "+pub fn mixed() -> u32 { 2 } #[cfg(test)] fn mt() {}",
                ],
            ),
            mk(18, &["-    fn bad() {}", "+    fn ok() {}"]),
        ];
        let (kept, st, sc) =
            filter_production_hunks(head_dir.path(), BaseSource::Worktree(base_dir.path()), list);
        assert_eq!((st, sc), (1, 1));
        assert_eq!(
            kept.iter().map(DiffHunk::id).collect::<Vec<_>>(),
            vec![
                "crates/demo/src/lib.rs:3",
                "crates/demo/src/lib.rs:6",
                "crates/demo/src/lib.rs:9",
                "crates/demo/src/lib.rs:12",
                "crates/demo/src/lib.rs:14",
            ]
        );
    }

    #[test]
    fn adding_cfg_test_to_production_item_is_not_skipped_and_survives() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn prod() -> u32 { 1 }\n",
            "pub fn kept() -> u32 { 2 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_kept() { assert_eq!(super::kept(), 2); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "#[cfg(test)]\n",
            "pub fn prod() -> u32 { 1 }\n",
            "pub fn kept() -> u32 { 2 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_kept() { assert_eq!(super::kept(), 2); }\n",
            "}\n",
        );
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);
        let args = WitnessHunksArgs {
            base: Some(base),
            head,
            patch: None,
            packages: vec![],
            tests: vec!["check_kept".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf = Vec::new();
        let err = run(root, &args, &mut buf).unwrap_err();
        assert!(
            matches!(err, WitnessHunksError::Survived(1)),
            "expected adding #[cfg(test)] to prod fn to report SURVIVED, got: {err}"
        );
        let md = String::from_utf8(buf).unwrap();
        assert!(
            md.contains("| `crates/mini/src/lib.rs:1` | SURVIVED | — |"),
            "{md}"
        );

        // Moving the closing `}` of `#[cfg(test)] mod t` down past a production
        // function must NOT skip the deletion hunk of the old `}` line.
        let base_move = concat!(
            "#[cfg(test)]\n",                                          // 1
            "mod t {\n",                                               // 2
            "    #[test]\n",                                           // 3
            "    fn check_kept() { assert_eq!(super::kept(), 2); }\n", // 4
            "}\n",                                                     // 5
            "pub fn prod() -> u32 { 1 }\n",                            // 6
            "pub fn kept() -> u32 { 2 }\n",                            // 7
        );
        let head_move = concat!(
            "#[cfg(test)]\n",                                          // 1
            "mod t {\n",                                               // 2
            "    #[test]\n",                                           // 3
            "    fn check_kept() { assert_eq!(super::kept(), 2); }\n", // 4
            "pub fn prod() -> u32 { 1 }\n",                            // 5
            "}\n",                                                     // 6
            "pub fn kept() -> u32 { 2 }\n",                            // 7
        );
        let dir2 = tempfile::tempdir().unwrap();
        let (base2, head2) = setup_mini_repo(dir2.path(), base_move, head_move);
        let diff2 = git_checked(
            dir2.path(),
            [
                "diff",
                "-U0",
                "--no-color",
                "--no-ext-diff",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                &base2,
                &head2,
            ],
        )
        .unwrap()
        .stdout;
        let hunks2 = parse_diff_hunks(&diff2).unwrap();
        assert_eq!(hunks2.len(), 2, "expected 2 hunks for moving `}}`: {diff2}");
        let (kept2, st2, sc2) = filter_production_hunks(
            dir2.path(),
            BaseSource::GitRev {
                repo_root: dir2.path(),
                rev: &base2,
            },
            hunks2,
        );
        assert_eq!(
            (kept2.len(), st2, sc2),
            (2, 0, 0),
            "neither hunk moving `}}` past a production item may be skipped as test-only"
        );
    }

    #[test]
    fn multiline_string_with_double_slash_and_tilde_doctest_are_not_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub const BANNER: &str = \"top\n",
            "// v1\n",
            "end\";\n",
            "/// ~~~\n",
            "/// assert_eq!(1, 1);\n",
            "/// ~~~\n",
            "pub fn kept() -> u32 { 2 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_kept() { assert_eq!(super::kept(), 2); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "pub const BANNER: &str = \"top\n",
            "// v2\n",
            "end\";\n",
            "/// ~~~\n",
            "/// assert_eq!(2, 2);\n",
            "/// ~~~\n",
            "pub fn kept() -> u32 { 2 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_kept() { assert_eq!(super::kept(), 2); }\n",
            "}\n",
        );
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);
        let args = WitnessHunksArgs {
            base: Some(base),
            head,
            patch: None,
            packages: vec![],
            tests: vec!["check_kept".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf = Vec::new();
        let err = run(root, &args, &mut buf).unwrap_err();
        assert!(
            matches!(err, WitnessHunksError::Survived(2)),
            "expected both string-literal `//` and `~~~` doctest hunks to survive, got: {err}"
        );
    }

    #[test]
    fn reverse_applies_each_hunk_independently_including_shifted_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_git(root);
        let rel = "crates/demo/src/lib.rs";
        fs::create_dir_all(root.join("crates/demo/src")).unwrap();
        fs::write(
            root.join(rel),
            "top\nfn a() -> u32 {\n    1\n}\n\nfn b() -> u32 {\n    2\n}\n\nfn c() -> u32 {\n    3\n}\n",
        )
        .unwrap();
        let base = git_commit(root, "base");
        let head_src = "fn a() -> u32 {\n    10\n    + 1\n    + 2\n}\n\nfn b() -> u32 {\n    20\n}\n\nfn c() -> u32 {\n}\n";
        fs::write(root.join(rel), head_src).unwrap();
        let head = git_commit(root, "head");
        let diff = git_checked(root, ["diff", "-U0", "--no-color", &base, &head])
            .unwrap()
            .stdout;
        let hunks = parse_diff_hunks(&diff).unwrap();
        assert_eq!(hunks.len(), 4);
        let scratch = ScratchWorktree::create(root, &head).unwrap();
        for (i, hunk) in hunks.iter().enumerate() {
            scratch.apply_reverse_hunk(hunk).unwrap();
            let m = fs::read_to_string(scratch.path().join(rel)).unwrap();
            assert!(match i {
                0 => m.starts_with("top\nfn a()"),
                1 => m.contains("fn a() -> u32 {\n    1\n}") && m.contains("    20\n}"),
                2 => m.contains("    10\n    + 1\n    + 2\n}") && m.contains("    2\n}"),
                3 => m.contains("fn c() -> u32 {\n    3\n}"),
                _ => false,
            });
            scratch.restore_hunk_file(hunk).unwrap();
            assert_eq!(
                fs::read_to_string(scratch.path().join(rel)).unwrap(),
                head_src
            );
        }
        assert_eq!(fs::read_to_string(root.join(rel)).unwrap(), head_src);
    }

    #[test]
    fn parses_waivers_and_rejects_malformed_lines() {
        let body = format!(
            concat!(
                "```markdown\n",
                "witness-waiver: crates/foo/src/fenced.rs:1 @{sha_a} example in backtick fence\n",
                "```\n",
                "````markdown\n",
                "```\n",
                "witness-waiver: crates/foo/src/fenced4.rs:1 @{sha_a} inside 4-backtick fence\n",
                "````\n",
                "~~~\n",
                "witness-waiver: crates/foo/src/tilde.rs:2 @{sha_a} example in tilde fence\n",
                "~~~\n",
                "<!--\n",
                "witness-waiver: crates/foo/src/html.rs:3 @{sha_a} hidden in html comment\n",
                "-->\n",
                "<!-- inline --> > witness-waiver: crates/foo/src/quote2.rs:4 @{sha_a} quoted\n",
                "> witness-waiver: crates/foo/src/quote.rs:5 @{sha_a} blockquoted\n",
                "> > witness-waiver: crates/foo/src/nested_quote.rs:5 @{sha_a} nested quote\n",
                "> quoted paragraph start:\n",
                "witness-waiver: crates/foo/src/lazy_quote.rs:5 @{sha_a} lazy blockquote continuation\n",
                "\n",
                "    witness-waiver: crates/foo/src/indent.rs:6 @{sha_a} indented code\n",
                "See witness-waiver: crates/foo/src/prose.rs:7 @{sha_a} inline prose\n",
                "witness-waiver: crates/foo/src/stale.rs:8 @{sha_b} bound to different commit\n",
                "- witness-waiver: `crates/foo/src/a.rs:10-12` @{sha_a} pure refactor\n",
                "witness-waiver: crates/foo/src/b.rs:42-42 @{sha_a} diag\n",
                "<!-- unclosed html comment\n",
                "witness-waiver: crates/foo/src/unclosed.rs:9 @{sha_a} hidden to EOF\n",
            ),
            sha_a = SHA_A,
            sha_b = SHA_B
        );
        let w = parse_waivers(&body, SHA_A).unwrap();
        assert_eq!(w.active.len(), 2, "unexpected waivers accepted: {w:?}");
        assert_eq!(w.active["crates/foo/src/a.rs:10-12"], "pure refactor");
        assert_eq!(w.active["crates/foo/src/b.rs:42"], "diag");
        assert_eq!(
            w.stale.get("crates/foo/src/stale.rs:8").map(String::as_str),
            Some(SHA_B)
        );

        // Malformed visible directives are rejected.
        assert!(parse_waivers("witness-waiver: crates/foo/src/a.rs:10", SHA_A).is_err());
        assert!(parse_waivers("witness-waiver: crates/foo/src/a.rs:10 reason", SHA_A).is_err());
        assert!(
            parse_waivers(
                "witness-waiver: crates/foo/src/a.rs:10 @deadbeef reason",
                SHA_A
            )
            .is_err()
        );
        assert!(parse_waivers(&format!("witness-waiver: badspec @{SHA_A} reason"), SHA_A).is_err());

        // PR headRefOid mismatch is rejected.
        let pr_json = format!(
            r#"{{"body": "witness-waiver: crates/foo/src/a.rs:10 @{SHA_A} diag", "headRefOid": "{SHA_B}"}}"#
        );
        let pr_err = parse_pr_waivers_json(99, &pr_json, SHA_A).unwrap_err();
        assert!(
            pr_err.to_string().contains("does not match tested head"),
            "unexpected PR mismatch error: {pr_err}"
        );
        let ok_pr_json = format!(
            r#"{{"body": "witness-waiver: crates/foo/src/a.rs:10 @{SHA_A} diag", "headRefOid": "{SHA_A}"}}"#
        );
        let pr_w = parse_pr_waivers_json(99, &ok_pr_json, SHA_A).unwrap();
        assert_eq!(pr_w.active["crates/foo/src/a.rs:10"], "diag");

        assert_eq!(md_code("error: `foo`"), "`` error: `foo` ``");
    }

    #[test]
    fn failed_eval_command_without_rustc_or_witness_failure_aborts_instead_of_killing() {
        // Non-rustc Cargo failure has no compiler-message error.
        assert_eq!(
            extract_rustc_compile_error("not json\nerror: failed to run"),
            None
        );
        assert_eq!(
            extract_rustc_compile_error(
                r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0425"},"message":"cannot find value `x`"}}"#
            ),
            Some("error[E0425]: cannot find value `x`".into())
        );

        // End-to-end: runner passes baseline on call 1 (creating marker), then
        // fails launch with exit 2 and no `test ... FAILED` during hunk eval
        // on call 2 -> MUST abort with Err(Msg), NEVER report KILLED.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn u() -> u32 { 0 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(1, 1); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "pub fn u() -> u32 { 1 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(1, 1); }\n",
            "}\n",
        );
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);

        let marker = dir.path().join("baseline_ran");
        let runner = dir.path().join("fail_second_run.sh");
        let script = format!(
            "#!/bin/sh\nif [ ! -f '{}' ]; then\n  touch '{}'\n  exec \"$@\"\nfi\necho 'simulated launch failure' >&2\nexit 2\n",
            marker.display(),
            marker.display()
        );
        carrick_test_support::executable::write_executable(&runner, &script);
        let cfg = format!("target.'cfg(all())'.runner=[\"{}\"]", runner.display());

        let args = WitnessHunksArgs {
            base: Some(base),
            head,
            patch: None,
            packages: vec![],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec!["--config".into(), cfg],
        };
        let err = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            marker.exists(),
            "baseline must have executed through runner before eval_hunk"
        );
        assert!(
            err.to_string()
                .contains("without an established witness failure"),
            "expected explicit command-failure refusal during hunk eval, got: {err}"
        );
    }

    #[test]
    fn structural_rename_without_hunks_and_mode_only_change_are_surfaced_and_fail() {
        let diff = concat!(
            "diff --git a/crates/foo/src/a.rs b/crates/foo/src/b.rs\n",
            "similarity index 100%\n",
            "rename from crates/foo/src/a.rs\n",
            "rename to crates/foo/src/b.rs\n",
            "diff --git a/crates/foo/src/run.sh b/crates/foo/src/run.sh\n",
            "old mode 100644\n",
            "new mode 100755\n",
            "diff --git a/crates/foo/src/prod.rs b/crates/foo/tests/prod.rs\n",
            "similarity index 90%\n",
            "rename from crates/foo/src/prod.rs\n",
            "rename to crates/foo/tests/prod.rs\n",
            "--- a/crates/foo/src/prod.rs\n",
            "+++ b/crates/foo/tests/prod.rs\n",
            "@@ -1 +1 @@\n",
            "-pub fn x() -> u8 { 1 }\n",
            "+pub fn x() -> u8 { 2 }\n",
            "diff --git a/crates/foo/src/exec.sh b/crates/foo/src/exec.sh\n",
            "old mode 100644\n",
            "new mode 100755\n",
            "--- a/crates/foo/src/exec.sh\n",
            "+++ b/crates/foo/src/exec.sh\n",
            "@@ -1 +1 @@\n",
            "-echo 1\n",
            "+echo 2\n",
        );
        let parsed = parse_diff(diff).unwrap();
        assert_eq!(parsed.hunks.len(), 2);
        assert_eq!(parsed.structural_changes.len(), 4);
        assert_eq!(
            parsed.structural_changes[0].kind,
            UnsupportedChangeKind::RenameWithoutHunks
        );
        assert_eq!(
            parsed.structural_changes[0].old_path.as_deref(),
            Some("crates/foo/src/a.rs")
        );
        assert_eq!(
            parsed.structural_changes[1].kind,
            UnsupportedChangeKind::ModeOnlyChange
        );
        assert_eq!(
            parsed.structural_changes[2].kind,
            UnsupportedChangeKind::RenameAcrossBoundary
        );
        assert_eq!(
            parsed.structural_changes[3].kind,
            UnsupportedChangeKind::ModeChangeWithHunks
        );
    }

    #[test]
    fn confirmed_rustc_error_kills_while_non_rustc_cargo_failure_aborts() {
        // 1. Real rustc compiler error on single-hunk revert reports KILLED (compile).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn base_fn() -> u32 { 1 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check() { assert_eq!(super::base_fn(), 1); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "pub fn helper() -> u32 { 42 }\n",
            "pub fn base_fn() -> u32 { helper() }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check() { assert_eq!(super::base_fn(), 42); }\n",
            "}\n",
        );
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);
        // Use a single-hunk patch that reverts ONLY the `helper` definition,
        // leaving `base_fn` calling `helper()` -> confirmed rustc E0425.
        let helper_patch = dir.path().join("helper.patch");
        fs::write(
            &helper_patch,
            concat!(
                "diff --git a/crates/mini/src/lib.rs b/crates/mini/src/lib.rs\n",
                "--- a/crates/mini/src/lib.rs\n",
                "+++ b/crates/mini/src/lib.rs\n",
                "@@ -0,0 +1 @@\n",
                "+pub fn helper() -> u32 { 42 }\n",
            ),
        )
        .unwrap();
        let json_path = dir.path().join("compile_kill.json");
        let args = WitnessHunksArgs {
            base: None,
            head: head.clone(),
            patch: Some(helper_patch),
            packages: vec!["mini".into()],
            tests: vec!["check".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: Some(json_path.clone()),
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf = Vec::new();
        run(root, &args, &mut buf).expect("confirmed rustc error must report KILLED (compile)");
        let md = String::from_utf8(buf).unwrap();
        assert!(
            md.contains("| `crates/mini/src/lib.rs:1` | KILLED (compile) |"),
            "{md}"
        );
        let j: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(j["hunks"][0]["kill_kind"].as_str(), Some("compile_error"));

        // 2. Non-rustc Cargo failure during eval_hunk (reverting a Cargo.toml
        // feature passed via --features) has NO compiler-message error -> must
        // abort with Err, NEVER count as KILLED (compile).
        fs::write(
            root.join("crates/mini/Cargo.toml"),
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nextra = []\n",
        )
        .unwrap();
        let head_feat = git_commit(root, "add extra feature");
        let args_feat = WitnessHunksArgs {
            base: Some(head),
            head: head_feat,
            patch: None,
            packages: vec!["mini".into()],
            tests: vec!["check".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec!["--features".into(), "extra".into()],
        };
        let err = run(root, &args_feat, &mut Vec::new()).unwrap_err();
        assert!(
            err.to_string()
                .contains("without a confirmed rustc compiler error"),
            "non-rustc Cargo failure must abort instead of killing, got: {err}"
        );
        let _ = base;
    }

    #[test]
    fn adding_inner_cfg_test_or_removing_cfg_test_from_item_stays_production() {
        // Adding `#![cfg(test)]` to a production file changes base(prod) -> head(test):
        // must NOT be skipped as test-only.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn prod() -> u32 { 1 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check() { assert_eq!(super::prod(), 1); }\n",
            "}\n",
        );
        let head_lib = format!("#![cfg(test)]\n{base_lib}");
        let (base, head) = setup_mini_repo(root, base_lib, &head_lib);
        let args = WitnessHunksArgs {
            base: Some(base),
            head,
            patch: None,
            packages: vec![],
            tests: vec!["check".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let err = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            matches!(err, WitnessHunksError::Survived(1)),
            "adding #![cfg(test)] to a production file must not be skipped, got: {err}"
        );
    }

    #[test]
    fn end_to_end_rename_without_hunks_and_quoted_non_ascii_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn ok() -> u32 { 1 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(super::ok(), 1); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "pub fn ok() -> u32 { 2 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(super::ok(), 2); }\n",
            "}\n",
        );
        let (_, _) = setup_mini_repo(root, base_lib, head_lib);
        git_checked(root, ["config", "core.quotepath", "true"]).unwrap();

        // 1. Pure rename without edits under crates/ surfaces Unsupported(1).
        fs::write(root.join("crates/mini/src/old_mod.rs"), "pub fn m() {}\n").unwrap();
        let b_ren = git_commit(root, "add old_mod");
        git_checked(
            root,
            [
                "mv",
                "crates/mini/src/old_mod.rs",
                "crates/mini/src/new_mod.rs",
            ],
        )
        .unwrap();
        let h_ren = git_commit(root, "rename without edits");
        let args_ren = WitnessHunksArgs {
            base: Some(b_ren),
            head: h_ren,
            patch: None,
            packages: vec!["mini".into()],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf = Vec::new();
        let err = run(root, &args_ren, &mut buf).unwrap_err();
        assert!(
            matches!(err, WitnessHunksError::Unsupported(1)),
            "expected RenameWithoutHunks to fail Unsupported(1), got: {err}"
        );
        assert!(
            String::from_utf8(buf)
                .unwrap()
                .contains("RenameWithoutHunks")
        );

        // 2. Quoted non-ASCII path under crates/ decodes, applies, and reports SURVIVED.
        fs::create_dir_all(root.join("crates/mini/csrc")).unwrap();
        fs::write(
            root.join("crates/mini/csrc/café.c"),
            "int v(void) { return 1; }\n",
        )
        .unwrap();
        let b_q = git_commit(root, "add quoted path");
        fs::write(
            root.join("crates/mini/csrc/café.c"),
            "int v(void) { return 2; }\n",
        )
        .unwrap();
        let h_q = git_commit(root, "edit quoted path");
        let args_q = WitnessHunksArgs {
            base: Some(b_q),
            head: h_q,
            patch: None,
            packages: vec!["mini".into()],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf_q = Vec::new();
        let err_q = run(root, &args_q, &mut buf_q).unwrap_err();
        assert!(
            matches!(err_q, WitnessHunksError::Survived(1)),
            "expected quoted non-ASCII path hunk to apply & report SURVIVED, got: {err_q}"
        );
        assert!(
            String::from_utf8(buf_q)
                .unwrap()
                .contains("crates/mini/csrc/café.c:1")
        );
    }

    #[test]
    fn refuses_unrecognized_patch_and_surfaces_non_rust_and_structural_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn ok() -> u32 { 1 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(super::ok(), 1); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "pub fn ok() -> u32 { 2 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(super::ok(), 2); }\n",
            "}\n",
        );
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);

        // 1. HTML error page OR truncated diff header with no hunks passed to
        // --patch must fail non-zero.
        let bad_patch = dir.path().join("error.html");
        fs::write(&bad_patch, "<html><body>404 Not Found</body></html>\n").unwrap();
        let args = WitnessHunksArgs {
            base: None,
            head: head.clone(),
            patch: Some(bad_patch),
            packages: vec!["mini".into()],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let err = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            err.to_string().contains("valid unified diff"),
            "expected unrecognized patch refusal, got: {err}"
        );
        let trunc_patch = dir.path().join("truncated.patch");
        fs::write(
            &trunc_patch,
            "diff --git a/crates/mini/src/lib.rs b/crates/mini/src/lib.rs\n--- a/crates/mini/src/lib.rs\n+++ b/crates/mini/src/lib.rs\n",
        )
        .unwrap();
        let mut args_trunc = args.clone();
        args_trunc.patch = Some(trunc_patch);
        let err_trunc = run(root, &args_trunc, &mut Vec::new()).unwrap_err();
        assert!(
            err_trunc.to_string().contains("valid unified diff"),
            "expected truncated header-only patch refusal, got: {err_trunc}"
        );

        // 2. Non-Rust production file (.c / .ld) under crates/ must be evaluated
        // and report SURVIVED if unwitnessed.
        fs::create_dir_all(root.join("crates/mini/csrc")).unwrap();
        fs::write(
            root.join("crates/mini/csrc/shim.c"),
            "int x(void) { return 1; }\n",
        )
        .unwrap();
        let base_c = git_commit(root, "add c shim");
        fs::write(
            root.join("crates/mini/csrc/shim.c"),
            "int x(void) { return 2; }\n",
        )
        .unwrap();
        let head_c = git_commit(root, "edit c shim");
        let args_c = WitnessHunksArgs {
            base: Some(base_c),
            head: head_c.clone(),
            patch: None,
            packages: vec![],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf_c = Vec::new();
        let err_c = run(root, &args_c, &mut buf_c).unwrap_err();
        assert!(
            matches!(err_c, WitnessHunksError::Survived(1)),
            "expected unwitnessed C hunk to report SURVIVED, got: {err_c}"
        );
        assert!(
            String::from_utf8(buf_c)
                .unwrap()
                .contains("| `crates/mini/csrc/shim.c:1` | SURVIVED | — |")
        );

        // 3. Binary file change under crates/ surfaces as unsupported and exits non-zero.
        fs::write(root.join("crates/mini/src/blob.bin"), [0u8, 1, 2, 3, 255]).unwrap();
        let head_bin = git_commit(root, "add bin");
        let args_bin = WitnessHunksArgs {
            base: Some(head_c),
            head: head_bin,
            patch: None,
            packages: vec!["mini".into()],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf_bin = Vec::new();
        let err_bin = run(root, &args_bin, &mut buf_bin).unwrap_err();
        assert!(
            matches!(err_bin, WitnessHunksError::Unsupported(1)),
            "expected binary diff to fail Unsupported(1), got: {err_bin}"
        );
        let _ = base;
        let md_bin = String::from_utf8(buf_bin).unwrap();
        assert!(
            md_bin.contains("crates/mini/src/blob.bin") && md_bin.contains("BinaryFile"),
            "expected binary unsupported change in report:\n{md_bin}"
        );
    }

    #[test]
    fn ignored_only_witness_fails_baseline_execution_check() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn x() -> u32 { 0 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    #[ignore]\n    fn only_ignored() { assert_eq!(super::x(), 0); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "pub fn x() -> u32 { 1 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    #[ignore]\n    fn only_ignored() { assert_eq!(super::x(), 1); }\n",
            "}\n",
        );
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);
        let args = WitnessHunksArgs {
            base: Some(base),
            head,
            patch: None,
            packages: vec![],
            tests: vec!["only_ignored".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let err = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            err.to_string().contains("baseline executed 0 tests"),
            "expected ignored-only witness refusal, got: {err}"
        );
    }

    #[test]
    fn end_to_end_kills_witnessed_flags_survivor_rejects_empty_filter_and_honors_waiver() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = "pub fn w() -> u32 {\n    0\n}\npub fn u() -> u32 {\n    0\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn check_w() { assert_eq!(super::w(), 0); }\n}\n";
        let head_lib = "// note\npub fn w() -> u32 {\n    42\n}\npub fn u() -> u32 {\n    99\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn check_w() { assert_eq!(super::w(), 42); }\n}\n";
        let (base, head) = setup_mini_repo(root, base_lib, head_lib);

        let json_path = dir.path().join("report.json");
        let mut args = WitnessHunksArgs {
            base: Some(base),
            head: head.clone(),
            patch: None,
            packages: vec![],
            tests: vec!["no_such_test".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: Some(json_path.clone()),
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let err = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            err.to_string().contains("no tests matched"),
            "expected no-matching-tests refusal, got: {err}"
        );

        args.tests = vec!["check_w".into()];
        let mut buf = Vec::new();
        assert!(matches!(
            run(root, &args, &mut buf).unwrap_err(),
            WitnessHunksError::Survived(1)
        ));
        let md = String::from_utf8(buf).unwrap();
        assert!(
            md.contains("| `crates/mini/src/lib.rs:3` | KILLED | `mini::t::check_w` |"),
            "{md}"
        );
        assert!(
            md.contains("| `crates/mini/src/lib.rs:6` | SURVIVED | — |"),
            "{md}"
        );
        let j: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(
            (
                j["killed"].as_u64(),
                j["survived"].as_u64(),
                j["skipped_test_hunks"].as_u64(),
                j["skipped_comment_hunks"].as_u64()
            ),
            (Some(1), Some(1), Some(1), Some(1))
        );

        // Quoted/fenced/wrong-SHA waiver must still leave hunk SURVIVED.
        let wf = dir.path().join("waivers.txt");
        fs::write(
            &wf,
            format!(
                "```txt\nwitness-waiver: crates/mini/src/lib.rs:6 @{head} fenced\n```\n<!-- witness-waiver: crates/mini/src/lib.rs:6 @{head} html -->\n> witness-waiver: crates/mini/src/lib.rs:6 @{head} quote\nwitness-waiver: crates/mini/src/lib.rs:6 @{head} lazy quote continuation\n\nwitness-waiver: crates/mini/src/lib.rs:6 @{SHA_B} wrong sha\n"
            ),
        )
        .unwrap();
        args.waivers = Some(wf.clone());
        let mut buf_stale = Vec::new();
        assert!(matches!(
            run(root, &args, &mut buf_stale).unwrap_err(),
            WitnessHunksError::Survived(1)
        ));
        let md_stale = String::from_utf8(buf_stale).unwrap();
        assert!(
            md_stale.contains(&format!(
                "| `crates/mini/src/lib.rs:6` | SURVIVED | stale waiver (bound to `{SHA_B}`) |"
            )),
            "expected stale waiver note in report:\n{md_stale}"
        );

        // Visible waiver bound to exact tested head SHA succeeds; a shifted
        // stale waiver for another line still emits a visible ignored note.
        fs::write(
            &wf,
            format!(
                "witness-waiver: crates/mini/src/lib.rs:6 @{head} diag\nwitness-waiver: crates/mini/src/lib.rs:999 @{SHA_B} shifted old waiver\n"
            ),
        )
        .unwrap();
        let mut buf2 = Vec::new();
        run(root, &args, &mut buf2).expect("waived run must succeed");
        let md2 = String::from_utf8(buf2).unwrap();
        assert!(
            md2.contains("| `crates/mini/src/lib.rs:6` | WAIVED | diag |"),
            "{md2}"
        );
        assert!(
            md2.contains("Note: ignored 1 stale waiver(s)")
                && md2.contains(&format!(
                    "`crates/mini/src/lib.rs:999` (bound to `{SHA_B}`)"
                )),
            "expected visible note for shifted stale waiver:\n{md2}"
        );
        let j2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(
            j2["stale_waivers"][0]["id"].as_str(),
            Some("crates/mini/src/lib.rs:999")
        );
        assert_eq!(j2["stale_waivers"][0]["bound_sha"].as_str(), Some(SHA_B));
    }

    #[test]
    fn src_fixtures_and_non_cfg_test_src_dirs_are_production_while_cfg_test_modules_skip() {
        // Only Cargo's top-level test/bench/example target dirs are test-only
        // by path; src/fixtures, src/tests, src/benches, src/examples, and
        // non-Cargo fixtures/ directories must NOT be skipped by path.
        assert!(is_candidate_production_path(
            "crates/carrick-xtask/src/fixtures/candidate_probes.rs"
        ));
        assert!(is_candidate_production_path(
            "crates/mini/src/tests/helper.rs"
        ));
        assert!(is_candidate_production_path(
            "crates/mini/src/benches/util.rs"
        ));
        assert!(is_candidate_production_path(
            "crates/mini/src/examples/util.rs"
        ));
        assert!(is_candidate_production_path(
            "crates/mini/fixtures/helper.c"
        ));
        assert!(!is_candidate_production_path("crates/mini/tests/it.rs"));
        assert!(!is_candidate_production_path(
            "crates/mini/tests/fixtures/helper.rs"
        ));
        assert!(!is_candidate_production_path("crates/mini/benches/b.rs"));
        assert!(!is_candidate_production_path("crates/mini/examples/ex.rs"));

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_git(root);
        fs::create_dir_all(root.join("crates/mini/src/fixtures")).unwrap();
        fs::create_dir_all(root.join("crates/mini/src/tests")).unwrap();
        fs::create_dir_all(root.join("crates/mini/src/cfg_tests")).unwrap();
        fs::create_dir_all(root.join("crates/mini/tests")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/mini\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/Cargo.toml"),
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/lib.rs"),
            concat!(
                "pub mod fixtures;\n",
                "pub mod tests;\n",
                "#[cfg(test)]\nmod unit_tests;\n",
                "#[cfg(test)]\nmod cfg_tests;\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/fixtures.rs"),
            "pub mod policy;\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/fixtures/policy.rs"),
            "pub fn allow_probe() -> bool {\n    true\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/fixtures/orphan.rs"),
            "pub fn unlinked() -> u32 {\n    1\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/tests/mod.rs"),
            "pub mod helper;\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/tests/helper.rs"),
            "pub fn mode() -> u32 {\n    1\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/unit_tests.rs"),
            "#[test]\nfn check_policy() {\n    assert!(crate::fixtures::policy::allow_probe());\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/cfg_tests/mod.rs"),
            "#[test]\nfn cfg_dir_test() {\n    assert_eq!(1, 1);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/tests/integration.rs"),
            "#[test]\nfn integration_smoke() {\n    assert_eq!(1, 1);\n}\n",
        )
        .unwrap();

        let mut lock_cmd = Command::new("cargo");
        sanitize_git_env(&mut lock_cmd);
        command::sanitize_cargo_package_env(&mut lock_cmd);
        assert!(
            lock_cmd
                .arg("generate-lockfile")
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        let base = git_commit(root, "base");

        // Modify production src/fixtures/policy.rs, production src/tests/helper.rs,
        // unreachable src/fixtures/orphan.rs (uncertain -> must include), plus
        // proven #[cfg(test)] src/unit_tests.rs, src/cfg_tests/mod.rs, and Cargo
        // integration test tests/integration.rs.
        fs::write(
            root.join("crates/mini/src/fixtures/policy.rs"),
            "pub fn allow_probe() -> bool {\n    false\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/fixtures/orphan.rs"),
            "pub fn unlinked() -> u32 {\n    2\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/tests/helper.rs"),
            "pub fn mode() -> u32 {\n    2\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/unit_tests.rs"),
            "#[test]\nfn check_policy() {\n    assert!(!crate::fixtures::policy::allow_probe());\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/src/cfg_tests/mod.rs"),
            "#[test]\nfn cfg_dir_test() {\n    assert_eq!(2, 2);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/tests/integration.rs"),
            "#[test]\nfn integration_smoke() {\n    assert_eq!(2, 2);\n}\n",
        )
        .unwrap();
        let head = git_commit(root, "head");

        // 1. Nonexistent filter MUST fail (never silently exit 0 with test skips).
        let json_path = dir.path().join("fixtures_report.json");
        let mut args = WitnessHunksArgs {
            base: Some(base),
            head: head.clone(),
            patch: None,
            packages: vec!["mini".into()],
            tests: vec!["nonexistent_filter_zzz".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: Some(json_path.clone()),
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let err_none = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            err_none.to_string().contains("no tests matched"),
            "expected no-matching-tests refusal for src/fixtures production hunks, got: {err_none}"
        );

        // 2. Real witness kills src/fixtures/policy.rs while unwitnessed
        // src/tests/helper.rs and uncertain src/fixtures/orphan.rs report
        // SURVIVED, and the 3 proven test files skip.
        args.tests = vec!["check_policy".into()];
        let mut buf = Vec::new();
        let err = run(root, &args, &mut buf).unwrap_err();
        assert!(
            matches!(err, WitnessHunksError::Survived(2)),
            "expected 1 KILLED + 2 SURVIVED across src/fixtures & src/tests, got: {err}"
        );
        let md = String::from_utf8(buf).unwrap();
        assert!(
            md.contains(
                "| `crates/mini/src/fixtures/policy.rs:2` | KILLED | `mini::unit_tests::check_policy` |"
            ),
            "expected src/fixtures/policy.rs KILLED:\n{md}"
        );
        assert!(
            md.contains("| `crates/mini/src/fixtures/orphan.rs:2` | SURVIVED | — |"),
            "expected uncertain src/fixtures/orphan.rs SURVIVED:\n{md}"
        );
        assert!(
            md.contains("| `crates/mini/src/tests/helper.rs:2` | SURVIVED | — |"),
            "expected production src/tests/helper.rs SURVIVED:\n{md}"
        );
        let j: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(
            (
                j["killed"].as_u64(),
                j["survived"].as_u64(),
                j["skipped_test_hunks"].as_u64(),
            ),
            (Some(1), Some(2), Some(3))
        );

        // 3. Structural (binary) change inside src/fixtures/ must surface as
        // Unsupported rather than being silently hidden.
        fs::write(
            root.join("crates/mini/src/fixtures/blob.bin"),
            [0u8, 1, 2, 255],
        )
        .unwrap();
        let head_bin = git_commit(root, "add binary under src/fixtures");
        let args_bin = WitnessHunksArgs {
            base: Some(head),
            head: head_bin,
            patch: None,
            packages: vec!["mini".into()],
            tests: vec!["check_policy".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let mut buf_bin = Vec::new();
        let err_bin = run(root, &args_bin, &mut buf_bin).unwrap_err();
        assert!(
            matches!(err_bin, WitnessHunksError::Unsupported(1)),
            "expected binary change under src/fixtures to fail Unsupported(1), got: {err_bin}"
        );
        let md_bin = String::from_utf8(buf_bin).unwrap();
        assert!(
            md_bin.contains("crates/mini/src/fixtures/blob.bin") && md_bin.contains("BinaryFile"),
            "expected src/fixtures binary unsupported change in report:\n{md_bin}"
        );
    }

    #[test]
    fn known_answer_5afed518d_reports_src_fixtures_production_hunks() {
        // Captured verbatim from commit 5afed518dda4ac631ee526106a217db10b441de9
        // (`git show --format= -U0 --no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ 5afed518d`
        // and `git show 5afed518d{~1,}:crates/carrick-xtask/src/fixtures/candidate_probes.rs`)
        // so the unit test never depends on repository history in shallow CI checkouts.
        const PATCH: &str = include_str!("../tests/fixtures/witness_hunks/5afed518d.patch");
        const BASE_SRC: &str =
            include_str!("../tests/fixtures/witness_hunks/5afed518d_base_candidate_probes.rs.txt");
        const HEAD_SRC: &str =
            include_str!("../tests/fixtures/witness_hunks/5afed518d_head_candidate_probes.rs.txt");

        let base_dir = tempfile::tempdir().unwrap();
        let head_dir = tempfile::tempdir().unwrap();
        for (root, candidate_probes_src) in
            [(base_dir.path(), BASE_SRC), (head_dir.path(), HEAD_SRC)]
        {
            let src_dir = root.join("crates/carrick-xtask/src");
            fs::create_dir_all(src_dir.join("fixtures")).unwrap();
            fs::write(src_dir.join("lib.rs"), "pub mod fixtures;\n").unwrap();
            fs::write(src_dir.join("fixtures.rs"), "pub mod candidate_probes;\n").unwrap();
            fs::write(
                src_dir.join("fixtures/candidate_probes.rs"),
                candidate_probes_src,
            )
            .unwrap();
        }

        let parsed = parse_diff(PATCH).unwrap();
        let (kept, skipped_test, skipped_comment) = filter_production_hunks(
            head_dir.path(),
            BaseSource::Worktree(base_dir.path()),
            parsed.hunks,
        );
        let ids: Vec<String> = kept.iter().map(DiffHunk::id).collect();
        assert_eq!(
            ids,
            vec![
                "crates/carrick-xtask/src/fixtures/candidate_probes.rs:367-384",
                "crates/carrick-xtask/src/fixtures/candidate_probes.rs:392-450",
            ],
            "5afed518d must report both production hunks under src/fixtures/"
        );
        assert_eq!(
            (skipped_test, skipped_comment),
            (3, 1),
            "expected 3 tests/fixtures.rs hunks skipped as test-only and 1 doc-comment hunk skipped"
        );
    }

    #[test]
    fn refuses_truncated_and_overlong_hunk_bodies_including_new_file_and_header_only_blocks() {
        // 1. Exact P0 #2 fixture: new file `crates/mini/src/extra.rs` with two
        // leading comment lines followed by `pub fn one() -> u32 { 1 }`,
        // truncated mid-hunk after the two comment lines. Must FAIL non-zero,
        // never silently exit 0 as comment-only skipped.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_lib = concat!(
            "pub fn ok() -> u32 { 0 }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(super::ok(), 0); }\n",
            "}\n",
        );
        let head_lib = concat!(
            "mod extra;\n",
            "pub fn ok() -> u32 { extra::one() }\n",
            "#[cfg(test)]\nmod t {\n",
            "    #[test]\n    fn check_ok() { assert_eq!(super::ok(), 1); }\n",
            "}\n",
        );
        init_git(root);
        fs::create_dir_all(root.join("crates/mini/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/mini\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/mini/Cargo.toml"),
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("crates/mini/src/lib.rs"), base_lib).unwrap();
        let mut lock_cmd = Command::new("cargo");
        sanitize_git_env(&mut lock_cmd);
        command::sanitize_cargo_package_env(&mut lock_cmd);
        assert!(
            lock_cmd
                .arg("generate-lockfile")
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        let _base = git_commit(root, "base");
        fs::write(
            root.join("crates/mini/src/extra.rs"),
            "// helper module\n// returns one\npub fn one() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(root.join("crates/mini/src/lib.rs"), head_lib).unwrap();
        let head = git_commit(root, "add extra module");

        let trunc_new_patch = dir.path().join("trunc_new_file.patch");
        fs::write(
            &trunc_new_patch,
            concat!(
                "diff --git a/crates/mini/src/extra.rs b/crates/mini/src/extra.rs\n",
                "new file mode 100644\n",
                "--- /dev/null\n",
                "+++ b/crates/mini/src/extra.rs\n",
                "@@ -0,0 +1,3 @@\n",
                "+// helper module\n",
                "+// returns one\n",
            ),
        )
        .unwrap();
        let mut args = WitnessHunksArgs {
            base: None,
            head: head.clone(),
            patch: Some(trunc_new_patch),
            packages: vec!["mini".into()],
            tests: vec!["check_ok".into()],
            waivers: None,
            pr: None,
            format: OutputFormat::Markdown,
            json: None,
            target_dir: Some(dir.path().join("target")),
            cargo_args: vec![],
        };
        let err_trunc = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            err_trunc
                .to_string()
                .contains("truncated or malformed hunk"),
            "expected truncated new-file hunk refusal, got: {err_trunc}"
        );

        // Full new-file patch on the same head succeeds by killing the hunk
        // via compile error (lib.rs references `mod extra;`).
        let full_new_patch = dir.path().join("full_new_file.patch");
        fs::write(
            &full_new_patch,
            concat!(
                "diff --git a/crates/mini/src/extra.rs b/crates/mini/src/extra.rs\n",
                "new file mode 100644\n",
                "--- /dev/null\n",
                "+++ b/crates/mini/src/extra.rs\n",
                "@@ -0,0 +1,3 @@\n",
                "+// helper module\n",
                "+// returns one\n",
                "+pub fn one() -> u32 { 1 }\n",
            ),
        )
        .unwrap();
        args.patch = Some(full_new_patch);
        let mut buf_full = Vec::new();
        run(root, &args, &mut buf_full).expect("full new-file patch should be killed");
        let md_full = String::from_utf8(buf_full).unwrap();
        assert!(
            md_full.contains("| `crates/mini/src/extra.rs:1-3` | KILLED (compile) |"),
            "{md_full}"
        );

        // 2. Multi-file patch with a comment-only first hunk followed by a
        // second file truncated after `---`/`+++` headers (no `@@` hunk) MUST
        // fail non-zero rather than exiting 0 with 1 comment-only skip.
        let trunc_second_file = dir.path().join("trunc_second_file.patch");
        fs::write(
            &trunc_second_file,
            concat!(
                "diff --git a/crates/mini/src/extra.rs b/crates/mini/src/extra.rs\n",
                "--- a/crates/mini/src/extra.rs\n",
                "+++ b/crates/mini/src/extra.rs\n",
                "@@ -1 +1 @@\n",
                "-// helper module\n",
                "+// helper module\n",
                "diff --git a/crates/mini/src/lib.rs b/crates/mini/src/lib.rs\n",
                "--- a/crates/mini/src/lib.rs\n",
                "+++ b/crates/mini/src/lib.rs\n",
            ),
        )
        .unwrap();
        args.patch = Some(trunc_second_file);
        let err_hdr = run(root, &args, &mut Vec::new()).unwrap_err();
        assert!(
            err_hdr.to_string().contains("without hunks"),
            "expected truncated second-file header refusal, got: {err_hdr}"
        );

        // 3. Direct parser checks: short old count, short new count, short
        // deleted-file hunk, overlong hunk, zero-count hunk, and truncated
        // diff-header-only block.
        for (label, bad_diff) in [
            (
                "short old count",
                "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\n--- a/crates/a/src/lib.rs\n+++ b/crates/a/src/lib.rs\n@@ -1,2 +1,2 @@\n-a\n+x\n+y\n",
            ),
            (
                "short new count",
                "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\n--- a/crates/a/src/lib.rs\n+++ b/crates/a/src/lib.rs\n@@ -1,2 +1,2 @@\n-a\n-b\n+x\n",
            ),
            (
                "short deleted-file hunk",
                "diff --git a/crates/a/src/del.rs b/crates/a/src/del.rs\ndeleted file mode 100644\n--- a/crates/a/src/del.rs\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-pub fn gone() {}\n",
            ),
            (
                "overlong new-file hunk",
                "diff --git a/crates/a/src/new.rs b/crates/a/src/new.rs\nnew file mode 100644\n--- /dev/null\n+++ b/crates/a/src/new.rs\n@@ -0,0 +1,2 @@\n+a\n+b\n+c\n",
            ),
            (
                "overlong modified hunk",
                "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\n--- a/crates/a/src/lib.rs\n+++ b/crates/a/src/lib.rs\n@@ -1 +1 @@\n-a\n+x\n+y\n",
            ),
            (
                "zero-count hunk",
                "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\n--- a/crates/a/src/lib.rs\n+++ b/crates/a/src/lib.rs\n@@ -0,0 +0,0 @@\n",
            ),
            (
                "truncated diff-git-only block",
                "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\nindex 1111111..2222222 100644\n",
            ),
            (
                "new-file truncated after --- /dev/null",
                "diff --git a/crates/a/src/new.rs b/crates/a/src/new.rs\nnew file mode 100644\n--- /dev/null\n",
            ),
            (
                "deleted-file truncated after +++ /dev/null",
                "diff --git a/crates/a/src/del.rs b/crates/a/src/del.rs\ndeleted file mode 100644\n+++ /dev/null\n",
            ),
            (
                "truncated first file before second diff --git",
                "diff --git a/crates/a/src/first.rs b/crates/a/src/first.rs\n--- a/crates/a/src/first.rs\n+++ b/crates/a/src/first.rs\ndiff --git a/crates/a/src/second.rs b/crates/a/src/second.rs\n--- a/crates/a/src/second.rs\n+++ b/crates/a/src/second.rs\n@@ -1 +1 @@\n-a\n+b\n",
            ),
            (
                "truncated header line after valid hunk",
                "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\n--- a/crates/a/src/lib.rs\n+++ b/crates/a/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\ndiff --gi\n",
            ),
        ] {
            assert!(
                parse_diff(bad_diff).is_err(),
                "{label} must be rejected by parse_diff"
            );
        }

        // 4. Valid hunk with context lines and `\ No newline at end of file`
        // metadata line must still parse cleanly.
        let valid_with_no_nl = concat!(
            "diff --git a/crates/a/src/lib.rs b/crates/a/src/lib.rs\n",
            "--- a/crates/a/src/lib.rs\n",
            "+++ b/crates/a/src/lib.rs\n",
            "@@ -1,2 +1,2 @@\n",
            " pub fn keep() {}\n",
            "-pub fn v() -> u8 { 1 }\n",
            "\\ No newline at end of file\n",
            "+pub fn v() -> u8 { 2 }\n",
            "\\ No newline at end of file\n",
        );
        let parsed_ok = parse_diff(valid_with_no_nl).expect("valid diff with context & no-newline");
        assert_eq!(parsed_ok.hunks.len(), 1);
        assert_eq!(parsed_ok.hunks[0].changed_new_start, 2);
        assert_eq!(parsed_ok.hunks[0].changed_new_count, 1);
    }
}
