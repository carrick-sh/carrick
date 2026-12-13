//! Author-side check that every changed production hunk is witnessed (#3987).
//!
//! Parses `git diff -U0 <base> <head>` (or `--patch <file>`), checks out
//! `<head>` in a scratch `git worktree` sharing a Cargo `target` dir, verifies
//! baseline witness tests, and reverse-applies each production hunk alone.
//!
//! ## Production vs. test-only skipping heuristic
//! 1. Only `.rs` files under `crates/`, skipping any path segment in
//!    `{tests, benches, examples, fixtures}` after `crates/<crate>/`.
//! 2. Reuses `executor_census::{discover_crate_src_files, compute_test_line_bitmap}`
//!    to skip `#![cfg(test)]` / `#[cfg(test)] mod ...;` files and hunks whose
//!    changed lines all fall inside `#[cfg(test)]`/`#[test]` spans (fail-closed
//!    on parse errors and boundary deletions).
//! 3. Skips hunks where every `+`/`-` line is blank or `//` outside doc-comment
//!    code fences (` ``` `).

use clap::{Args, ValueEnum};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use thiserror::Error;

use crate::command::{self, CommandError};
use crate::executor_census::{compute_test_line_bitmap, discover_crate_src_files};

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
    /// Optional file containing `witness-waiver: <path>:<hunk> <reason>` lines.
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
    #[error("{0}")]
    Msg(String),
    #[error("command failed: {0}")]
    Command(#[from] CommandError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub path: String,
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub changed_new_start: usize,
    pub changed_new_count: usize,
    pub is_new_file: bool,
    pub is_deleted_file: bool,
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
        let dir = self.path.strip_prefix("crates/")?.split('/').next()?;
        (!dir.is_empty()).then_some(dir)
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
        let p = &self.path;
        let hdr = if self.is_new_file {
            format!("diff --git a/{p} b/{p}\nnew file mode 100644\n--- /dev/null\n+++ b/{p}\n")
        } else if self.is_deleted_file {
            format!("diff --git a/{p} b/{p}\ndeleted file mode 100644\n--- a/{p}\n+++ /dev/null\n")
        } else {
            format!("--- a/{p}\n+++ b/{p}\n")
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
    pub duration_ms: u64,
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
    pub duration_ms: u64,
    pub hunks: Vec<HunkResult>,
}

fn strip_diff_path(raw: &str, prefix: &str) -> String {
    let u = raw
        .split('\t')
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_matches('"');
    u.strip_prefix(prefix).unwrap_or(u).to_owned()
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

fn finalize_hunk(mut h: DiffHunk) -> DiffHunk {
    let (mut cur, mut first, mut last, mut del) = (h.new_start, None, None, None);
    for line in &h.body_lines {
        if line.starts_with('+') {
            first.get_or_insert(cur);
            last = Some(cur);
            cur += 1;
        } else if line.starts_with(' ') {
            cur += 1;
        } else if line.starts_with('-') {
            del.get_or_insert(cur.saturating_sub(1).max(h.new_start));
        }
    }
    if let (Some(a), Some(b)) = (first, last) {
        (h.changed_new_start, h.changed_new_count) = (a, b - a + 1);
    } else if let Some(anchor) = del {
        (h.changed_new_start, h.changed_new_count) = (anchor, 0);
    }
    h
}

/// Parse unified diff (`-U0` or with context) into individual [`DiffHunk`]s.
pub fn parse_diff_hunks(diff: &str) -> Result<Vec<DiffHunk>, WitnessHunksError> {
    let (mut hunks, mut old_p, mut new_p) = (Vec::new(), None, None);
    let (mut is_new, mut is_del, mut is_bin) = (false, false, false);
    let mut cur: Option<DiffHunk> = None;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(h) = cur.take() {
                hunks.push(finalize_hunk(h));
            }
            (is_new, is_del, is_bin) = (false, false, false);
            (old_p, new_p) = rest.trim().find(" b/").map_or((None, None), |i| {
                let a = strip_diff_path(&rest[..i], "a/");
                let b = strip_diff_path(&rest[i + 1..], "b/");
                (Some(a), Some(b))
            });
        } else if line.starts_with("@@ ") {
            if let Some(h) = cur.take() {
                hunks.push(finalize_hunk(h));
            }
            if is_bin {
                continue;
            }
            let (old_start, old_count, new_start, new_count) = parse_hunk_header(line)?;
            let chosen = if is_del {
                &old_p
            } else {
                new_p.as_ref().map_or(&old_p, |_| &new_p)
            };
            let path = chosen
                .clone()
                .ok_or_else(|| WitnessHunksError::Msg(format!("no file: {line}")))?;
            cur = Some(DiffHunk {
                path,
                old_start,
                old_count,
                new_start,
                new_count,
                changed_new_start: new_start,
                changed_new_count: new_count,
                is_new_file: is_new,
                is_deleted_file: is_del,
                body_lines: Vec::new(),
            });
        } else if let Some(h) = cur.as_mut() {
            if line.starts_with(['+', '-', ' ', '\\']) {
                h.body_lines.push(line.to_string());
            } else if let Some(done) = cur.take() {
                hunks.push(finalize_hunk(done));
            }
        } else if line.starts_with("new file mode ") {
            is_new = true;
        } else if line.starts_with("deleted file mode ") {
            is_del = true;
        } else if line.starts_with("Binary files ") || line == "GIT binary patch" {
            is_bin = true;
        } else if let Some(p) = line.strip_prefix("--- ") {
            let p = strip_diff_path(p, "a/");
            if p == "/dev/null" {
                is_new = true;
            } else {
                old_p = Some(p);
            }
        } else if let Some(p) = line.strip_prefix("+++ ") {
            let p = strip_diff_path(p, "b/");
            if p == "/dev/null" {
                is_del = true;
            } else {
                new_p = Some(p);
            }
        }
    }
    if let Some(h) = cur.take() {
        hunks.push(finalize_hunk(h));
    }
    Ok(hunks)
}

pub fn is_candidate_production_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("crates/") else {
        return false;
    };
    let mut parts = rest.split('/');
    path.ends_with(".rs")
        && parts.next().is_some_and(|s| !s.is_empty())
        && !parts.any(|s| matches!(s, "tests" | "benches" | "examples" | "fixtures"))
}

pub fn is_comment_or_whitespace_only_hunk(hunk: &DiffHunk, head_src: Option<&str>) -> bool {
    let mut saw = false;
    for line in &hunk.body_lines {
        let Some(body) = line.strip_prefix('+').or_else(|| line.strip_prefix('-')) else {
            continue;
        };
        saw = true;
        let t = body.trim();
        if !t.is_empty() && (!t.starts_with("//") || t.contains("```")) {
            return false;
        }
    }
    if !saw {
        return false;
    }
    if let Some(src) = head_src {
        let (mut fenced, mut in_fence) = (BTreeSet::new(), false);
        for (idx, l) in src.lines().enumerate() {
            let t = l.trim_start();
            if let Some(doc) = t.strip_prefix("///").or_else(|| t.strip_prefix("//!")) {
                if doc.trim_start().starts_with("```") {
                    fenced.insert(idx + 1);
                    in_fence = !in_fence;
                } else if in_fence {
                    fenced.insert(idx + 1);
                }
            } else {
                in_fence = false;
            }
        }
        let end = hunk.changed_new_start + hunk.changed_new_count.saturating_sub(1);
        if (hunk.changed_new_start..=end).any(|l| fenced.contains(&l)) {
            return false;
        }
    }
    true
}

pub fn filter_production_hunks(
    worktree: &Path,
    hunks: Vec<DiffHunk>,
) -> (Vec<DiffHunk>, usize, usize) {
    type CrateAst = Option<(BTreeMap<String, Vec<bool>>, BTreeSet<String>)>;
    let (mut skipped_test, mut skipped_comment) = (0, 0);
    let (mut cache, mut out) = (BTreeMap::<String, CrateAst>::new(), Vec::new());
    for hunk in hunks {
        if !is_candidate_production_path(&hunk.path) {
            if hunk.path.starts_with("crates/") && hunk.path.ends_with(".rs") {
                skipped_test += 1;
            }
            continue;
        }
        if let Some(dir) = hunk.crate_dir_name() {
            let ast = cache.entry(dir.to_owned()).or_insert_with(|| {
                let cdir = worktree.join("crates").join(dir);
                let (parsed, proven) = discover_crate_src_files(worktree, &cdir).ok()?;
                let maps = parsed
                    .into_iter()
                    .map(|(r, (s, a))| (r, compute_test_line_bitmap(&s, &a)))
                    .collect();
                Some((maps, proven))
            });
            if let Some((maps, proven)) = ast {
                let in_test = proven.contains(&hunk.path)
                    || maps.get(&hunk.path).is_some_and(|bm| {
                        let at = |l: usize| l > 0 && bm.get(l - 1).copied().unwrap_or(false);
                        if hunk.changed_new_count > 0 {
                            let end = hunk.changed_new_start + hunk.changed_new_count - 1;
                            (hunk.changed_new_start..=end).all(at)
                        } else {
                            at(hunk.changed_new_start) && at(hunk.changed_new_start + 1)
                        }
                    });
                if in_test {
                    skipped_test += 1;
                    continue;
                }
            }
        }
        let head_src = fs::read_to_string(worktree.join(&hunk.path)).ok();
        if is_comment_or_whitespace_only_hunk(&hunk, head_src.as_deref()) {
            skipped_comment += 1;
            continue;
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

pub fn parse_waivers(text: &str) -> Result<BTreeMap<String, String>, WitnessHunksError> {
    let mut waivers = BTreeMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let trimmed = raw.trim().trim_start_matches(['-', '*', '>']).trim_start();
        if !trimmed
            .get(..15)
            .is_some_and(|p| p.eq_ignore_ascii_case("witness-waiver:"))
        {
            continue;
        }
        let rest = trimmed[15..].trim();
        let err = |m: &str| WitnessHunksError::Msg(format!("waiver line {}: {m}", idx + 1));
        let (target, reason) = rest
            .split_once(char::is_whitespace)
            .ok_or_else(|| err("expected `<path>:<hunk> <reason>`"))?;
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(err("reason must not be empty"));
        }
        let key = normalize_hunk_key(target).ok_or_else(|| err("invalid hunk specifier"))?;
        waivers.insert(key, reason.to_string());
    }
    Ok(waivers)
}

struct ScratchWorktree {
    repo_root: PathBuf,
    dir: tempfile::TempDir,
}

impl ScratchWorktree {
    fn create(repo_root: &Path, head_sha: &str) -> Result<Self, WitnessHunksError> {
        let dir = tempfile::Builder::new()
            .prefix("carrick-witness-hunks-")
            .tempdir()?;
        let p = dir.path().to_string_lossy().into_owned();
        command::run_checked(
            "git",
            ["worktree", "add", "--detach", "--force", &p, head_sha],
            Some(repo_root),
        )?;
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            dir,
        })
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for ScratchWorktree {
    fn drop(&mut self) {
        let p = self.dir.path().to_string_lossy().into_owned();
        let _ = command::run_checked(
            "git",
            ["worktree", "remove", "--force", &p],
            Some(&self.repo_root),
        );
        let _ = command::run_checked("git", ["worktree", "prune"], Some(&self.repo_root));
    }
}

pub fn apply_reverse_hunk(worktree: &Path, hunk: &DiffHunk) -> Result<(), WitnessHunksError> {
    let mut child = Command::new("git")
        .args(["apply", "-R", "--unidiff-zero"])
        .current_dir(worktree)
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

pub fn restore_hunk_file(worktree: &Path, hunk: &DiffHunk) -> Result<(), WitnessHunksError> {
    if hunk.is_deleted_file {
        match fs::remove_file(worktree.join(&hunk.path)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    } else {
        command::run_checked(
            "git",
            ["checkout", "--force", "HEAD", "--", &hunk.path],
            Some(worktree),
        )?;
        Ok(())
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
    cmd.current_dir(wt)
        .env("CARGO_TARGET_DIR", target_dir)
        .args(["test", "-p", pkg])
        .args(platform_feature_args(wt, pkg, extra))
        .args(extra);
    cmd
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
        let list = Command::new(exe)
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

fn run_target(
    wt: &Path,
    td: &Path,
    t: &ActiveTarget,
    filters: &[String],
    extra: &[String],
) -> Result<(bool, String, String), WitnessHunksError> {
    let mut cmd = cargo_test_cmd(wt, td, &t.pkg, extra);
    let scoped = extra.iter().any(|a| {
        matches!(a.as_str(), "--lib" | "--test" | "--bin" | "--doc")
            || a.starts_with("--test=")
            || a.starts_with("--bin=")
    });
    if !scoped {
        cmd.args(&t.target_args);
    }
    let out = cmd.arg("--").args(filters).output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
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
            HunkStatus::Survived => "—".into(),
            HunkStatus::Waived => h
                .waiver_reason
                .as_deref()
                .unwrap_or("waived")
                .replace('|', "\\|"),
        };
        out.push_str(&format!("| `{}` | {status} | {detail} |\n", h.id));
    }
    let secs = report.duration_ms as f64 / 1000.0;
    out.push_str(&format!(
        "\nSummary: {} killed, {} survived, {} waived ({} test-only skipped, {} comment-only skipped) in {secs:.2}s\n",
        report.killed, report.survived, report.waived, report.skipped_test_hunks, report.skipped_comment_hunks
    ));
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
        duration_ms,
    }
}

fn eval_hunk(
    wt: &Path,
    td: &Path,
    hunk: &DiffHunk,
    targets: &[ActiveTarget],
    args: &WitnessHunksArgs,
) -> Result<HunkResult, WitnessHunksError> {
    let t0 = Instant::now();
    apply_reverse_hunk(wt, hunk)?;
    let own = hunk.crate_dir_name().and_then(|d| crate_pkg_name(wt, d));
    let ordered = targets
        .iter()
        .filter(|t| own.as_ref() == Some(&t.pkg))
        .chain(targets.iter().filter(|t| own.as_ref() != Some(&t.pkg)));
    let (mut killed, mut run_err) = (None, None);
    for t in ordered {
        match run_target(wt, td, t, &args.tests, &args.cargo_args) {
            Ok((true, _, _)) => {}
            Ok((false, out, err)) => {
                let fail = out.lines().find_map(|l| {
                    Some(
                        l.trim()
                            .strip_prefix("test ")?
                            .strip_suffix(" ... FAILED")?
                            .trim()
                            .to_string(),
                    )
                });
                let cerr = err
                    .lines()
                    .chain(out.lines())
                    .map(str::trim)
                    .find(|l| l.starts_with("error[") || l.starts_with("error:"))
                    .map(|l| format!("compile error: {l}"))
                    .unwrap_or_else(|| "compile/run error".into());
                killed = Some(fail.map_or((KillKind::CompileError, cerr), |f| {
                    (KillKind::TestFailed, format!("{}::{f}", t.pkg))
                }));
                break;
            }
            Err(e) => {
                run_err = Some(e);
                break;
            }
        }
    }
    let restore = restore_hunk_file(wt, hunk);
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
        let out = command::run_checked(
            "git",
            ["rev-parse", "--verify", &format!("{r}^{{commit}}")],
            Some(repo_root),
        )?;
        Ok(out.stdout.trim().to_string())
    };
    let head_sha = rev(&args.head)?;
    let (diff_text, base_sha, patch_display) = match &args.patch {
        Some(p) => (fs::read_to_string(p)?, None, Some(p.display().to_string())),
        None => {
            let b = rev(args.base.as_deref().unwrap_or("HEAD~1"))?;
            let out = command::run_checked(
                "git",
                ["diff", "-U0", "--no-color", "--no-ext-diff", &b, &head_sha],
                Some(repo_root),
            )?;
            (out.stdout, Some(b), None)
        }
    };

    let all_hunks = parse_diff_hunks(&diff_text)?;
    let mut waivers = BTreeMap::new();
    if let Some(p) = &args.waivers {
        waivers.extend(parse_waivers(&fs::read_to_string(p)?)?);
    }
    if let Some(pr) = args.pr {
        let out = command::run_checked(
            "gh",
            [
                "pr",
                "view",
                &pr.to_string(),
                "--json",
                "body",
                "--jq",
                ".body",
            ],
            Some(repo_root),
        )?;
        waivers.extend(parse_waivers(&out.stdout)?);
    }

    let scratch = ScratchWorktree::create(repo_root, &head_sha)?;
    let td = args
        .target_dir
        .clone()
        .or_else(|| std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from))
        .unwrap_or_else(|| repo_root.join("target"));
    let (prod_hunks, skipped_test_hunks, skipped_comment_hunks) =
        filter_production_hunks(scratch.path(), all_hunks.clone());

    let mut active_targets = Vec::new();
    if prod_hunks.iter().any(|h| !waivers.contains_key(&h.id())) {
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
        for pkg in &candidates {
            active_targets.extend(discover_targets(
                scratch.path(),
                &td,
                pkg,
                &args.tests,
                &args.cargo_args,
            )?);
        }
        if active_targets.is_empty() {
            return Err(WitnessHunksError::Msg(format!(
                "no tests matched {:?} in {:?}",
                args.tests, candidates
            )));
        }
        for t in &active_targets {
            let (ok, out, err) = run_target(scratch.path(), &td, t, &args.tests, &args.cargo_args)?;
            if !ok {
                return Err(WitnessHunksError::Msg(format!(
                    "baseline failed in {}:\n{out}\n{err}",
                    t.pkg
                )));
            }
        }
    }

    let mut results = Vec::with_capacity(prod_hunks.len());
    for (idx, h) in prod_hunks.iter().enumerate() {
        let r = match waivers.get(&h.id()) {
            Some(reason) => to_result(h, HunkStatus::Waived, None, None, Some(reason.clone()), 0),
            None => {
                let r = eval_hunk(scratch.path(), &td, h, &active_targets, args)?;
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_commit(root: &Path, msg: &str) -> String {
        command::run_checked("git", ["add", "."], Some(root)).unwrap();
        command::run_checked("git", ["commit", "-q", "-m", msg], Some(root)).unwrap();
        command::run_checked("git", ["rev-parse", "HEAD"], Some(root))
            .unwrap()
            .stdout
            .trim()
            .to_string()
    }

    fn init_git(root: &Path) {
        for a in [
            ["init", "-q"],
            ["config", "user.email"],
            ["config", "user.name"],
        ] {
            let args: Vec<&str> = match a[0] {
                "init" => vec!["init", "-q"],
                _ => vec![a[0], a[1], "t@e"],
            };
            command::run_checked("git", args, Some(root)).unwrap();
        }
    }

    #[test]
    fn parses_u0_hunks_add_modify_delete_and_new_file() {
        let diff = "diff --git a/crates/foo/src/lib.rs b/crates/foo/src/lib.rs\n--- a/crates/foo/src/lib.rs\n+++ b/crates/foo/src/lib.rs\n@@ -10,0 +11,2 @@\n+    let x = 1;\n+    let y = 2;\n@@ -20 +22 @@\n-    old();\n+    new();\n@@ -30,2 +31,0 @@\n-    dead1();\n-    dead2();\ndiff --git a/crates/foo/src/added.rs b/crates/foo/src/added.rs\nnew file mode 100644\n--- /dev/null\n+++ b/crates/foo/src/added.rs\n@@ -0,0 +1,2 @@\n+pub fn hi() {}\n+pub fn lo() {}\n";
        let h = parse_diff_hunks(diff).unwrap();
        assert_eq!(h.len(), 4);
        assert_eq!(h[0].id(), "crates/foo/src/lib.rs:11-12");
        assert_eq!(h[1].id(), "crates/foo/src/lib.rs:22");
        assert_eq!(
            (h[2].id(), h[2].changed_new_count),
            ("crates/foo/src/lib.rs:31".into(), 0)
        );
        assert!(h[3].is_new_file && h[3].id() == "crates/foo/src/added.rs:1-2");
    }

    #[test]
    fn skips_test_paths_cfg_test_items_and_comments_but_keeps_doctests() {
        assert!(is_candidate_production_path("crates/a/src/lib.rs"));
        assert!(!is_candidate_production_path("crates/a/tests/it.rs"));
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("crates/demo/src")).unwrap();
        let src = "/// Doc\n/// ```\n/// assert_eq!(1, 1);\n/// ```\npub fn p() -> u32 {\n    1\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn ok() {}\n}\n";
        fs::write(dir.path().join("crates/demo/src/lib.rs"), src).unwrap();
        let mk = |l: usize, b: &[&str]| DiffHunk {
            path: "crates/demo/src/lib.rs".into(),
            old_start: l,
            old_count: 1,
            new_start: l,
            new_count: 1,
            changed_new_start: l,
            changed_new_count: 1,
            is_new_file: false,
            is_deleted_file: false,
            body_lines: b.iter().map(|s| (*s).to_owned()).collect(),
        };
        let list = vec![
            mk(1, &["+/// Doc"]),
            mk(3, &["-/// assert_eq!(1, 2);", "+/// assert_eq!(1, 1);"]),
            mk(6, &["-    0", "+    1"]),
            mk(11, &["-    fn bad() {}", "+    fn ok() {}"]),
        ];
        let (kept, st, sc) = filter_production_hunks(dir.path(), list);
        assert_eq!((st, sc), (1, 1));
        assert_eq!(
            kept.iter().map(DiffHunk::id).collect::<Vec<_>>(),
            vec!["crates/demo/src/lib.rs:3", "crates/demo/src/lib.rs:6"]
        );
    }

    #[test]
    fn reverse_applies_each_hunk_independently_including_shifted_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_git(root);
        let rel = "crates/demo/src/lib.rs";
        fs::create_dir_all(root.join("crates/demo/src")).unwrap();
        fs::write(root.join(rel), "top\nfn a() -> u32 {\n    1\n}\n\nfn b() -> u32 {\n    2\n}\n\nfn c() -> u32 {\n    3\n}\n").unwrap();
        let base = git_commit(root, "base");
        let head_src = "fn a() -> u32 {\n    10\n    + 1\n    + 2\n}\n\nfn b() -> u32 {\n    20\n}\n\nfn c() -> u32 {\n}\n";
        fs::write(root.join(rel), head_src).unwrap();
        let head = git_commit(root, "head");
        let diff = command::run_checked(
            "git",
            ["diff", "-U0", "--no-color", &base, &head],
            Some(root),
        )
        .unwrap()
        .stdout;
        let hunks = parse_diff_hunks(&diff).unwrap();
        assert_eq!(hunks.len(), 4);
        let scratch = ScratchWorktree::create(root, &head).unwrap();
        for (i, hunk) in hunks.iter().enumerate() {
            apply_reverse_hunk(scratch.path(), hunk).unwrap();
            let m = fs::read_to_string(scratch.path().join(rel)).unwrap();
            assert!(match i {
                0 => m.starts_with("top\nfn a()"),
                1 => m.contains("fn a() -> u32 {\n    1\n}") && m.contains("    20\n}"),
                2 => m.contains("    10\n    + 1\n    + 2\n}") && m.contains("    2\n}"),
                3 => m.contains("fn c() -> u32 {\n    3\n}"),
                _ => false,
            });
            restore_hunk_file(scratch.path(), hunk).unwrap();
            assert_eq!(
                fs::read_to_string(scratch.path().join(rel)).unwrap(),
                head_src
            );
        }
        assert_eq!(fs::read_to_string(root.join(rel)).unwrap(), head_src);
    }

    #[test]
    fn parses_waivers_and_rejects_malformed_lines() {
        let w = parse_waivers("- witness-waiver: `crates/foo/src/a.rs:10-12` pure refactor\nwitness-waiver: crates/foo/src/b.rs:42-42 diag\n").unwrap();
        assert_eq!(
            (
                w["crates/foo/src/a.rs:10-12"].as_str(),
                w["crates/foo/src/b.rs:42"].as_str()
            ),
            ("pure refactor", "diag")
        );
        assert!(parse_waivers("witness-waiver: crates/foo/src/a.rs:10").is_err());
        assert!(parse_waivers("witness-waiver: badspec reason").is_err());
        assert_eq!(md_code("error: `foo`"), "`` error: `foo` ``");
    }

    #[test]
    fn end_to_end_kills_witnessed_flags_survivor_rejects_empty_filter_and_honors_waiver() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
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
        fs::write(root.join("crates/mini/src/lib.rs"), "pub fn w() -> u32 {\n    0\n}\npub fn u() -> u32 {\n    0\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn check_w() { assert_eq!(super::w(), 0); }\n}\n").unwrap();
        command::run_checked("cargo", ["generate-lockfile"], Some(root)).unwrap();
        let base = git_commit(root, "base");
        fs::write(root.join("crates/mini/src/lib.rs"), "// note\npub fn w() -> u32 {\n    42\n}\npub fn u() -> u32 {\n    99\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn check_w() { assert_eq!(super::w(), 42); }\n}\n").unwrap();
        let head = git_commit(root, "head");

        let json_path = dir.path().join("report.json");
        let mut args = WitnessHunksArgs {
            base: Some(base),
            head,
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

        let wf = dir.path().join("waivers.txt");
        fs::write(&wf, "witness-waiver: crates/mini/src/lib.rs:6 diag\n").unwrap();
        args.waivers = Some(wf);
        let mut buf2 = Vec::new();
        run(root, &args, &mut buf2).expect("waived run must succeed");
        assert!(
            String::from_utf8(buf2)
                .unwrap()
                .contains("| `crates/mini/src/lib.rs:6` | WAIVED | diag |")
        );
    }
}
