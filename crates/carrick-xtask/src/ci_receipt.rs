//! Per-SHA trusted-runner baselines over the one `AcceptReceipt` format.
//!
//! `kernel-runtime.yml` uploads each signed-HVF, KVM, and `el1-native` receipt
//! on `main` as `receipt-<lane>-<sha>-<attempt>`, and `ci.yml` uploads
//! pre-landing `el1-native` receipts for PRs and merge groups. Trusted `main`
//! code selects the nearest receipted first-parent `main` ancestor, and that
//! baseline's own xtask grades candidate receipt data and fails on NEW.
//! Missing baselines and history/walk errors remain distinct from regressions.

use crate::accept::AcceptReceipt;
use crate::ci_scaler::{KERNEL_RUNTIME_WORKFLOW, REPOSITORY};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Relative path to the directory holding PR-scoped retired-test declarations,
/// one `.toml` file per retired test.
pub const RETIRED_TESTS_DIR: &str = ".github/retired-tests";

/// Legacy single-file retired-tests path replaced by [`RETIRED_TESTS_DIR`].
pub const LEGACY_RETIRED_TESTS_PATH: &str = ".github/retired-tests.toml";

/// Canonical filename under [`RETIRED_TESTS_DIR`] for a qualified `<bin>::<test>`
/// identity (`::` becomes `--`, which cannot appear in valid identifier segments).
pub fn retired_test_filename(qualified: &str) -> String {
    format!("{}.toml", qualified.replace("::", "--"))
}

/// One PR-scoped retired or renamed test declaration in `.github/retired-tests/<name>.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredTest {
    /// Qualified `<bin>::<test>` identity of the retired test.
    pub test: String,
    /// Why the test was retired or renamed.
    pub reason: String,
    /// Replacement `<bin>::<test>` that must start in the candidate receipt.
    #[serde(default)]
    pub replaced_by: Option<String>,
    /// PR number that retires or renames this test.
    pub pr: u64,
}

#[derive(Debug, Error)]
pub enum ReceiptError {
    #[error("incomparable base: {0}; merge group blocked, no NEW/FIXED comparison performed")]
    IncomparableBase(String),
    #[error("I/O at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("receipt '{path}' is not an accept receipt: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("{0}")]
    Mismatch(String),
    #[error("{0}")]
    Baseline(String),
    #[error("no baseline: {0}")]
    NoBaseline(String),
    #[error("invalid push history: {0}")]
    InvalidPushHistory(String),
    #[error("baseline walk limit: {0}")]
    BaselineWalkLimit(String),
    #[error("{0}")]
    Retired(String),
    #[error("{count} NEW failure(s) against base {base}")]
    New { count: usize, base: String },
    #[error("carried failures: {0}")]
    Carried(String),
}

/// The trusted-runner lanes that publish a per-SHA receipt.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lane {
    Hvf,
    Kvm,
    /// `carrick-el1-linux`'s native-process tests on Linux aarch64 (#1297).
    #[value(name = "el1-native")]
    #[serde(rename = "el1-native")]
    El1Native,
}
impl Lane {
    fn name(self) -> &'static str {
        match self {
            Self::Hvf => "hvf",
            Self::Kvm => "kvm",
            Self::El1Native => "el1-native",
        }
    }
}

/// The artifact name `kernel-runtime.yml` uploads for one lane, SHA and run
/// attempt. The attempt keeps a re-run from colliding with an earlier upload.
pub fn artifact_name(lane: Lane, sha: &str, attempt: u32) -> String {
    format!("{}{attempt}", artifact_prefix(lane, sha))
}
fn artifact_prefix(lane: Lane, sha: &str) -> String {
    format!("receipt-{}-{sha}-", lane.name())
}
/// The newest attempt's receipt among one run's artifacts, if any.
pub fn newest_receipt(artifacts: &Value, lane: Lane, sha: &str) -> Option<(u32, String)> {
    newest_attempt(artifacts, &artifact_prefix(lane, sha))
}

/// The newest unexpired `<prefix><attempt>` artifact of one run, if any.
fn newest_attempt(artifacts: &Value, prefix: &str) -> Option<(u32, String)> {
    artifacts["artifacts"]
        .as_array()?
        .iter()
        .filter(|a| a["expired"] == false)
        .filter_map(|a| {
            let name = a["name"].as_str()?;
            let attempt = name.strip_prefix(prefix)?.parse::<u32>().ok()?;
            Some((attempt, name.to_owned()))
        })
        .max()
}

/// The candidate receipt for a gate run at `attempt`: the newest attempt
/// `<= attempt` among the downloaded artifact directory names. "Re-run
/// failed jobs" re-runs only the gate, at an attempt with no new receipt.
pub fn pick_candidate(names: &[String], lane: Lane, sha: &str, attempt: u32) -> Option<String> {
    let prefix = artifact_prefix(lane, sha);
    names
        .iter()
        .filter_map(|name| {
            let n = name.strip_prefix(&prefix)?.parse::<u32>().ok()?;
            (n <= attempt).then_some((n, name.clone()))
        })
        .max()
        .map(|(_, name)| name)
}

fn candidate_receipt(
    dir: &Path,
    lane: Lane,
    sha: &str,
    attempt: u32,
) -> Result<PathBuf, ReceiptError> {
    let io = |source| ReceiptError::Io {
        path: dir.to_path_buf(),
        source,
    };
    let names: Vec<String> = std::fs::read_dir(dir)
        .map_err(io)?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    let name = pick_candidate(&names, lane, sha, attempt).ok_or_else(|| {
        ReceiptError::Baseline(format!(
            "no candidate receipt {}<= {attempt}> under {}",
            artifact_prefix(lane, sha),
            dir.display()
        ))
    })?;
    Ok(dir.join(name).join("receipt.json"))
}

fn candidate_receipt_with_name(
    dir: &Path,
    lane: Lane,
    sha: &str,
    attempt: u32,
) -> Result<(PathBuf, String), ReceiptError> {
    let path = candidate_receipt(dir, lane, sha, attempt)?;
    let name = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            ReceiptError::Baseline(format!(
                "candidate receipt path '{}' has no artifact directory name",
                path.display()
            ))
        })?
        .to_owned();
    Ok((path, name))
}

fn refusal_failure_key(failure: &str) -> Option<String> {
    let reason = failure.strip_prefix(crate::accept::ACCEPT_REFUSAL_PREFIX)?;
    let single_line = reason
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    let normalized = if single_line.is_empty() {
        "unspecified"
    } else {
        single_line.as_str()
    };
    Some(format!("not-run:accept-refusal:{normalized}"))
}

fn receipt_failure_keys(receipt: &AcceptReceipt) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for step in &receipt.steps {
        if let crate::accept::StepOutcome::NotRun { reason } = step.execution_outcome() {
            keys.insert(format!("not-run:{}:{reason}", step.name));
        }
        let probes: Vec<_> = receipt
            .probe_diffs
            .iter()
            .filter(|diff| diff.step == step.name)
            .collect();
        for test in &step.not_run_tests {
            keys.insert(format!("not-run:{}:{test}", step.name));
        }
        for test in &step.failed_tests {
            keys.insert(format!("test:{}:{test}", step.name));
        }
        for diff in &probes {
            keys.insert(format!("probe:{}:{}", step.name, diff.probe));
        }
        let active_unitemized =
            !step.unitemized_failures.is_empty() || !step.unfinished_binaries.is_empty();
        for failure in &step.unitemized_failures {
            keys.insert(format!("unitemized:{}:{failure}", step.name));
        }
        for bin in &step.unfinished_binaries {
            keys.insert(format!("unfinished:{bin}"));
        }
        let any_explained = !step.failed_tests.is_empty()
            || !probes.is_empty()
            || !step.unitemized_failures.is_empty()
            || !step.unfinished_binaries.is_empty();
        if (!step.passed && !any_explained) || active_unitemized {
            keys.insert(format!("step:{}", step.name));
        }
    }
    for cleanup in &receipt.cleanup_counts {
        if cleanup.remaining_count != 0 {
            keys.insert(format!("leak:{}", cleanup.step));
        }
    }
    for failure in &receipt.failures {
        if let Some(key) = refusal_failure_key(failure) {
            keys.insert(key);
        }
        if let Some(lane) = crate::accept::parse_zero_executed_lane_failure(failure) {
            keys.insert(format!("not-run:lane:{lane}:zero executed tests"));
        }
        if let Some(step) = failure
            .strip_suffix(&format!("' {}", crate::accept::CLEANUP_UNKNOWN))
            .and_then(|head| head.strip_prefix("step '"))
        {
            keys.insert(format!("cleanup-unknown:{step}"));
        }
    }
    if !receipt.clean_tree {
        keys.insert("dirty-checkout".into());
    }
    if receipt
        .failures
        .iter()
        .any(|failure| failure.starts_with("binary changed during the gate"))
    {
        keys.insert("binary-changed".into());
    }
    keys
}

/// Stable failure identities of one receipt: failed tests, probe diffs,
/// unfinished binaries and unitemized failures (crashes, signals, compile
/// errors, empty itemization on `test result: FAILED`) each by name. A step
/// adds its own key whenever anything in it is unitemized or unfinished, or
/// when a failed step has nothing itemized at all, so a crash or aborted
/// binary is never hidden behind a test failure the base also had.
pub fn failure_keys(receipt: &AcceptReceipt) -> BTreeSet<String> {
    receipt_failure_keys(receipt)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptDiff {
    pub new: Vec<String>,
    pub fixed: Vec<String>,
    /// Inert declarations left over after their retirement landed.
    pub warnings: Vec<String>,
    /// `<binary>::<test path>` of each retirement this comparison verified.
    pub retired: Vec<String>,
}

/// Parse one `.github/retired-tests/<name>.toml` declaration and validate its syntax.
pub fn parse_retired_test(raw: &str, path: &Path) -> Result<RetiredTest, ReceiptError> {
    let entry: RetiredTest = toml::from_str(raw)
        .map_err(|err| ReceiptError::Retired(format!("invalid '{}': {err}", path.display())))?;
    validate_retired_entries(std::slice::from_ref(&entry))
        .map_err(|err| ReceiptError::Retired(format!("invalid '{}': {err}", path.display())))?;
    Ok(entry)
}

/// Load every `.toml` declaration under `.github/retired-tests/` from `tree_root`,
/// returning an empty list when the directory is absent.
///
/// Fails closed if the legacy `.github/retired-tests.toml` file is present, if
/// `.github/retired-tests` is a regular file instead of a directory, or if the
/// directory contains a subdirectory, a non-`.toml` file, a malformed entry, or
/// duplicate declarations across files. Symlinked directories and files are
/// skipped without leaving `tree_root`.
pub fn load_retired_tests(tree_root: &Path) -> Result<Vec<RetiredTest>, ReceiptError> {
    if regular_path(tree_root, Path::new(LEGACY_RETIRED_TESTS_PATH), false)? {
        return Err(ReceiptError::Retired(format!(
            "legacy '{LEGACY_RETIRED_TESTS_PATH}' is no longer supported; move each entry into its own file under '{RETIRED_TESTS_DIR}/<test-name>.toml'"
        )));
    }
    let dir_rel = Path::new(RETIRED_TESTS_DIR);
    if regular_path(tree_root, dir_rel, false)? {
        return Err(ReceiptError::Retired(format!(
            "'{RETIRED_TESTS_DIR}' must be a directory of one .toml file per retired test"
        )));
    }
    if !regular_path(tree_root, dir_rel, true)? {
        return Ok(Vec::new());
    }
    let dir = tree_root.join(dir_rel);
    let mut entries_on_disk = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|source| source_io(&dir, source))? {
        let entry = entry.map_err(|source| source_io(&dir, source))?;
        entries_on_disk.push(entry.path());
    }
    entries_on_disk.sort();

    let mut retired = Vec::new();
    for entry_path in entries_on_disk {
        let metadata = std::fs::symlink_metadata(&entry_path)
            .map_err(|source| source_io(&entry_path, source))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            return Err(ReceiptError::Retired(format!(
                "unexpected subdirectory '{}' in '{RETIRED_TESTS_DIR}'; store one .toml file per retired test directly under '{RETIRED_TESTS_DIR}'",
                entry_path.display()
            )));
        }
        if !metadata.is_file() {
            return Err(ReceiptError::Retired(format!(
                "unexpected non-regular entry '{}' in '{RETIRED_TESTS_DIR}'",
                entry_path.display()
            )));
        }
        if entry_path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            return Err(ReceiptError::Retired(format!(
                "unexpected non-.toml file '{}' in '{RETIRED_TESTS_DIR}'; each retired test must be a .toml file",
                entry_path.display()
            )));
        }
        let raw = std::fs::read_to_string(&entry_path)
            .map_err(|source| source_io(&entry_path, source))?;
        retired.push(parse_retired_test(&raw, &entry_path)?);
    }
    validate_retired_entries(&retired)?;
    Ok(retired)
}

fn validate_retired_entries(retired: &[RetiredTest]) -> Result<(), ReceiptError> {
    let mut seen = BTreeSet::new();
    for entry in retired {
        let (bin, test_path) = split_qualified_test(&entry.test, "test")?;
        if !seen.insert(entry.test.as_str()) {
            return Err(ReceiptError::Retired(format!(
                "duplicate retired test declaration '{}'",
                entry.test
            )));
        }
        if entry.reason.trim().is_empty() || entry.pr == 0 {
            return Err(ReceiptError::Retired(format!(
                "retired test '{}' requires a non-empty reason and positive PR number",
                entry.test
            )));
        }
        if let Some(replaced_by) = &entry.replaced_by {
            let (repl_bin, repl_test) = split_qualified_test(replaced_by, "replaced_by")?;
            if repl_bin == bin && repl_test == test_path {
                return Err(ReceiptError::Retired(format!(
                    "retired test '{}' cannot name itself as replaced_by",
                    entry.test
                )));
            }
        }
    }
    Ok(())
}

fn split_qualified_test<'a>(
    qualified: &'a str,
    field: &str,
) -> Result<(&'a str, &'a str), ReceiptError> {
    let Some((bin, test_path)) = qualified.split_once("::") else {
        return Err(ReceiptError::Retired(format!(
            "retired-tests {field} '{qualified}' must be '<bin>::<test>'"
        )));
    };
    let identifier = |segment: &str| {
        let mut bytes = segment.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if !identifier(bin) || !test_path.split("::").all(identifier) {
        return Err(ReceiptError::Retired(format!(
            "retired-tests {field} '{qualified}' must be '<bin>::<test>' with identifier segments"
        )));
    }
    Ok((bin, test_path))
}

fn receipt_test_matches(receipt_entry: &str, bin: &str, test_path: &str) -> bool {
    receipt_entry
        .strip_prefix(bin)
        .and_then(|rest| rest.strip_prefix("::"))
        == Some(test_path)
}

fn source_io(path: &Path, source: std::io::Error) -> ReceiptError {
    ReceiptError::Io {
        path: path.to_path_buf(),
        source,
    }
}

// Inspect each component without following links, including directory links.
fn regular_path(root: &Path, relative: &Path, directory: bool) -> Result<bool, ReceiptError> {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Ok(false);
        }
        path.push(component);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(source_io(&path, error)),
        };
        if metadata.file_type().is_symlink() {
            return Ok(false);
        }
    }
    let metadata = std::fs::symlink_metadata(&path).map_err(|e| source_io(&path, e))?;
    Ok(if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    })
}

/// Collect every `.rs` file a crate's targets can reach. A subdirectory is
/// skipped only when it is provably a separate package: its own regular
/// `Cargo.toml` parses and declares `[package]` or `[workspace]`, it lies
/// outside the auto-target trees (`src`, `tests`, `benches`, `examples`),
/// and no explicit target path of the outer manifest points into it.
/// Anything less certain keeps scanning, so the scan fails closed.
fn collect_rs_files(
    crate_dir: &Path,
    explicit_targets: &[ExplicitTarget],
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), ReceiptError> {
    for entry in std::fs::read_dir(dir).map_err(|e| source_io(dir, e))? {
        let entry = entry.map_err(|e| source_io(dir, e))?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|e| source_io(&path, e))?;
        if metadata.is_dir() {
            // Git internals cannot be part of an archived source tree.
            if entry.file_name() != ".git" && !separate_package(crate_dir, explicit_targets, &path)?
            {
                collect_rs_files(crate_dir, explicit_targets, &path, out)?;
            }
        } else if metadata.is_file() && path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn separate_package(
    crate_dir: &Path,
    explicit_targets: &[ExplicitTarget],
    dir: &Path,
) -> Result<bool, ReceiptError> {
    let Ok(relative) = dir.strip_prefix(crate_dir) else {
        return Ok(false);
    };
    let auto_target = relative.components().next().is_some_and(|c| {
        matches!(c, std::path::Component::Normal(n)
            if ["src", "tests", "benches", "examples"].iter().any(|t| n == *t))
    });
    // An explicit target's modules resolve beside it (`mod x;` in
    // `fixture/main.rs` loads `fixture/x/`), so its whole parent directory is
    // reachable: a target at the crate root makes every subdirectory so.
    let reachable = explicit_targets.iter().any(|target| match target {
        ExplicitTarget::Contained(path) => {
            path.starts_with(relative) || path.parent().is_some_and(|p| relative.starts_with(p))
        }
        ExplicitTarget::Unresolvable => true,
    });
    if auto_target || reachable {
        return Ok(false);
    }
    if !regular_path(dir, Path::new("Cargo.toml"), false)? {
        return Ok(false);
    }
    let manifest = dir.join("Cargo.toml");
    let raw = std::fs::read_to_string(&manifest).map_err(|e| source_io(&manifest, e))?;
    Ok(toml::from_str::<toml::Value>(&raw)
        .is_ok_and(|m| m.get("package").is_some() || m.get("workspace").is_some()))
}

/// An explicit target `path`, normalized for prefix comparison.
enum ExplicitTarget {
    /// Crate-relative, with `.` components dropped.
    Contained(PathBuf),
    /// Escapes the crate or isn't plain (`..`, absolute, prefix): treated
    /// as reaching every directory, so nothing is skipped.
    Unresolvable,
}

/// Every explicit `path` of the manifest's lib, bin, test, bench and example
/// targets.
fn explicit_target_paths(manifest: &toml::Value) -> Vec<ExplicitTarget> {
    ["test", "bin", "bench", "example"]
        .into_iter()
        .flat_map(|kind| {
            manifest
                .get(kind)
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
        })
        .chain(manifest.get("lib"))
        .filter_map(|target| target.get("path").and_then(toml::Value::as_str))
        .map(|raw| {
            let mut normal = PathBuf::new();
            for component in Path::new(raw).components() {
                match component {
                    std::path::Component::Normal(part) => normal.push(part),
                    std::path::Component::CurDir => {}
                    _ => return ExplicitTarget::Unresolvable,
                }
            }
            ExplicitTarget::Contained(normal)
        })
        .collect()
}

fn candidate_crate_dirs(tree_root: &Path) -> Result<Vec<PathBuf>, ReceiptError> {
    let mut dirs = Vec::new();
    let crates_dir = tree_root.join("crates");
    if regular_path(tree_root, Path::new("crates"), true)? {
        for entry in std::fs::read_dir(&crates_dir).map_err(|e| source_io(&crates_dir, e))? {
            let entry = entry.map_err(|e| source_io(&crates_dir, e))?;
            let path = entry.path();
            if std::fs::symlink_metadata(&path)
                .map_err(|e| source_io(&path, e))?
                .is_dir()
            {
                dirs.push(path);
            }
        }
    }
    if regular_path(tree_root, Path::new("conformance-probes"), true)? {
        dirs.push(tree_root.join("conformance-probes"));
    }
    if regular_path(tree_root, Path::new("tests"), true)?
        || regular_path(tree_root, Path::new("src"), true)?
    {
        dirs.push(tree_root.to_path_buf());
    }
    Ok(dirs)
}

fn crate_manifest(crate_dir: &Path) -> Result<toml::Value, ReceiptError> {
    if !regular_path(crate_dir, Path::new("Cargo.toml"), false)? {
        return Ok(toml::Value::Table(Default::default()));
    }
    let path = crate_dir.join("Cargo.toml");
    let raw = std::fs::read_to_string(&path).map_err(|e| source_io(&path, e))?;
    toml::from_str(&raw)
        .map_err(|e| ReceiptError::Retired(format!("cannot resolve '{}': {e}", path.display())))
}

fn crate_matches_bin(
    crate_dir: &Path,
    manifest: &toml::Value,
    bin: &str,
) -> Result<bool, ReceiptError> {
    let named = |name: &str| name.replace('-', "_") == bin;
    if crate_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(named)
        || manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .is_some_and(named)
        || manifest
            .get("lib")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .is_some_and(named)
        || ["test", "bin"].iter().any(|kind| {
            manifest
                .get(kind)
                .and_then(toml::Value::as_array)
                .is_some_and(|targets| {
                    targets.iter().any(|t| {
                        t.get("name")
                            .and_then(toml::Value::as_str)
                            .is_some_and(named)
                    })
                })
        })
    {
        return Ok(true);
    }
    for (path, directory) in [
        (format!("tests/{bin}.rs"), false),
        (format!("tests/{bin}"), true),
        (format!("src/bin/{bin}.rs"), false),
        (format!("src/bin/{bin}/main.rs"), false),
    ] {
        if regular_path(crate_dir, Path::new(&path), directory)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_target_paths(crate_dir: &Path, manifest: &toml::Value) -> Result<(), ReceiptError> {
    let targets = ["test", "bin"]
        .into_iter()
        .flat_map(|kind| {
            manifest
                .get(kind)
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .map(move |target| (kind, target))
        })
        .chain(manifest.get("lib").map(|target| ("lib", target)));
    for (kind, target) in targets {
        if let Some(path) = target.get("path").and_then(toml::Value::as_str) {
            let path = Path::new(path);
            let contained = path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)));
            if !contained
                || path.extension().is_none_or(|e| e != "rs")
                || (kind == "test" && !path.starts_with("tests"))
            {
                return Err(ReceiptError::Retired(format!(
                    "cannot resolve {kind} source path '{}' in '{}'; require Rust sources inside the crate and test targets inside tests/",
                    path.display(),
                    crate_dir.display()
                )));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TargetPlatform {
    os: &'static str,
    arch: &'static str,
}

fn receipt_target_platform(receipt: &AcceptReceipt) -> Option<TargetPlatform> {
    match (receipt.phase.as_str(), receipt.profile.as_str()) {
        ("host", "kvm") => Some(TargetPlatform {
            os: "linux",
            arch: "x86_64",
        }),
        ("host", "el1-native") => Some(TargetPlatform {
            os: "linux",
            arch: "aarch64",
        }),
        ("signed", _) => Some(TargetPlatform {
            os: "macos",
            arch: "aarch64",
        }),
        _ => None,
    }
}

/// Evaluate a `#[cfg(...)]` predicate against `platform` using Kleene
/// three-valued logic. Returns `None` for any predicate outside
/// `target_os`, `target_arch`, `all`, `any`, and `not` (failing closed).
fn eval_cfg_meta(meta: &syn::Meta, platform: TargetPlatform) -> Option<bool> {
    let ident = meta.path().get_ident()?;
    match meta {
        syn::Meta::NameValue(nv) => {
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(lit),
                ..
            }) = &nv.value
            else {
                return None;
            };
            if ident == "target_os" {
                Some(lit.value() == platform.os)
            } else if ident == "target_arch" {
                Some(lit.value() == platform.arch)
            } else {
                None
            }
        }
        syn::Meta::List(list) => {
            use syn::parse::Parser;
            let nested = syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
                .parse2(list.tokens.clone())
                .ok()?;
            if ident == "not" {
                if nested.len() != 1 {
                    return None;
                }
                eval_cfg_meta(&nested[0], platform).map(|b| !b)
            } else if ident == "all" {
                let mut all_true = true;
                for item in &nested {
                    match eval_cfg_meta(item, platform) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => all_true = false,
                    }
                }
                all_true.then_some(true)
            } else if ident == "any" {
                let mut all_false = true;
                for item in &nested {
                    match eval_cfg_meta(item, platform) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => all_false = false,
                    }
                }
                all_false.then_some(false)
            } else {
                None
            }
        }
        syn::Meta::Path(_) => None,
    }
}

fn attrs_cfg_disabled(attrs: &[syn::Attribute], platform: TargetPlatform) -> bool {
    attrs.iter().any(|attr| {
        attr.meta.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .ok()
                .and_then(|meta| eval_cfg_meta(&meta, platform))
                == Some(false)
    })
}

fn meta_is_enabled_test(meta: &syn::Meta, platform: TargetPlatform) -> bool {
    if meta
        .path()
        .segments
        .last()
        .is_some_and(|s| s.ident == "test")
    {
        return true;
    }
    if let syn::Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
    {
        use syn::parse::Parser;
        return syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
            .parse2(list.tokens.clone())
            .is_ok_and(|nested| {
                let Some(cond) = nested.first() else {
                    return false;
                };
                eval_cfg_meta(cond, platform) != Some(false)
                    && nested
                        .iter()
                        .skip(1)
                        .any(|item| meta_is_enabled_test(item, platform))
            });
    }
    false
}

struct ItemMacroSite {
    inline: Vec<String>,
    mentions_test: bool,
    selects_module: bool,
    cfg_enabled: bool,
}

#[derive(Default)]
struct TestSourceScan {
    unresolved: Option<&'static str>,
    item_generator: Option<&'static str>,
    /// Optional lane target used to evaluate `#[cfg(...)]` attributes.
    platform: Option<TargetPlatform>,
    /// Whether the file's own `#![cfg(...)]` attributes disable it on `platform`.
    file_cfg_disabled: bool,
    /// Depth of enclosing inline `mod` blocks disabled on `platform`.
    cfg_disabled_depth: usize,
    /// Whether the current `syn::ItemMacro` carries a disabling `#[cfg(...)]`.
    item_cfg_disabled: bool,
    /// Test function identifier queried by `tree_has_test` / `replacement_excluded_by_cfg`.
    test_name: Option<String>,
    /// Item-level macro invocations in this file (excluding `macro_rules!`
    /// definitions, resolved `include!`, `global_asm!`, and `thread_local!`).
    item_macro_sites: Vec<ItemMacroSite>,
    /// Whether any `macro_rules!` definition in this file mentions `test_name`
    /// as a whole identifier token.
    macro_rules_mentions_test: bool,
    /// Whether any `macro_rules!` definition in this file contains a
    /// non-inline `mod` selection token.
    macro_rules_selects_module: bool,
    /// Attributed test paths not proven disabled by `#[cfg(...)]` on `platform`.
    cfg_enabled_test_paths: BTreeSet<String>,
    /// Directory of the file being visited, used to resolve a literal
    /// `#[path = "…"]` module against the scanned files.
    file_dir: std::path::PathBuf,
    /// Canonical paths from the initial scan, used to check `#[path]` modules.
    scanned: Rc<BTreeSet<PathBuf>>,
    crate_dir: PathBuf,
    /// Canonical root of the source tree: a `#[path]` module is followed
    /// only to a regular file under it.
    tree_root: PathBuf,
    /// Canonical targets of plain `#[path]` modules outside the initial scan
    /// (a sibling crate's file built as a module here), to scan as well.
    path_modules: Vec<PathBuf>,
    /// Reached through a `#[path]` chain outside the owning crate's scan.
    followed: bool,
    /// Nesting depth of inline `mod x { … }` blocks: rustc resolves a nested
    /// `#[path]` against a subdirectory, so only depth 0 is resolvable here.
    inline_depth: usize,
    /// Inline `mod x { … }` names around the item being visited.
    module: Vec<String>,
    /// Module-relative path (`a::b::fn`) of each attributed test in the file.
    test_paths: BTreeSet<String>,
    /// Out-of-line `mod x;` declarations in the file, for following into the
    /// files they name.
    mod_decls: Vec<ModDecl>,
    /// Resolved in-crate `include!("x.rs")` items, for filing the included
    /// file's tests under the including module.
    includes: Vec<IncludeDecl>,
}

/// A resolved `include!` and the inline modules it sits in.
struct IncludeDecl {
    inline: Vec<String>,
    file: PathBuf,
    cfg_disabled: bool,
}

/// A `mod name;` declaration, with the inline modules it sits in.
struct ModDecl {
    inline: Vec<String>,
    name: String,
    path: Option<String>,
    cfg_disabled: bool,
}

impl ModDecl {
    fn plain_candidates(&self, child_dir: &Path) -> [(PathBuf, bool); 2] {
        let dir = self
            .inline
            .iter()
            .fold(child_dir.to_path_buf(), |dir, name| dir.join(name));
        [
            (dir.join(format!("{}.rs", self.name)), false),
            (dir.join(&self.name).join("mod.rs"), true),
        ]
    }
}

impl TestSourceScan {
    /// The canonical target of a plain `#[path = "lit"]` at file level,
    /// resolved against the visiting file's directory with
    /// [`walk_literal_rs`]. The target is either one of the owning crate's
    /// scanned files or a sibling workspace crate's source (see
    /// [`sibling_crate_source`]), which is then scanned too.
    /// Anything else stays unresolved: a `cfg_attr` form, a non-literal, a
    /// `#[path]` inside an inline module (rustc resolves it against a
    /// subdirectory), or any other file in the repository (`fixtures/`, a
    /// crate's other directories, a directory with no package manifest).
    fn path_module_target(&self, meta: &syn::Meta) -> Option<PathBuf> {
        if self.inline_depth != 0 {
            return None;
        }
        let syn::Meta::NameValue(nv) = meta else {
            return None;
        };
        if !nv.path.is_ident("path") {
            return None;
        }
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(lit),
            ..
        }) = &nv.value
        else {
            return None;
        };
        let target = walk_literal_rs(&self.file_dir, Path::new(&lit.value()), &self.tree_root)?;
        (self.scanned.contains(&target) || sibling_crate_source(&self.tree_root, &target))
            .then_some(target)
    }

    /// The in-crate source a plain `include!("x.rs")` / `std::include!` /
    /// `core::include!` names. A computed argument stays unresolved.
    fn resolve_include(&self, mac: &syn::Macro) -> Option<PathBuf> {
        let segments: Vec<String> = mac
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if !matches!(
            segments
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            ["include"] | ["std" | "core", "include"]
        ) {
            return None;
        }
        let lit = mac.parse_body::<syn::LitStr>().ok()?;
        walk_literal_rs(&self.file_dir, Path::new(&lit.value()), &self.crate_dir)
            .filter(|target| target.starts_with(self.crate_dir.join("src")))
    }
}

/// The canonical `.rs` file a literal relative source path names from `dir`.
/// The path is walked one component at a time before canonicalizing, so a
/// link anywhere on it (even one followed by `..`) refuses, as do `..` above
/// `floor`, an absolute or prefix component, and anything but a regular
/// file. Callers apply their own containment to the result.
fn walk_literal_rs(dir: &Path, relative: &Path, floor: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if relative.extension().is_none_or(|ext| ext != "rs") {
        return None;
    }
    let mut candidate = dir.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if candidate != floor && candidate.starts_with(floor) => {
                candidate.pop();
            }
            Component::Normal(part) => {
                candidate.push(part);
                if std::fs::symlink_metadata(&candidate).ok()?.is_symlink() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if !std::fs::symlink_metadata(&candidate).ok()?.is_file() {
        return None;
    }
    candidate.canonicalize().ok()
}

/// Whether canonical `target` is a crate-root Rust file or lies in
/// `src/` or `tests/` of a workspace crate with a regular package manifest.
fn sibling_crate_source(tree_root: &Path, target: &Path) -> bool {
    let Ok(relative) = target.strip_prefix(tree_root.join("crates")) else {
        return false;
    };
    let mut components = relative.components();
    let (Some(std::path::Component::Normal(name)), Some(std::path::Component::Normal(location))) =
        (components.next(), components.next())
    else {
        return false;
    };
    let permitted = if components.next().is_some() {
        location == "src" || location == "tests"
    } else {
        Path::new(location)
            .extension()
            .is_some_and(|ext| ext == "rs")
    };
    if !permitted {
        return false;
    }
    let crate_dir = tree_root.join("crates").join(name);
    regular_path(&crate_dir, Path::new("Cargo.toml"), false).unwrap_or(false)
        && std::fs::read_to_string(crate_dir.join("Cargo.toml"))
            .ok()
            .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
            .is_some_and(|manifest| {
                manifest
                    .get("package")
                    .and_then(toml::Value::as_table)
                    .and_then(|package| package.get("name"))
                    .is_some_and(toml::Value::is_str)
            })
}

fn meta_has_path(meta: &syn::Meta) -> bool {
    if meta.path().is_ident("path") {
        return true;
    }
    if let syn::Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
    {
        use syn::parse::Parser;
        return syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
            .parse2(list.tokens.clone())
            .map_or(true, |nested| nested.iter().any(meta_has_path));
    }
    false
}

fn meta_is_test(meta: &syn::Meta) -> bool {
    if meta
        .path()
        .segments
        .last()
        .is_some_and(|s| s.ident == "test")
    {
        return true;
    }
    if let syn::Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
    {
        use syn::parse::Parser;
        return syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
            .parse2(list.tokens.clone())
            .is_ok_and(|nested| nested.iter().skip(1).any(meta_is_test));
    }
    false
}

/// Item macros that provably cannot define a Rust test: `global_asm!`
/// (assembly only) and `thread_local!` (thread-local statics only). Only the
/// fully qualified `core::arch`/`std::arch`/`std` spellings count: a bare
/// name could be rebound by `use some::generator as thread_local`.
fn is_non_generating_item_macro(path: &syn::Path) -> bool {
    let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    matches!(
        segments
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["core", "arch", "global_asm"] | ["std", "arch", "global_asm"] | ["std", "thread_local"]
    )
}

impl<'ast> syn::visit::Visit<'ast> for TestSourceScan {
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        let is_macro_rules = item.ident.is_some() && item.mac.path.is_ident("macro_rules");
        let item_cfg_disabled = self
            .platform
            .is_some_and(|p| attrs_cfg_disabled(&item.attrs, p));
        // An imported generator can emit tests without a local macro_rules!.
        // `global_asm!` and `thread_local!` provably can't: they emit
        // assembly or thread-local statics, never Rust test functions.
        if !is_non_generating_item_macro(&item.mac.path)
            && self.resolve_include(&item.mac).is_none()
        {
            self.item_generator = Some("item macro generator");
            if !is_macro_rules {
                let mentions_test = self
                    .test_name
                    .as_deref()
                    .is_some_and(|name| macro_name_mentioned(&item.mac.tokens.to_string(), name));
                let selects_module =
                    crate::authority_dialect::macro_tokens_select_module(item.mac.tokens.clone());
                self.item_macro_sites.push(ItemMacroSite {
                    inline: self.module.clone(),
                    mentions_test,
                    selects_module,
                    cfg_enabled: !self.file_cfg_disabled
                        && self.cfg_disabled_depth == 0
                        && !item_cfg_disabled,
                });
            }
        }
        let prev = self.item_cfg_disabled;
        self.item_cfg_disabled = item_cfg_disabled;
        syn::visit::visit_item_macro(self, item);
        self.item_cfg_disabled = prev;
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if item.attrs.iter().any(|a| meta_is_test(&a.meta)) {
            let mut path = self.module.clone();
            path.push(item.sig.ident.to_string());
            let rel = path.join("::");
            let cfg_enabled = match self.platform {
                Some(p) => {
                    !self.file_cfg_disabled
                        && self.cfg_disabled_depth == 0
                        && !attrs_cfg_disabled(&item.attrs, p)
                        && item.attrs.iter().any(|a| meta_is_enabled_test(&a.meta, p))
                }
                None => true,
            };
            if cfg_enabled {
                self.cfg_enabled_test_paths.insert(rel.clone());
            }
            self.test_paths.insert(rel);
        }
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        // Attributes on the declaration resolve at the current depth; the
        // body of an inline module is one level deeper.
        for attr in &item.attrs {
            self.visit_attribute(attr);
        }
        let mod_cfg_disabled = self
            .platform
            .is_some_and(|p| attrs_cfg_disabled(&item.attrs, p));
        if let Some((_, items)) = &item.content {
            self.inline_depth += 1;
            if mod_cfg_disabled {
                self.cfg_disabled_depth += 1;
            }
            self.module.push(item.ident.to_string());
            for nested in items {
                self.visit_item(nested);
            }
            self.module.pop();
            if mod_cfg_disabled {
                self.cfg_disabled_depth -= 1;
            }
            self.inline_depth -= 1;
        } else {
            self.mod_decls.push(ModDecl {
                inline: self.module.clone(),
                name: item.ident.to_string(),
                path: item.attrs.iter().find_map(|a| match &a.meta {
                    syn::Meta::NameValue(nv) if nv.path.is_ident("path") => match &nv.value {
                        syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(lit),
                            ..
                        }) => Some(lit.value()),
                        _ => None,
                    },
                    _ => None,
                }),
                cfg_disabled: self.file_cfg_disabled
                    || self.cfg_disabled_depth > 0
                    || mod_cfg_disabled,
            });
        }
    }

    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if meta_has_path(&attr.meta) {
            match self.path_module_target(&attr.meta) {
                Some(target) if !self.scanned.contains(&target) => self.path_modules.push(target),
                Some(_) => {}
                None => self.unresolved = Some("#[path] module"),
            }
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if let Some(name) = mac.path.segments.last() {
            if name.ident == "macro_rules" {
                self.item_generator = Some("macro_rules! generator");
                self.macro_rules_mentions_test |= self
                    .test_name
                    .as_deref()
                    .is_some_and(|t| macro_name_mentioned(&mac.tokens.to_string(), t));
                self.macro_rules_selects_module |=
                    crate::authority_dialect::macro_tokens_select_module(mac.tokens.clone());
            } else if name.ident == "include" {
                match self.resolve_include(mac) {
                    Some(file) => self.includes.push(IncludeDecl {
                        inline: self.module.clone(),
                        file,
                        cfg_disabled: self.file_cfg_disabled
                            || self.cfg_disabled_depth > 0
                            || self.item_cfg_disabled,
                    }),
                    None => self.unresolved = Some("include! source"),
                }
            }
        }
        syn::visit::visit_macro(self, mac);
    }
}

const MAX_INCLUDE_DEPTH: usize = 8;

fn scan_crate_sources(
    tree_root: &Path,
    crate_dir: &Path,
    manifest: &toml::Value,
    test_name: Option<&str>,
) -> Result<BTreeMap<PathBuf, TestSourceScan>, ReceiptError> {
    scan_crate_sources_for_platform(tree_root, crate_dir, manifest, test_name, None)
}

fn scan_crate_sources_for_platform(
    tree_root: &Path,
    crate_dir: &Path,
    manifest: &toml::Value,
    test_name: Option<&str>,
    platform: Option<TargetPlatform>,
) -> Result<BTreeMap<PathBuf, TestSourceScan>, ReceiptError> {
    let tree_root = tree_root
        .canonicalize()
        .map_err(|e| source_io(tree_root, e))?;
    let crate_dir = crate_dir
        .canonicalize()
        .map_err(|e| source_io(crate_dir, e))?;
    let mut files = Vec::new();
    collect_rs_files(
        &crate_dir,
        &explicit_target_paths(manifest),
        &crate_dir,
        &mut files,
    )?;
    let mut chains = SourceChains {
        scanned: Rc::new(files.iter().cloned().collect()),
        crate_dir,
        tree_root,
        test_name,
        platform,
        scans: BTreeMap::new(),
        explored: BTreeMap::new(),
        stack: Vec::new(),
    };
    for file in &files {
        chains.walk(file, 0, true)?;
    }
    Ok(chains.scans)
}

/// Discovery of every source an include! or `#[path]` chain reaches from a
/// crate's own files. The depth bound holds along each chain a file is
/// actually reached through: a shortcut that reaches a file in one hop does
/// not lift the bound on a longer chain through it.
struct SourceChains<'a> {
    scanned: Rc<BTreeSet<PathBuf>>,
    crate_dir: PathBuf,
    tree_root: PathBuf,
    test_name: Option<&'a str>,
    platform: Option<TargetPlatform>,
    scans: BTreeMap<PathBuf, TestSourceScan>,
    /// The deepest chain depth at which a file's whole sub-chain was walked.
    /// A walk at that depth or shallower reaches nothing deeper.
    explored: BTreeMap<(PathBuf, bool), usize>,
    /// The chain being walked, so a cycle stops instead of looping.
    stack: Vec<PathBuf>,
}

impl SourceChains<'_> {
    /// Scan `file` (once) and walk its chain children at `depth + 1`.
    /// Returns whether the walk below `file` was complete, that is, it cut no
    /// cycle short: only a complete walk may be reused for a later chain.
    fn walk(&mut self, file: &Path, depth: usize, mod_rs: bool) -> Result<bool, ReceiptError> {
        if self.stack.iter().any(|on_chain| on_chain == file) {
            return Ok(false);
        }
        let context = (file.to_path_buf(), mod_rs);
        if self
            .explored
            .get(&context)
            .is_some_and(|&seen| seen >= depth)
        {
            return Ok(true);
        }
        if !self.scans.contains_key(file) {
            let scan = self.scan(file)?;
            self.scans.insert(file.to_path_buf(), scan);
        }
        let scan = &self.scans[file];
        let mut children: Vec<_> = scan
            .includes
            .iter()
            .map(|include| (include.file.clone(), true))
            .chain(scan.path_modules.iter().cloned().map(|file| (file, true)))
            .collect();
        let mut unresolved = None;
        // Crate-local files are already scanned. A followed module can reach
        // more files outside that scan, starting beside the #[path] target.
        if scan.followed {
            let child_dir = module_child_dir(file, mod_rs);
            for decl in scan.mod_decls.iter().filter(|decl| decl.path.is_none()) {
                let mut candidates = decl
                    .plain_candidates(&child_dir)
                    .into_iter()
                    .filter(|(path, _)| path.is_file());
                match (candidates.next(), candidates.next()) {
                    (Some((path, child_mod_rs)), None)
                        if let Ok(relative) = path.strip_prefix(&scan.file_dir)
                            && let Some(target) =
                                walk_literal_rs(&scan.file_dir, relative, &self.tree_root) =>
                    {
                        children.push((target, child_mod_rs));
                    }
                    _ => unresolved = Some("out-of-line modules in followed source"),
                }
            }
        }
        if depth == MAX_INCLUDE_DEPTH && children.len() > scan.includes.len() {
            unresolved = Some("#[path] module depth limit");
        }
        if let Some(reason) = unresolved
            && let Some(scan) = self.scans.get_mut(file)
        {
            scan.unresolved.get_or_insert(reason);
        }
        let mut complete = true;
        if depth < MAX_INCLUDE_DEPTH {
            self.stack.push(file.to_path_buf());
            for (child, child_mod_rs) in &children {
                complete &= self.walk(child, depth + 1, *child_mod_rs)?;
            }
            self.stack.pop();
        }
        if complete {
            self.explored.insert(context, depth);
        }
        Ok(complete)
    }

    fn scan(&self, file: &Path) -> Result<TestSourceScan, ReceiptError> {
        use syn::visit::Visit;
        let source = std::fs::read_to_string(file).map_err(|e| source_io(file, e))?;
        let syntax = syn::parse_file(&source).map_err(|e| {
            ReceiptError::Retired(format!("cannot parse '{}': {e}", file.display()))
        })?;
        let mut scan = TestSourceScan {
            scanned: Rc::clone(&self.scanned),
            crate_dir: self.crate_dir.clone(),
            tree_root: self.tree_root.clone(),
            file_dir: file.parent().map(Path::to_path_buf).unwrap_or_default(),
            platform: self.platform,
            file_cfg_disabled: self
                .platform
                .is_some_and(|p| attrs_cfg_disabled(&syntax.attrs, p)),
            test_name: self.test_name.map(str::to_owned),
            followed: !self.scanned.contains(file),
            ..Default::default()
        };
        scan.visit_file(&syntax);
        Ok(scan)
    }
}

/// Visit each file spliced into the includer's module by `include!`. Inline
/// modules contribute their names, but out-of-line modules in an include remain
/// unresolved.
fn visit_included_scans(
    scan: &TestSourceScan,
    scans: &BTreeMap<PathBuf, TestSourceScan>,
    prefix: &[String],
    parent_cfg_disabled: bool,
    depth: usize,
    visit: &mut impl FnMut(&Path, &[String], &TestSourceScan, bool),
) -> Result<(), &'static str> {
    if depth == MAX_INCLUDE_DEPTH && !scan.includes.is_empty() {
        return Err("include! depth limit");
    }
    let mut result = Ok(());
    for include in &scan.includes {
        let Some(included) = scans.get(&include.file) else {
            result = result.and(Err("include! source"));
            continue;
        };
        if !included.mod_decls.is_empty() {
            result = result.and(Err("include! source declaring out-of-line modules"));
            continue;
        }
        let mut module = prefix.to_vec();
        module.extend(include.inline.iter().cloned());
        let cfg_disabled = parent_cfg_disabled
            || scan.file_cfg_disabled
            || include.cfg_disabled
            || included.file_cfg_disabled;
        visit(&include.file, &module, included, cfg_disabled);
        result = result.and(visit_included_scans(
            included,
            scans,
            &module,
            cfg_disabled,
            depth + 1,
            visit,
        ));
    }
    result
}

fn unreached_file_has_test(
    scans: &BTreeMap<PathBuf, TestSourceScan>,
    reached: &BTreeSet<PathBuf>,
    fn_name: &str,
) -> bool {
    scans.iter().any(|(file, scan)| {
        !reached.contains(file)
            && scan
                .test_paths
                .iter()
                .any(|rel| rel.rsplit("::").next().unwrap_or(rel) == fn_name)
    })
}

fn module_is_prefix(macro_mod: &[String], test_mod: &[&str]) -> bool {
    macro_mod.len() <= test_mod.len()
        && macro_mod
            .iter()
            .zip(test_mod.iter())
            .all(|(m, t)| m.as_str() == *t)
}

fn test_path_matches(prefix: &[String], relative: &str, test_path: &str) -> bool {
    if prefix.is_empty() {
        relative == test_path
    } else {
        test_path
            .strip_prefix(&prefix.join("::"))
            .and_then(|rest| rest.strip_prefix("::"))
            == Some(relative)
    }
}

/// Check whether `(bin, test_path)` exists in `tree_root`, matching the cargo
/// target and full module path (`module::fn`) exactly.
///
/// An item-level macro invocation in `bin`'s reachable module tree at a module
/// prefix of `test_path` counts as present when its tokens (or any
/// `macro_rules!` definition in the crate) mention the final function name as a
/// whole identifier token, and refuses retirement when those tokens select an
/// external module (non-inline `mod`, matching `authority_dialect`). Any
/// scanned `.rs` file not reached by any cargo target that defines a test with
/// the same function name also counts as present. Unresolved source paths and
/// parse errors refuse retirement.
pub fn tree_has_test(tree_root: &Path, bin: &str, test_path: &str) -> Result<bool, ReceiptError> {
    let fn_name = test_path.rsplit("::").next().unwrap_or(test_path);
    let test_segments: Vec<&str> = test_path.split("::").collect();
    let test_mod = &test_segments[..test_segments.len().saturating_sub(1)];
    let mut found = false;
    for crate_dir in candidate_crate_dirs(tree_root)? {
        let manifest = crate_manifest(&crate_dir)?;
        if !crate_matches_bin(&crate_dir, &manifest, bin)? {
            continue;
        }
        check_target_paths(&crate_dir, &manifest)?;
        let crate_name = crate_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let package_bin = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or(crate_name)
            .replace('-', "_");
        let scans = scan_crate_sources(tree_root, &crate_dir, &manifest, Some(fn_name))?;
        let mut macro_rules_mentions_test = false;
        let mut macro_rules_selects_module = false;
        for (file, scan) in &scans {
            let unresolved = scan.unresolved.or_else(|| {
                visit_included_scans(scan, &scans, &[], false, 0, &mut |_, _, _, _| {}).err()
            });
            if let Some(reason) = unresolved {
                return Err(ReceiptError::Retired(format!(
                    "cannot resolve {reason} in '{}'; retirement of {bin}::{test_path} refused",
                    file.display()
                )));
            }
            macro_rules_mentions_test |= scan.macro_rules_mentions_test;
            macro_rules_selects_module |= scan.macro_rules_selects_module;
        }
        let mut macro_site_at_prefix = false;
        let mut macro_arg_hit = false;
        let mut macro_module_select = false;
        let mut reached_files = BTreeSet::new();
        let mut unresolved_mod = None;
        for target in crate_targets(&crate_dir, &manifest, &package_bin)? {
            let is_target_bin = target.name.replace('-', "_") == bin;
            let mut target_unresolved = None;
            visit_module_file(
                &target.root,
                &[],
                true,
                false,
                &scans,
                &mut Vec::new(),
                &mut target_unresolved,
                &mut |file, prefix, scan, _| {
                    reached_files.insert(file.to_path_buf());
                    if !is_target_bin {
                        return;
                    }
                    for relative in &scan.test_paths {
                        found |= test_path_matches(prefix, relative, test_path);
                    }
                    for site in &scan.item_macro_sites {
                        let mut site_mod = prefix.to_vec();
                        site_mod.extend(site.inline.iter().cloned());
                        if module_is_prefix(&site_mod, test_mod) {
                            macro_site_at_prefix = true;
                            macro_arg_hit |= site.mentions_test;
                            macro_module_select |= site.selects_module;
                        }
                    }
                },
            );
            if is_target_bin && unresolved_mod.is_none() {
                unresolved_mod = target_unresolved;
            }
        }
        if let Some(reason) = unresolved_mod {
            return Err(ReceiptError::Retired(format!(
                "cannot resolve {reason}; retirement of {bin}::{test_path} refused"
            )));
        }
        if macro_module_select || (macro_site_at_prefix && macro_rules_selects_module) {
            return Err(ReceiptError::Retired(format!(
                "{}; retirement of {bin}::{test_path} refused",
                crate::authority_dialect::MACRO_MODULE_SELECTION_ERROR
            )));
        }
        found |= macro_arg_hit
            || (macro_site_at_prefix && macro_rules_mentions_test)
            || unreached_file_has_test(&scans, &reached_files, fn_name);
    }
    Ok(found)
}

/// Return `true` only when `replaced_by` (`bin::test_path`) exists in
/// `tree_root` and every reachable definition (and any item-level macro
/// invocation at a module prefix that could emit it) is provably disabled by
/// `#[cfg(...)]` for `receipt`'s target OS/arch. Fails closed (`Ok(false)`)
/// when the lane target is unknown, the source cannot be resolved, a macro at
/// a matching module prefix selects an external module, an unreached file
/// defines a test with the same function name, the test is absent, or any
/// definition or predicate could still enable it.
fn replacement_excluded_by_cfg(
    tree_root: &Path,
    bin: &str,
    test_path: &str,
    receipt: &AcceptReceipt,
) -> Result<bool, ReceiptError> {
    let Some(platform) = receipt_target_platform(receipt) else {
        return Ok(false);
    };
    let fn_name = test_path.rsplit("::").next().unwrap_or(test_path);
    let test_segments: Vec<&str> = test_path.split("::").collect();
    let test_mod = &test_segments[..test_segments.len().saturating_sub(1)];
    let mut saw_any = false;
    let mut saw_enabled = false;
    for crate_dir in candidate_crate_dirs(tree_root)? {
        let manifest = crate_manifest(&crate_dir)?;
        if !crate_matches_bin(&crate_dir, &manifest, bin)? {
            continue;
        }
        check_target_paths(&crate_dir, &manifest)?;
        let crate_name = crate_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let package_bin = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or(crate_name)
            .replace('-', "_");
        let scans = scan_crate_sources_for_platform(
            tree_root,
            &crate_dir,
            &manifest,
            Some(fn_name),
            Some(platform),
        )?;
        let mut macro_rules_mentions_test = false;
        let mut macro_rules_selects_module = false;
        for scan in scans.values() {
            if scan.unresolved.is_some()
                || visit_included_scans(scan, &scans, &[], false, 0, &mut |_, _, _, _| {}).is_err()
            {
                return Ok(false);
            }
            macro_rules_mentions_test |= scan.macro_rules_mentions_test;
            macro_rules_selects_module |= scan.macro_rules_selects_module;
        }
        let mut reached_files = BTreeSet::new();
        let mut unresolved_mod = None;
        for target in crate_targets(&crate_dir, &manifest, &package_bin)? {
            let is_target_bin = target.name.replace('-', "_") == bin;
            let mut target_unresolved = None;
            visit_module_file(
                &target.root,
                &[],
                true,
                false,
                &scans,
                &mut Vec::new(),
                &mut target_unresolved,
                &mut |file, prefix, scan, cfg_disabled| {
                    reached_files.insert(file.to_path_buf());
                    if !is_target_bin {
                        return;
                    }
                    for relative in &scan.test_paths {
                        if test_path_matches(prefix, relative, test_path) {
                            saw_any = true;
                            if !cfg_disabled && scan.cfg_enabled_test_paths.contains(relative) {
                                saw_enabled = true;
                            }
                        }
                    }
                    if !cfg_disabled {
                        for site in &scan.item_macro_sites {
                            if !site.cfg_enabled {
                                continue;
                            }
                            let mut site_mod = prefix.to_vec();
                            site_mod.extend(site.inline.iter().cloned());
                            if module_is_prefix(&site_mod, test_mod)
                                && (site.mentions_test
                                    || macro_rules_mentions_test
                                    || site.selects_module
                                    || macro_rules_selects_module)
                            {
                                saw_enabled = true;
                            }
                        }
                    }
                },
            );
            if is_target_bin && unresolved_mod.is_none() {
                unresolved_mod = target_unresolved;
            }
        }
        if unresolved_mod.is_some() || unreached_file_has_test(&scans, &reached_files, fn_name) {
            return Ok(false);
        }
    }
    Ok(saw_any && !saw_enabled)
}

/// Fallback literal-mention check shared by `tree_has_test` and
/// `tree_has_macro_tests` when a crate contains an opaque item macro generator.
/// Matches `fn_name` only as a whole identifier token: neither the character
/// before nor the character after may be `[A-Za-z0-9_]`.
fn macro_name_mentioned(source: &str, fn_name: &str) -> bool {
    if fn_name.is_empty() {
        return false;
    }
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    source.match_indices(fn_name).any(|(start, matched)| {
        let before_ok = source[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident(c));
        let end = start + matched.len();
        let after_ok = source[end..].chars().next().is_none_or(|c| !is_ident(c));
        before_ok && after_ok
    })
}

/// Batch fallback for macro-generated tests: returns the subset of `(bin, test_path)`
/// queries whose final function name is mentioned in a matching crate that
/// contains an opaque item macro generator, using the same literal-mention
/// rule as `tree_has_test`. Scans each matching crate at most once.
pub fn tree_has_macro_tests(
    tree_root: &Path,
    queries: &[(&str, &str)],
) -> Result<BTreeSet<(String, String)>, ReceiptError> {
    let mut found = BTreeSet::new();
    if queries.is_empty() {
        return Ok(found);
    }
    for crate_dir in candidate_crate_dirs(tree_root)? {
        let manifest = crate_manifest(&crate_dir)?;
        let mut matching = Vec::new();
        for &(bin, test_path) in queries {
            if crate_matches_bin(&crate_dir, &manifest, bin)? {
                matching.push((bin, test_path));
            }
        }
        if matching.is_empty() {
            continue;
        }
        check_target_paths(&crate_dir, &manifest)?;
        let scans = scan_crate_sources(tree_root, &crate_dir, &manifest, None)?;
        let has_generator = scans.values().any(|scan| scan.item_generator.is_some());
        if !has_generator {
            continue;
        }
        for file in scans.keys() {
            let source = std::fs::read_to_string(file).map_err(|e| source_io(file, e))?;
            for &(bin, test_path) in &matching {
                let fn_name = test_path.rsplit("::").next().unwrap_or(test_path);
                if macro_name_mentioned(&source, fn_name) {
                    found.insert((bin.to_string(), test_path.to_string()));
                }
            }
        }
    }
    Ok(found)
}

/// The `[package.metadata.carrick.test-lanes]` lane of one test binary; a
/// binary with no declaration is in the default (`host`) lane.
fn declared_lane<'m>(manifest: &'m toml::Value, bin: &str) -> &'m str {
    let declared = manifest
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("carrick"))
        .and_then(|c| c.get("test-lanes"));
    declared
        .and_then(|lanes| lanes.get(bin).or_else(|| lanes.get("*")))
        .and_then(|value| {
            value
                .as_str()
                .or_else(|| value.get("lane").and_then(toml::Value::as_str))
        })
        .unwrap_or(crate::test_lanes::DEFAULT_LANE)
}

/// One owning crate's attributed tests, keyed by the test binary that runs
/// them (`<bin>` of a receipt's `<bin>::<test>`).
#[derive(Debug, Default)]
pub struct CrateTestInventory {
    /// Crate directory name, for messages.
    pub crate_name: String,
    /// `(bin, fn name)` of every attributed test, with its declared lane.
    pub tests: BTreeMap<(String, String), String>,
    /// First source the scanner cannot fully resolve, including item macros
    /// whose generated tests are outside the inventory.
    pub unresolved: Option<String>,
}

/// One cargo target of a crate: its name and the root source file whose `mod`
/// tree is the binary's tests.
struct Target {
    name: String,
    root: PathBuf,
}

/// Targets of `manifest`, declared or auto-discovered. A file reached by
/// `mod` from a root belongs to that root's target, whatever directory it
/// lives in; the directory names a target only for an auto-discovered
/// `tests/<x>/main.rs` or `src/bin/<x>/main.rs`.
fn crate_targets(
    crate_dir: &Path,
    manifest: &toml::Value,
    package_bin: &str,
) -> Result<Vec<Target>, ReceiptError> {
    let mut targets = Vec::new();
    let add = |name: &str, relative: &Path, targets: &mut Vec<Target>| {
        targets.push(Target {
            name: name.to_string(),
            root: crate_dir.join(relative),
        });
    };
    let package_name = manifest
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str);
    let flag = |key: &str| {
        manifest
            .get("package")
            .and_then(|p| p.get(key))
            .and_then(toml::Value::as_bool)
            .unwrap_or(true)
    };
    let table_path = |target: &toml::Value| {
        target
            .get("path")
            .and_then(toml::Value::as_str)
            .map(PathBuf::from)
    };
    if regular_path(crate_dir, Path::new("src/lib.rs"), false)?
        || manifest.get("lib").is_some_and(|l| table_path(l).is_some())
    {
        let path = manifest
            .get("lib")
            .and_then(table_path)
            .unwrap_or_else(|| PathBuf::from("src/lib.rs"));
        add(package_bin, &path, &mut targets);
    }
    for (kind, auto_dir) in [("test", "tests"), ("bin", "src/bin")] {
        for target in manifest
            .get(kind)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(name) = target.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let path = match table_path(target) {
                Some(path) => path,
                None if kind == "bin" && Some(name) == package_name => "src/main.rs".into(),
                None => {
                    let flat = PathBuf::from(format!("{auto_dir}/{name}.rs"));
                    if regular_path(crate_dir, &flat, false)? {
                        flat
                    } else {
                        PathBuf::from(format!("{auto_dir}/{name}/main.rs"))
                    }
                }
            };
            add(name, &path, &mut targets);
        }
    }
    let main = PathBuf::from("src/main.rs");
    if flag("autobins") && regular_path(crate_dir, &main, false)? {
        let root = crate_dir.join(&main);
        if !targets.iter().any(|t| t.root == root) {
            add(package_bin, &main, &mut targets);
        }
    }
    for (auto_dir, enabled) in [("tests", flag("autotests")), ("src/bin", flag("autobins"))] {
        if !enabled || !regular_path(crate_dir, Path::new(auto_dir), true)? {
            continue;
        }
        let dir = crate_dir.join(auto_dir);
        for entry in std::fs::read_dir(&dir).map_err(|e| source_io(&dir, e))? {
            let entry = entry.map_err(|e| source_io(&dir, e))?;
            let path = entry.path();
            let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let metadata = std::fs::symlink_metadata(&path).map_err(|e| source_io(&path, e))?;
            let (name, relative) = if metadata.is_file() {
                match file_name.strip_suffix(".rs") {
                    Some(stem) => (stem.to_string(), PathBuf::from(auto_dir).join(&file_name)),
                    None => continue,
                }
            } else if metadata.is_dir() && regular_path(&path, Path::new("main.rs"), false)? {
                (
                    file_name.clone(),
                    PathBuf::from(auto_dir).join(&file_name).join("main.rs"),
                )
            } else {
                continue;
            };
            if !targets.iter().any(|t| t.root == crate_dir.join(&relative)) {
                add(&name, &relative, &mut targets);
            }
        }
    }
    Ok(targets)
}

fn module_child_dir(file: &Path, mod_rs: bool) -> PathBuf {
    let parent = file.parent().unwrap_or(Path::new(""));
    if mod_rs {
        parent.to_path_buf()
    } else {
        parent.join(file.file_stem().unwrap_or_default())
    }
}

/// Walk `file` and every file it reaches by `mod` or `include!`, calling
/// `on_scan` with each scan and its module prefix. `mod_rs` is whether `file`
/// locates child module files beside itself (a crate root, `mod.rs`, a `#[path]`
/// target) rather than under a directory named for it.
#[allow(clippy::too_many_arguments)]
fn visit_module_file(
    file: &Path,
    prefix: &[String],
    mod_rs: bool,
    parent_cfg_disabled: bool,
    scans: &BTreeMap<PathBuf, TestSourceScan>,
    stack: &mut Vec<PathBuf>,
    unresolved: &mut Option<String>,
    on_scan: &mut impl FnMut(&Path, &[String], &TestSourceScan, bool),
) {
    let Ok(canonical) = file.canonicalize() else {
        return;
    };
    let Some(scan) = scans.get(&canonical) else {
        unresolved.get_or_insert_with(|| format!("module file {} was not scanned", file.display()));
        return;
    };
    if stack.contains(&canonical) {
        return;
    }
    // Bound the walk as discovery is bounded: no more sibling-crate
    // `#[path]` hops than `MAX_INCLUDE_DEPTH`, however the chain is reached.
    let followed = stack
        .iter()
        .chain(std::iter::once(&canonical))
        .filter(|file| scans.get(*file).is_some_and(|scan| scan.followed))
        .count();
    if followed > MAX_INCLUDE_DEPTH {
        unresolved
            .get_or_insert_with(|| format!("#[path] module depth limit at {}", file.display()));
        return;
    }
    stack.push(canonical.clone());
    let file_cfg_disabled = parent_cfg_disabled || scan.file_cfg_disabled;
    on_scan(&canonical, prefix, scan, file_cfg_disabled);
    if let Err(reason) = visit_included_scans(scan, scans, prefix, file_cfg_disabled, 0, on_scan) {
        unresolved.get_or_insert_with(|| format!("{reason} in {}", file.display()));
    }
    let parent = canonical.parent().unwrap_or(Path::new(""));
    let child_dir = module_child_dir(&canonical, mod_rs);
    for decl in &scan.mod_decls {
        let mut module = prefix.to_vec();
        module.extend(decl.inline.iter().cloned());
        module.push(decl.name.clone());
        let candidates: Vec<(PathBuf, bool)> = match &decl.path {
            Some(_) if !decl.inline.is_empty() => Vec::new(),
            Some(path) => vec![(parent.join(path), true)],
            None => decl.plain_candidates(&child_dir).into(),
        };
        let found = candidates.into_iter().find(|(path, _)| {
            std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
        });
        match found {
            Some((path, child_mod_rs)) => visit_module_file(
                &path,
                &module,
                child_mod_rs,
                file_cfg_disabled || decl.cfg_disabled,
                scans,
                stack,
                unresolved,
                on_scan,
            ),
            None => {
                unresolved.get_or_insert_with(|| {
                    format!(
                        "module `{}` in {} has no file",
                        module.join("::"),
                        file.display()
                    )
                });
            }
        }
    }
    stack.pop();
}

/// Attribute the tests of `file` and of every file it reaches by `mod` to
/// `bin`, with their module paths.
#[allow(clippy::too_many_arguments)]
fn attribute_module_file(
    file: &Path,
    prefix: &[String],
    mod_rs: bool,
    scans: &BTreeMap<PathBuf, TestSourceScan>,
    bin: &str,
    lane: &str,
    inventory: &mut CrateTestInventory,
    stack: &mut Vec<PathBuf>,
) {
    visit_module_file(
        file,
        prefix,
        mod_rs,
        false,
        scans,
        stack,
        &mut inventory.unresolved,
        &mut |_, module, scan, _| {
            for relative in &scan.test_paths {
                let mut path = module.to_vec();
                path.push(relative.clone());
                inventory
                    .tests
                    .insert((bin.to_string(), path.join("::")), lane.to_string());
            }
        },
    );
}

/// Every attributed test of every owning crate in `tree_root`, found with the
/// same source scanner as `tree_has_test` and the lane metadata as
/// `binary_runs_in_receipt_lane`. A test is keyed by the cargo target whose
/// `mod` tree contains it and its module path inside that target.
pub fn tree_test_inventory(tree_root: &Path) -> Result<Vec<CrateTestInventory>, ReceiptError> {
    let mut out = Vec::new();
    for crate_dir in candidate_crate_dirs(tree_root)? {
        let manifest = crate_manifest(&crate_dir)?;
        check_target_paths(&crate_dir, &manifest)?;
        let crate_name = crate_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let package_bin = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or(&crate_name)
            .replace('-', "_");
        let mut inventory = CrateTestInventory {
            crate_name,
            ..Default::default()
        };
        let scans = scan_crate_sources(tree_root, &crate_dir, &manifest, None)?;
        for (file, scan) in &scans {
            // Keep scanning and report any source or generator that can
            // hide tests from the inventory.
            if let Some(reason) = scan.unresolved.or(scan.item_generator) {
                inventory.unresolved.get_or_insert_with(|| {
                    let relative = file.strip_prefix(tree_root).unwrap_or(file);
                    format!("{reason} in {}", relative.display())
                });
            }
        }
        for target in crate_targets(&crate_dir, &manifest, &package_bin)? {
            let lane = declared_lane(&manifest, &target.name).to_string();
            attribute_module_file(
                &target.root,
                &[],
                true,
                &scans,
                &target.name,
                &lane,
                &mut inventory,
                &mut Vec::new(),
            );
        }
        out.push(inventory);
    }
    Ok(out)
}

/// The test binary name of a package's library target: `[lib] name`, else the
/// package name with `-` as `_` (how libtest names a crate's lib tests).
fn lib_bin_name(manifest: &toml::Value) -> Option<String> {
    manifest
        .get("lib")
        .and_then(|l| l.get("name"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            manifest
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(toml::Value::as_str)
                .map(|name| name.replace('-', "_"))
        })
}

/// Whether `lane` is graded by any per-SHA receipt gate (`kvm`, `signed-hvf`,
/// `signed-cli`, `host`, `integration`). `manual`, `soft-x86`, `soft-a64` and unknown
/// candidate-defined lanes are not receipt-graded.
pub fn is_receipt_graded_lane(lane: &str) -> bool {
    matches!(
        lane,
        "kvm" | "signed-hvf" | "signed-cli" | "host" | "integration"
    )
}

fn binary_runs_in_receipt_lane(
    tree_root: &Path,
    bin: &str,
    receipt: &AcceptReceipt,
) -> Result<bool, ReceiptError> {
    let mut found = false;
    for crate_dir in candidate_crate_dirs(tree_root)? {
        let manifest = crate_manifest(&crate_dir)?;
        if !crate_matches_bin(&crate_dir, &manifest, bin)? {
            continue;
        }
        found = true;
        let lane = declared_lane(&manifest, bin);
        let runs = match lane {
            "kvm" => receipt.profile == "kvm",
            "signed-hvf" | "signed-cli" => receipt.phase == "signed",
            // An el1-native receipt runs only carrick-el1-linux's lib tests: the
            // binary named for the crate's library, never one of its integration
            // targets (#2273: `tests/x86_production_forward.rs` is a host-lane
            // target the el1-native job never runs, so a retirement inside it
            // demanded a replacement that receipt could never contain).
            "host" | "integration" => {
                receipt.phase == "host"
                    && match receipt.profile.as_str() {
                        "kvm" => false,
                        "el1-native" => {
                            manifest
                                .get("package")
                                .and_then(|p| p.get("name"))
                                .and_then(toml::Value::as_str)
                                == Some("carrick-el1-linux")
                                && lib_bin_name(&manifest).as_deref() == Some(bin)
                        }
                        _ => true,
                    }
            }
            "manual" => false,
            // `soft-x86` runs under `just test-soft-x86` and is not a
            // per-SHA receipt lane (#1486, #3664).
            "soft-x86" => false,
            // `soft-a64` runs under `just test-soft-a64-runtime` on a hosted
            // Linux arm64 runner (`soft-a64-dispatch.yml`, #3711); no per-SHA
            // receipt profile runs it.
            "soft-a64" => false,
            // A lane the candidate registers and this (baseline) build does
            // not (#3664): no receipt this build grades runs it, as with
            // `manual`. A lane registered here but missing from this match
            // still fails closed below.
            foreign if crate::test_lanes::lane_of(foreign).is_none() => false,
            unknown => {
                return Err(ReceiptError::Retired(format!(
                    "unknown test lane '{unknown}' for {bin}"
                )));
            }
        };
        if runs {
            return Ok(true);
        }
    }
    // Unknown ownership cannot prove that a replacement belongs to another lane.
    Ok(!found)
}

fn required_lanes(receipt: &AcceptReceipt) -> BTreeSet<&'static str> {
    let mut required = BTreeSet::new();
    if receipt.profile == "kvm" {
        required.insert("kvm");
    } else if matches!(receipt.profile.as_str(), "el1-native" | "linux-portable") {
        required.insert("host");
    } else {
        if receipt.phase != "signed" {
            required.insert("host");
        }
        if receipt.phase != "host" {
            required.insert("signed-hvf");
            if receipt.profile == "full" {
                required.insert("signed-cli");
            }
        }
    }
    required
}

/// Count executed tests by manifest lane. Excluded profiles (for example
/// signed-cli's Docker suites in no-docker) are not required by this gate.
/// Source manifests are read as data; no candidate build script is executed.
/// `foreign` is [`ForeignLanes::Reject`] when `root` is the tree this xtask
/// was built from (`accept`), and [`ForeignLanes::Admit`] when it is a
/// candidate graded by a baseline's xtask (the receipt gate, #3664). The
/// required lanes come from this build and the receipt alone, so a lane the
/// candidate adds is never required and its targets count for no required
/// lane.
///
/// [`ForeignLanes::Reject`]: crate::test_lanes::ForeignLanes::Reject
/// [`ForeignLanes::Admit`]: crate::test_lanes::ForeignLanes::Admit
pub fn lane_census(
    receipt: &AcceptReceipt,
    root: &Path,
    foreign: crate::test_lanes::ForeignLanes,
) -> Result<BTreeMap<String, usize>, ReceiptError> {
    let required = required_lanes(receipt);
    // Supply source-only target metadata to the canonical lane resolver. Never
    // run candidate Cargo/build scripts in the trusted receipt grader.
    let mut packages = Vec::new();
    let mut libs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for dir in candidate_crate_dirs(root)? {
        let manifest = crate_manifest(&dir)?;
        let Some(package) = manifest.get("package") else {
            continue;
        };
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        if manifest.get("lib").is_some()
            || regular_path(&dir, Path::new("src/lib.rs"), false)?
            || regular_path(&dir, Path::new("src/main.rs"), false)?
        {
            let binary = manifest
                .get("lib")
                .and_then(|v| v.get("name"))
                .and_then(toml::Value::as_str)
                .unwrap_or(name)
                .replace('-', "_");
            libs.entry(binary).or_default().insert(name.to_owned());
        }
        if let Some(bins) = manifest.get("bin").and_then(toml::Value::as_array) {
            for bin in bins {
                if let Some(binary) = bin.get("name").and_then(toml::Value::as_str) {
                    libs.entry(binary.replace('-', "_"))
                        .or_default()
                        .insert(name.to_owned());
                }
            }
        }
        let mut names = BTreeSet::new();
        if package.get("autotests").and_then(toml::Value::as_bool) != Some(false)
            && regular_path(&dir, Path::new("tests"), true)?
        {
            let tests = dir.join("tests");
            for entry in std::fs::read_dir(&tests).map_err(|e| source_io(&tests, e))? {
                let entry = entry.map_err(|e| source_io(&tests, e))?;
                let path = entry.path();
                if (path.extension().is_some_and(|e| e == "rs") || path.join("main.rs").is_file())
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    names.insert(stem.to_owned());
                }
            }
        }
        if let Some(explicit) = manifest.get("test").and_then(toml::Value::as_array) {
            for target in explicit {
                if let Some(name) = target.get("name").and_then(toml::Value::as_str) {
                    names.insert(name.to_owned());
                }
            }
        }
        packages.push(serde_json::json!({
            "name": name,
            "metadata": package.get("metadata"),
            "targets": names.into_iter().map(|name| serde_json::json!({"name": name, "kind": ["test"]})).collect::<Vec<_>>()
        }));
    }
    let metadata = serde_json::json!({"packages": packages});
    let (targets, errors) = crate::test_lanes::resolve_lanes(&metadata, foreign);
    let declared = crate::test_lanes::declared_lanes(&metadata);
    if !errors.is_empty() {
        return Err(ReceiptError::Mismatch(errors.join("; ")));
    }
    let mut counts: BTreeMap<String, usize> = required
        .into_iter()
        .filter(|lane| {
            declared.contains(*lane)
                || targets.iter().any(|target| target.lane == *lane)
                || (*lane == crate::test_lanes::DEFAULT_LANE && !libs.is_empty())
        })
        .map(|lane| (lane.into(), 0))
        .collect();
    let mut counted = BTreeSet::new();
    for step in &receipt.steps {
        let words: Vec<_> = step.command.split_whitespace().collect();
        let selected_packages: BTreeSet<_> = words
            .windows(2)
            .filter(|pair| {
                matches!(pair[0], "-p" | "--package") || pair[0].ends_with("test-signed.sh")
            })
            .map(|pair| pair[1])
            .chain(
                words
                    .iter()
                    .filter_map(|word| word.strip_prefix("--package=")),
            )
            .collect();
        let selected =
            |package: &str| selected_packages.is_empty() || selected_packages.contains(package);
        let unit_only =
            (words.contains(&"--lib") || words.contains(&"--bins")) && !words.contains(&"--test");
        let integration_only =
            words.contains(&"--test") && !words.contains(&"--lib") && !words.contains(&"--bins");
        for test in &step.started_tests {
            let Some((bin, _)) = test.split_once("::") else {
                continue;
            };
            let owners: Vec<_> = targets
                .iter()
                .filter(|t| !unit_only && selected(&t.package) && t.target.replace('-', "_") == bin)
                .collect();
            let lanes: BTreeSet<&str> = owners.iter().map(|t| t.lane.as_str()).collect();
            let unit_matches = !integration_only
                && libs
                    .get(bin)
                    .is_some_and(|packages| packages.iter().any(|package| selected(package)));
            // A bare integration binary shared by several packages cannot
            // establish which lane ran. Do not count it in multiple lanes.
            let lane = if lanes.len() == 1 && !unit_matches {
                lanes.first().copied()
            } else if owners.is_empty() && unit_matches {
                Some(crate::test_lanes::DEFAULT_LANE)
            } else {
                None
            };
            if let Some(lane) = lane
                && counted.insert((lane.to_owned(), test.clone()))
                && let Some(count) = counts.get_mut(lane)
            {
                *count += 1;
            }
        }
    }
    Ok(counts)
}

/// Compare two receipts of the same gate without retired-test declarations.
pub fn diff(
    baseline: &AcceptReceipt,
    candidate: &AcceptReceipt,
) -> Result<ReceiptDiff, ReceiptError> {
    let empty = Path::new("");
    diff_with_retired(baseline, candidate, &[], empty, empty)
}

/// Compare two receipts while validating `.github/retired-tests/` loaded
/// from `candidate_tree` against `base_tree` and `candidate_tree` sources.
pub fn diff_trees(
    baseline: &AcceptReceipt,
    candidate: &AcceptReceipt,
    base_tree: &Path,
    candidate_tree: &Path,
) -> Result<ReceiptDiff, ReceiptError> {
    let retired = load_retired_tests(candidate_tree)?;
    diff_with_retired(baseline, candidate, &retired, base_tree, candidate_tree)
}

/// Compare two receipts with explicit retired-test declarations verified
/// against `base_tree` and `candidate_tree`.
pub fn diff_with_retired(
    baseline: &AcceptReceipt,
    candidate: &AcceptReceipt,
    retired: &[RetiredTest],
    base_tree: &Path,
    candidate_tree: &Path,
) -> Result<ReceiptDiff, ReceiptError> {
    if baseline.phase != candidate.phase || baseline.profile != candidate.profile {
        return Err(ReceiptError::Mismatch(format!(
            "baseline is {}/{}, candidate is {}/{}; receipts of different gates are not comparable",
            baseline.phase, baseline.profile, candidate.phase, candidate.profile
        )));
    }
    validate_retired_entries(retired)?;
    let has_failed = |r: &AcceptReceipt, b: &str, t: &str| {
        r.steps
            .iter()
            .any(|s| s.failed_tests.iter().any(|e| receipt_test_matches(e, b, t)))
    };
    let has_started = |r: &AcceptReceipt, b: &str, t: &str| {
        r.steps.iter().any(|s| {
            s.started_tests
                .iter()
                .any(|e| receipt_test_matches(e, b, t))
        })
    };
    // Recorded execution takes precedence over lane metadata for scope.
    let observed_bins: BTreeSet<&str> = baseline
        .steps
        .iter()
        .chain(&candidate.steps)
        .flat_map(|step| {
            step.finished_binaries
                .iter()
                .chain(&step.unfinished_binaries)
                .map(String::as_str)
                .chain(
                    step.started_tests
                        .iter()
                        .filter_map(|test| test.split_once("::").map(|(bin, _)| bin)),
                )
        })
        .collect();
    let mut verified_retired: Vec<(&str, &str)> = Vec::with_capacity(retired.len());
    let mut warnings = Vec::new();
    for entry in retired {
        let (bin, test_path) = split_qualified_test(&entry.test, "test")?;
        if !observed_bins.contains(bin)
            && !binary_runs_in_receipt_lane(base_tree, bin, baseline)?
            && !binary_runs_in_receipt_lane(candidate_tree, bin, candidate)?
        {
            continue;
        }
        if !tree_has_test(base_tree, bin, test_path)? {
            warnings.push(format!(
                "stale retired-test declaration '{}': test is already absent in base source (PR #{}); remove the entry",
                entry.test, entry.pr
            ));
            continue;
        }
        if ((has_started(baseline, bin, test_path)
            || binary_runs_in_receipt_lane(base_tree, bin, baseline)?)
            && has_failed(baseline, bin, test_path))
            || ((has_started(candidate, bin, test_path)
                || binary_runs_in_receipt_lane(candidate_tree, bin, candidate)?)
                && has_failed(candidate, bin, test_path))
        {
            return Err(ReceiptError::Retired(format!(
                "failing test '{}' cannot be retired (PR #{})",
                entry.test, entry.pr
            )));
        }
        if tree_has_test(candidate_tree, bin, test_path)? {
            return Err(ReceiptError::Retired(format!(
                "retired test '{}' still exists in candidate source (PR #{})",
                entry.test, entry.pr
            )));
        }
        if has_started(candidate, bin, test_path) {
            return Err(ReceiptError::Retired(format!(
                "retired test '{}' was observed in candidate receipt (PR #{})",
                entry.test, entry.pr
            )));
        }
        if let Some(replaced_by) = &entry.replaced_by {
            let (repl_bin, repl_test) = split_qualified_test(replaced_by, "replaced_by")?;
            if has_failed(candidate, repl_bin, repl_test) {
                return Err(ReceiptError::Retired(format!(
                    "replacement test '{replaced_by}' for retired test '{}' failed in candidate receipt (PR #{})",
                    entry.test, entry.pr
                )));
            }
            let must_start = has_started(baseline, bin, test_path)
                || (binary_runs_in_receipt_lane(candidate_tree, repl_bin, candidate)?
                    && !replacement_excluded_by_cfg(
                        candidate_tree,
                        repl_bin,
                        repl_test,
                        candidate,
                    )?);
            if must_start && !has_started(candidate, repl_bin, repl_test) {
                return Err(ReceiptError::Retired(format!(
                    "replacement test '{replaced_by}' for retired test '{}' did not start in candidate receipt (PR #{})",
                    entry.test, entry.pr
                )));
            }
        }
        verified_retired.push((bin, test_path));
    }

    // Explicit skips are observations, not comparable failure verdicts.
    // Suppress skip and missing-population keys only. Actual test failures
    // remain comparable, even if the other receipt did not run that test.
    let skipped_keys: BTreeSet<String> = baseline
        .steps
        .iter()
        .chain(&candidate.steps)
        .flat_map(|step| {
            step.not_run_tests.iter().flat_map(move |test| {
                [
                    format!("not-run:{}:{test}", step.name),
                    format!("missing:{test}"),
                ]
            })
        })
        .collect();
    let base = failure_keys(baseline);
    let mut next = receipt_failure_keys(candidate);
    for base_step in &baseline.steps {
        let base_failed: BTreeSet<&str> =
            base_step.failed_tests.iter().map(String::as_str).collect();
        // An unexecuted candidate cannot prove a baseline failure fixed.
        // Carry it for comparison until an actual execution supplies a verdict.
        for candidate_step in candidate.steps.iter().filter(|s| s.name == base_step.name) {
            for test in &candidate_step.not_run_tests {
                for identity in [test.clone(), format!("deadline:{test}")] {
                    if base_failed.contains(identity.as_str()) {
                        next.insert(format!("test:{}:{identity}", base_step.name));
                    }
                }
            }
        }
        let cand_started: BTreeSet<&str> = candidate
            .steps
            .iter()
            .filter(|s| s.name == base_step.name)
            .flat_map(|s| s.started_tests.iter().map(String::as_str))
            .collect();
        for test in &base_step.started_tests {
            let is_retired = verified_retired
                .iter()
                .any(|(bin, test_path)| receipt_test_matches(test, bin, test_path));
            if !base_failed.contains(test.as_str())
                && !cand_started.contains(test.as_str())
                && !is_retired
            {
                next.insert(format!("missing:{test}"));
            }
        }
        let cand_finished: BTreeSet<&str> = candidate
            .steps
            .iter()
            .filter(|s| s.name == base_step.name)
            .flat_map(|s| s.finished_binaries.iter().map(String::as_str))
            .collect();
        for bin in &base_step.finished_binaries {
            if !cand_finished.contains(bin.as_str()) {
                next.insert(format!("unfinished:{bin}"));
            }
        }
    }
    // Missing execution is fatal even when main is missing the same evidence.
    let mut new: BTreeSet<String> = next.difference(&base).cloned().collect();
    if candidate.profile == "kvm"
        && !candidate
            .steps
            .iter()
            .any(|step| step.name == "kvm-tests" && !step.started_tests.is_empty())
    {
        new.insert("not-run:lane:kvm:zero executed tests".into());
    }
    // Exclusions describe scope, not execution of the required lanes.
    if candidate_tree.as_os_str().is_empty() && candidate.steps.is_empty() {
        for lane in required_lanes(candidate) {
            new.insert(format!("not-run:lane:{lane}:zero executed tests"));
        }
    }
    for failure in &candidate.failures {
        if let Some(key) = refusal_failure_key(failure) {
            new.insert(key);
        }
        if let Some(lane) = crate::accept::parse_zero_executed_lane_failure(failure) {
            new.insert(format!("not-run:lane:{lane}:zero executed tests"));
        }
    }
    for step in &candidate.steps {
        if let crate::accept::StepOutcome::NotRun { reason } = step.execution_outcome() {
            new.insert(format!("not-run:{}:{reason}", step.name));
        }
    }
    for step in &baseline.steps {
        if !candidate.steps.iter().any(|s| s.name == step.name) {
            new.insert(format!("not-run:{}:step skipped", step.name));
        }
    }
    for skipped in &candidate.skipped_steps {
        // These suites are outside no-docker's declared scope, rather than
        // required steps whose execution was skipped.
        let excluded = candidate.profile == "no-docker"
            && crate::accept::NO_DOCKER_EXCLUSIONS.contains(&skipped.as_str());
        let foreign_compiler = candidate.profile == "linux-portable"
            && skipped.starts_with("host-authority live compiler profiles ");
        if !excluded && !foreign_compiler {
            new.insert(format!("not-run:{skipped}:step skipped"));
        }
    }
    if !candidate_tree.as_os_str().is_empty() {
        // The candidate's manifests are graded by this (baseline) build,
        // which cannot know a lane the candidate registers (#3664).
        let foreign = crate::test_lanes::ForeignLanes::Admit;
        for (lane, executed) in lane_census(candidate, candidate_tree, foreign)? {
            if executed == 0 {
                new.insert(format!("not-run:lane:{lane}:zero executed tests"));
            }
        }
    }
    Ok(ReceiptDiff {
        new: new.difference(&skipped_keys).cloned().collect(),
        fixed: base
            .difference(&next)
            .filter(|key| !skipped_keys.contains(*key))
            .cloned()
            .collect(),
        warnings,
        retired: verified_retired
            .iter()
            .map(|(bin, test_path)| format!("{bin}::{test_path}"))
            .collect(),
    })
}

pub fn load(path: &Path) -> Result<AcceptReceipt, ReceiptError> {
    let bytes = std::fs::read(path).map_err(|source| ReceiptError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| ReceiptError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

fn print_diff(base: &str, diff: &ReceiptDiff) {
    println!(
        "receipt diff against {base}: {} NEW, {} FIXED",
        diff.new.len(),
        diff.fixed.len()
    );
    for warning in &diff.warnings {
        println!("WARNING {warning}");
    }
    for key in &diff.new {
        println!("NEW   {key}");
    }
    for key in &diff.fixed {
        println!("FIXED {key}");
    }
    let missing: Vec<_> = diff
        .new
        .iter()
        .filter(|key| key.starts_with("not-run:"))
        .collect();
    if !missing.is_empty() {
        let summary = format!(
            "## Required tests not run\n\n{}\n",
            missing
                .iter()
                .map(|key| format!("- {key}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        if let Err(error) = append_github_file("GITHUB_STEP_SUMMARY", &summary) {
            eprintln!("could not write gate summary: {error}");
        }
    }
}

/// A main push or owner dispatch of this repository's kernel-runtime workflow.
pub fn trusted_baseline_run(run: &Value, sha: &str) -> bool {
    let branch = run["head_branch"].as_str().unwrap_or_default();
    run["head_sha"] == sha
        && run["path"] == KERNEL_RUNTIME_WORKFLOW
        && run["repository"]["full_name"] == REPOSITORY
        && run["head_repository"]["full_name"] == REPOSITORY
        && (run["event"] == "push"
            || (run["event"] == "workflow_dispatch"
                && run["actor"]["login"] == "tjfontaine"
                && run["triggering_actor"]["login"] == "tjfontaine"))
        && branch == "main"
}

/// What the baseline search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baseline {
    /// Run id and artifact name of the newest receipt.
    Found(u64, String),
    /// No receipt yet, but a trusted run of the SHA is still in progress.
    Pending,
    /// No receipt, and every trusted run of the SHA has finished.
    Missing,
}

/// Decide from the trusted runs of a SHA (newest first) and each run's
/// artifact listing. The newest run with a receipt wins; within a run, the
/// newest attempt.
pub fn baseline_decision(runs: &[(Value, Value)], lane: Lane, sha: &str) -> Baseline {
    trusted_artifact_decision(runs, sha, &artifact_prefix(lane, sha))
}

fn trusted_artifact_decision(runs: &[(Value, Value)], sha: &str, prefix: &str) -> Baseline {
    let mut trusted: Vec<&(Value, Value)> = runs
        .iter()
        .filter(|(run, _)| trusted_baseline_run(run, sha))
        .collect();
    trusted.sort_by_key(|(run, _)| std::cmp::Reverse(run["id"].as_u64().unwrap_or(0)));
    for (run, artifacts) in &trusted {
        if let (Some(id), Some((_, name))) = (run["id"].as_u64(), newest_attempt(artifacts, prefix))
        {
            return Baseline::Found(id, name);
        }
    }
    if trusted.iter().any(|(run, _)| run["status"] != "completed") {
        Baseline::Pending
    } else {
        Baseline::Missing
    }
}

fn gh_json(endpoint: &str) -> Result<Value, ReceiptError> {
    let output = Command::new("gh")
        .args(["api", "--method", "GET", endpoint])
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|source| ReceiptError::Io {
            path: PathBuf::from("gh"),
            source,
        })?;
    if !output.status.success() {
        return Err(ReceiptError::Baseline(format!(
            "gh api {endpoint} failed ({})",
            output.status
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(|source| ReceiptError::Parse {
        path: PathBuf::from(endpoint),
        source,
    })
}

fn validate_sha(sha: &str) -> Result<(), ReceiptError> {
    if sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(ReceiptError::Baseline(format!(
            "'{sha}' is not a full lowercase commit SHA"
        )))
    }
}

fn query_baseline(lane: Lane, sha: &str) -> Result<Baseline, ReceiptError> {
    Ok(baseline_decision(
        &trusted_runs_with_artifacts(sha)?,
        lane,
        sha,
    ))
}

/// Every trusted kernel-runtime run of `sha`, each with its artifact listing.
fn trusted_runs_with_artifacts(sha: &str) -> Result<Vec<(Value, Value)>, ReceiptError> {
    validate_sha(sha)?;
    let workflow = KERNEL_RUNTIME_WORKFLOW
        .rsplit('/')
        .next()
        .unwrap_or(KERNEL_RUNTIME_WORKFLOW);
    let listing = gh_json(&format!(
        "repos/{REPOSITORY}/actions/workflows/{workflow}/runs?head_sha={sha}&per_page=100"
    ))?;
    let runs = listing["workflow_runs"]
        .as_array()
        .ok_or_else(|| ReceiptError::Baseline("run listing has no workflow_runs".into()))?;
    let mut pairs = Vec::new();
    for run in runs.iter().filter(|run| trusted_baseline_run(run, sha)) {
        let Some(id) = run["id"].as_u64() else {
            continue;
        };
        let artifacts = gh_json(&format!(
            "repos/{REPOSITORY}/actions/runs/{id}/artifacts?per_page=100"
        ))?;
        pairs.push((run.clone(), artifacts));
    }
    Ok(pairs)
}

/// The exact receipted ancestor and observed gaps covered by its comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaselineSelection {
    pub lane: Lane,
    pub baseline_sha: String,
    pub before_sha: String,
    pub pushed_sha: String,
    /// Oldest first; excludes both the baseline and the candidate receipt.
    pub covered_as_range: Vec<String>,
}
impl BaselineSelection {
    pub fn notice(&self) -> String {
        format!(
            "{} baseline {}; covered as a range, not individually: {}",
            self.lane.name(),
            self.baseline_sha,
            if self.covered_as_range.is_empty() {
                "none".into()
            } else {
                self.covered_as_range.join(", ")
            }
        )
    }
    pub fn markdown(&self) -> String {
        format!(
            "## {} receipt comparison\n\nSelected baseline SHA: `{}`\n\nLanded commits without their own receipt — **covered as a range, not individually**:\n\n{}\n",
            self.lane.name().to_uppercase(),
            self.baseline_sha,
            if self.covered_as_range.is_empty() {
                "None.".into()
            } else {
                self.covered_as_range
                    .iter()
                    .map(|sha| format!("- `{sha}`"))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        )
    }
}

/// One monotonic budget for every ancestor and covered-range lookup.
#[derive(Clone, Copy)]
struct ReceiptWait {
    deadline: Instant,
    poll: Duration,
    limit: Duration,
}
impl ReceiptWait {
    fn new(limit: Duration, poll: Duration) -> Self {
        Self {
            deadline: Instant::now() + limit,
            poll: poll.max(Duration::from_secs(1)),
            limit,
        }
    }
    fn resolve(
        &self,
        lane: Lane,
        sha: &str,
        lookup: &mut impl FnMut(Lane, &str) -> Result<Baseline, ReceiptError>,
    ) -> Result<Baseline, ReceiptError> {
        loop {
            match lookup(lane, sha)? {
                Baseline::Pending if Instant::now() + self.poll <= self.deadline => {
                    println!(
                        "baseline candidate {sha} is in progress; waiting for its {} receipt",
                        lane.name()
                    );
                    std::thread::sleep(self.poll);
                }
                Baseline::Pending => {
                    return Err(ReceiptError::NoBaseline(format!(
                        "baseline commit {sha} remains in progress after the {}-minute wait budget for {}. No regression comparison was made. Seed the current main tip with an owner dispatch: `gh workflow run kernel-runtime.yml --repo {REPOSITORY} --ref main -f seed_gate_records=true` for subsequent pushes",
                        self.limit.as_secs() / 60,
                        lane.name()
                    )));
                }
                terminal => return Ok(terminal),
            }
        }
    }
}

/// Trusted `main` tip (`selector_sha`) and the nearest `main` first-parent
/// commit (`before_sha`) that is a proper first-parent ancestor of a PR merge
/// commit, stacked PR merge commit, or merge-group queue head (#1303).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MainAncestor {
    pub selector_sha: String,
    pub before_sha: MainCommit,
}

/// A commit known to be on trusted `main`'s first-parent history. Queue-group
/// SHAs cannot become one by accident: only `resolve_main_ancestor` and the
/// push-event constructor produce it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MainCommit(String);

impl MainCommit {
    /// A push event's `before` is the old tip of `main` by definition.
    pub fn trusted_push_before(before: &str) -> Self {
        Self(before.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Resolve the nearest first-parent commit on `main_ref` (e.g. `HEAD` or
/// `refs/heads/main`) that is a proper first-parent ancestor of `candidate_sha`.
pub fn resolve_main_ancestor(
    root: &Path,
    main_ref: &str,
    candidate_sha: &str,
) -> Result<MainAncestor, ReceiptError> {
    validate_sha(candidate_sha).map_err(|e| ReceiptError::InvalidPushHistory(e.to_string()))?;
    if candidate_sha.bytes().all(|b| b == b'0') {
        return Err(ReceiptError::InvalidPushHistory(
            "candidate must be a nonzero commit SHA".into(),
        ));
    }
    let main_ref = main_ref.trim();
    if main_ref.is_empty() {
        return Err(ReceiptError::InvalidPushHistory(
            "main_ref must be non-empty".into(),
        ));
    }
    let io = |source| ReceiptError::Io {
        path: root.to_path_buf(),
        source,
    };
    let rev_parse = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--verify", &format!("{main_ref}^{{commit}}")])
        .output()
        .map_err(io)?;
    if !rev_parse.status.success() {
        return Err(ReceiptError::InvalidPushHistory(format!(
            "cannot resolve trusted main ref '{main_ref}'"
        )));
    }
    let selector_sha = String::from_utf8_lossy(&rev_parse.stdout).trim().to_owned();
    validate_sha(&selector_sha).map_err(|e| ReceiptError::InvalidPushHistory(e.to_string()))?;

    let main_out = Command::new("git")
        .current_dir(root)
        .args(["rev-list", "--first-parent", &selector_sha])
        .output()
        .map_err(io)?;
    if !main_out.status.success() {
        return Err(ReceiptError::InvalidPushHistory(format!(
            "cannot read first-parent history of '{main_ref}'"
        )));
    }
    let main_text = String::from_utf8_lossy(&main_out.stdout);
    let main_first_parents: BTreeSet<&str> = main_text.lines().filter(|s| !s.is_empty()).collect();

    let cand_out = Command::new("git")
        .current_dir(root)
        .args(["rev-list", "--first-parent", &format!("{candidate_sha}^1")])
        .output()
        .map_err(io)?;
    if !cand_out.status.success() {
        return Err(ReceiptError::InvalidPushHistory(format!(
            "candidate {candidate_sha} has no first parent"
        )));
    }
    let cand_text = String::from_utf8_lossy(&cand_out.stdout);
    let before_sha = MainCommit(
        cand_text
            .lines()
            .find(|sha| main_first_parents.contains(sha))
            .ok_or_else(|| {
                ReceiptError::InvalidPushHistory(format!(
                    "candidate {candidate_sha} shares no first-parent ancestor with {main_ref}"
                ))
            })?
            .to_owned(),
    );

    Ok(MainAncestor {
        selector_sha,
        before_sha,
    })
}

/// Resolve the nearest `main` first-parent ancestor of a PR or merge-group
/// candidate and select its nearest receipted baseline (#1303).
pub fn select_baseline_from_main(
    root: &Path,
    lane: Lane,
    main_ref: &str,
    candidate_sha: &str,
    lookup: impl FnMut(Lane, &str) -> Result<Baseline, ReceiptError>,
) -> Result<(MainAncestor, BaselineSelection), ReceiptError> {
    let ancestor = resolve_main_ancestor(root, main_ref, candidate_sha)?;
    let selected = select_baseline(
        root,
        lane,
        ancestor.before_sha.as_str(),
        &ancestor.before_sha,
        candidate_sha,
        lookup,
    )?;
    Ok((ancestor, selected))
}

/// Resolve from the push event's old tip, never from HEAD^1. `before` (the
/// event base, possibly the head of a queue group ahead) is only validated as
/// a proper first-parent ancestor of `pushed`; the search walks `main`'s
/// history from `main_commit`, which must be at or below `before`. Receipt
/// lookup waits for Pending runs before deciding absence. The search inspects
/// at most 50 first-parent commits from `main_commit` and shares one bounded
/// wait across all lookups.
pub fn select_baseline(
    root: &Path,
    lane: Lane,
    before: &str,
    main_commit: &MainCommit,
    pushed: &str,
    lookup: impl FnMut(Lane, &str) -> Result<Baseline, ReceiptError>,
) -> Result<BaselineSelection, ReceiptError> {
    select_baseline_waiting(
        root,
        lane,
        before,
        main_commit,
        pushed,
        lookup,
        ReceiptWait::new(Duration::from_secs(90 * 60), Duration::from_secs(60)),
    )
}
/// Why `select_baseline_with_gap` exhausted its search without finding a
/// baseline (distinct from a `Pending` wait timeout, which must never write a
/// bootstrap record over an in-progress run).
#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectionGap {
    WalkLimit {
        searched: usize,
        reachable: usize,
        between_before_and_pushed: usize,
    },
    NoBaseline {
        searched: usize,
        between_before_and_pushed: usize,
    },
}

impl SelectionGap {
    fn into_error(self, lane: Lane, main_commit: &MainCommit, pushed: &str) -> ReceiptError {
        match self {
            Self::WalkLimit {
                searched,
                reachable,
                between_before_and_pushed,
            } => {
                let gap = searched + between_before_and_pushed;
                ReceiptError::BaselineWalkLimit(format!(
                    "no trusted {} receipt in the first 50 commits from {}; refusing to search farther (unjudged gap is at least {gap} commits before {pushed}: {searched} searched from {} of {reachable} reachable, plus {between_before_and_pushed} between {} and {pushed}; population changes inside the gap cannot be checked)",
                    lane.name(),
                    main_commit.as_str(),
                    main_commit.as_str(),
                    main_commit.as_str(),
                ))
            }
            Self::NoBaseline {
                searched,
                between_before_and_pushed,
            } => {
                let gap = searched + between_before_and_pushed;
                ReceiptError::NoBaseline(format!(
                    "no trusted {} receipt from {} to the first-parent root (unjudged gap is {gap} commits before {pushed}: {searched} from {} to root, plus {between_before_and_pushed} between {} and {pushed}; population changes inside the gap cannot be checked). No regression comparison was made. Seed the current main tip with an owner dispatch (`-f seed_gate_records=true`) for subsequent pushes",
                    lane.name(),
                    main_commit.as_str(),
                    main_commit.as_str(),
                    main_commit.as_str(),
                ))
            }
        }
    }
}

fn select_baseline_waiting(
    root: &Path,
    lane: Lane,
    before: &str,
    main_commit: &MainCommit,
    pushed: &str,
    lookup: impl FnMut(Lane, &str) -> Result<Baseline, ReceiptError>,
    wait: ReceiptWait,
) -> Result<BaselineSelection, ReceiptError> {
    select_baseline_with_gap(root, lane, before, main_commit, pushed, lookup, wait)
        .map_err(|(error, _)| error)
}

fn select_baseline_with_gap(
    root: &Path,
    lane: Lane,
    before: &str,
    main_commit: &MainCommit,
    pushed: &str,
    mut lookup: impl FnMut(Lane, &str) -> Result<Baseline, ReceiptError>,
    wait: ReceiptWait,
) -> Result<BaselineSelection, (ReceiptError, Option<SelectionGap>)> {
    let other = |e| (e, None);
    for sha in [before, pushed] {
        validate_sha(sha).map_err(|e| other(ReceiptError::InvalidPushHistory(e.to_string())))?;
    }
    if before.bytes().all(|b| b == b'0') || before == pushed {
        return Err(other(ReceiptError::InvalidPushHistory("before must be a nonzero proper first-parent ancestor of the pushed SHA; force pushes are refused".into())));
    }
    let output = Command::new("git")
        .current_dir(root)
        .args(["rev-list", "--first-parent", pushed])
        .output()
        .map_err(|source| {
            other(ReceiptError::Io {
                path: root.to_path_buf(),
                source,
            })
        })?;
    if !output.status.success() {
        return Err(other(ReceiptError::InvalidPushHistory(
            "cannot read the pushed commit's first-parent history".into(),
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let history: Vec<&str> = text.lines().collect();
    let before_index = history.iter().position(|sha| *sha == before).filter(|n| *n > 0)
        .ok_or_else(|| other(ReceiptError::InvalidPushHistory(format!("before {before} is not a first-parent ancestor of {pushed}; force pushes are refused"))))?;
    let main_index = history
        .iter()
        .position(|sha| *sha == main_commit.as_str())
        .filter(|n| *n >= before_index)
        .ok_or_else(|| {
            other(ReceiptError::InvalidPushHistory(format!(
                "main commit {} is not at or below before {before} in the first-parent history of {pushed}",
                main_commit.as_str()
            )))
        })?;
    let mut observed = BTreeMap::new();
    let mut has_receipt = |sha: &str| -> Result<bool, ReceiptError> {
        if let Some(found) = observed.get(sha) {
            return Ok(*found);
        }
        let found = matches!(wait.resolve(lane, sha, &mut lookup)?, Baseline::Found(_, _));
        observed.insert(sha.to_owned(), found);
        Ok(found)
    };
    let candidates = &history[main_index..];
    let mut chosen = None;
    for (offset, sha) in candidates.iter().take(50).enumerate() {
        if has_receipt(sha).map_err(other)? {
            chosen = Some(main_index + offset);
            break;
        }
    }
    let index = match chosen {
        Some(index) => index,
        None if candidates.len() > 50 => {
            let gap = SelectionGap::WalkLimit {
                searched: 50,
                reachable: candidates.len(),
                between_before_and_pushed: main_index.saturating_sub(1),
            };
            return Err((gap.clone().into_error(lane, main_commit, pushed), Some(gap)));
        }
        None => {
            let gap = SelectionGap::NoBaseline {
                searched: candidates.len(),
                between_before_and_pushed: main_index.saturating_sub(1),
            };
            return Err((gap.clone().into_error(lane, main_commit, pushed), Some(gap)));
        }
    };
    let mut covered_as_range = Vec::new();
    for sha in history[1..index].iter().rev() {
        if !has_receipt(sha).map_err(other)? {
            covered_as_range.push((*sha).to_owned());
        }
    }
    Ok(BaselineSelection {
        lane,
        baseline_sha: history[index].to_owned(),
        before_sha: before.to_owned(),
        pushed_sha: pushed.to_owned(),
        covered_as_range,
    })
}

fn append_github_file(variable: &str, body: &str) -> Result<(), ReceiptError> {
    use std::io::Write;
    if let Some(path) = std::env::var_os(variable) {
        let path = PathBuf::from(path);
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|source| ReceiptError::Io {
                path: path.clone(),
                source,
            })?;
        writeln!(file, "{body}").map_err(|source| ReceiptError::Io { path, source })?;
    }
    Ok(())
}

fn report_selection_error(error: &ReceiptError) -> Result<(), ReceiptError> {
    let title = match error {
        ReceiptError::NoBaseline(_) => "No baseline",
        ReceiptError::InvalidPushHistory(_) => "Invalid push history",
        ReceiptError::BaselineWalkLimit(_) => "Baseline walk limit",
        _ => "Baseline selection error",
    };
    println!("::error title={title}::{error}");
    append_github_file("GITHUB_STEP_SUMMARY", &format!("## {title}\n\n{error}\n"))
}

fn download_baseline(
    lane: Lane,
    sha: &str,
    dir: &Path,
    wait: Duration,
    poll: Duration,
) -> Result<(PathBuf, String, String), ReceiptError> {
    let (run_id, name) = match ReceiptWait::new(wait, poll).resolve(
        lane,
        sha,
        &mut query_baseline,
    )? {
        Baseline::Found(run, name) => (run, name),
        _ => {
            return Err(ReceiptError::NoBaseline(format!(
                "selected baseline commit {sha} has no trusted {} receipt. No regression comparison was made. Seed the current main tip with an owner dispatch: `gh workflow run kernel-runtime.yml --repo {REPOSITORY} --ref main -f seed_gate_records=true`; subsequent pushes compare against that receipt.",
                lane.name()
            )));
        }
    };
    download_receipt(run_id, name, sha, dir)
}

/// Download one named receipt artifact of `sha` from run `run_id`.
fn download_receipt(
    run_id: u64,
    name: String,
    sha: &str,
    dir: &Path,
) -> Result<(PathBuf, String, String), ReceiptError> {
    // Persistent runner workspaces: never read a previous job's download.
    if dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|source| ReceiptError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    std::fs::create_dir_all(dir).map_err(|source| ReceiptError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let status = Command::new("gh")
        .args([
            "run",
            "download",
            &run_id.to_string(),
            "--repo",
            REPOSITORY,
            "--name",
            &name,
            "--dir",
        ])
        .arg(dir)
        .status()
        .map_err(|source| ReceiptError::Io {
            path: PathBuf::from("gh"),
            source,
        })?;
    if !status.success() {
        return Err(ReceiptError::Baseline(format!(
            "gh run download {run_id} --name {name} failed ({status})"
        )));
    }
    let receipt = dir.join("receipt.json");
    if !receipt.is_file() {
        return Err(ReceiptError::Baseline(format!(
            "baseline artifact {name} from run {run_id} has no receipt.json"
        )));
    }
    Ok((receipt, sha.to_owned(), name))
}

fn git_object_exists(spec: &str) -> Result<bool, ReceiptError> {
    let status = Command::new("git")
        .args(["cat-file", "-e", spec])
        // Absence is an answer here, not an error to print.
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|source| ReceiptError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    Ok(status.success())
}

fn ensure_git_commit(sha: &str) -> Result<(), ReceiptError> {
    let commit_spec = format!("{sha}^{{commit}}");
    if git_object_exists(&commit_spec)? {
        return Ok(());
    }
    let fetch = Command::new("git")
        .args(["fetch", "--no-tags", "--depth=1", "origin", sha])
        .output()
        .map_err(|source| ReceiptError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    if !fetch.status.success() || !git_object_exists(&commit_spec)? {
        return Err(ReceiptError::Baseline(format!(
            "git fetch origin {sha} failed ({}): {}",
            fetch.status,
            String::from_utf8_lossy(&fetch.stderr).trim()
        )));
    }
    Ok(())
}

fn archive_git_tree(sha: &str) -> Result<tempfile::TempDir, ReceiptError> {
    let temp = tempfile::tempdir().map_err(|source| ReceiptError::Io {
        path: PathBuf::from("tempdir"),
        source,
    })?;
    let output = Command::new("git")
        .args(["archive", "--format=tar", sha])
        .output()
        .map_err(|source| ReceiptError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    if !output.status.success() {
        return Err(ReceiptError::Baseline(format!(
            "git archive {sha} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    tar::Archive::new(std::io::Cursor::new(output.stdout))
        .unpack(temp.path())
        .map_err(|source| ReceiptError::Io {
            path: temp.path().to_path_buf(),
            source,
        })?;
    Ok(temp)
}

fn diff_for_gate_commits(
    base: &AcceptReceipt,
    candidate: &AcceptReceipt,
    base_sha: &str,
    candidate_sha: &str,
) -> Result<ReceiptDiff, ReceiptError> {
    ensure_git_commit(candidate_sha)?;
    ensure_git_commit(base_sha)?;
    let base_tree = archive_git_tree(base_sha)?;
    let candidate_tree = archive_git_tree(candidate_sha)?;
    diff_trees(base, candidate, base_tree.path(), candidate_tree.path())
}

/// Relative path to the owner-reviewed list of accepted carried failures.
pub const ACCEPTED_FAILURES_PATH: &str = ".github/accepted-failures.toml";

/// Most distinct bases one gate re-checks carried keys against (#2818).
/// Each costs one receipt download and one tree archive; beyond it the
/// gate fails closed rather than dropping a key.
pub const MAX_CARRIED_BASES: usize = 4;

/// What one main-side gate leaves for the next (#2818), uploaded as
/// `gate-<lane>-<sha>-<attempt>` in the same run as the receipt it judged:
/// every NEW key it did not resolve, with the base SHA that key was NEW
/// against. A receipt is a baseline only once a record has judged it, so a
/// red gate's failures never become the next push's baseline and vanish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRecord {
    pub lane: Lane,
    pub candidate: String,
    /// The artifact name of the candidate receipt this record judged.
    pub receipt: String,
    pub origin: RecordOrigin,
    /// Unresolved key -> the base SHA it was NEW against.
    pub unresolved: BTreeMap<String, String>,
}

/// Who wrote a gate record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordOrigin {
    /// A carrying gate's verdict.
    Gate,
    /// The workflow, for a push whose baseline xtask predates carrying and
    /// whose gate passed: nothing NEW, so nothing to carry. A red gate of
    /// that kind leaves no record, so its receipt is never a baseline.
    Predates,
    /// The workflow, for an owner dispatch on main: the owner's reset point.
    Seed,
    /// A trusted main push whose selector hit `BaselineWalkLimit` or
    /// `NoBaseline` (#4257): the gate still failed, and every failure key in
    /// the candidate's own receipt is carried against the candidate SHA so
    /// nothing is forgiven.
    Bootstrap,
}

/// Build a `bootstrap` gate record for a trusted main push whose selector hit
/// `BaselineWalkLimit` or `NoBaseline` (#4257). Every failure key in
/// `candidate` is recorded against `candidate_sha`, so the next push cannot
/// forgive any failure that already existed inside the gap.
pub fn build_bootstrap_record(
    lane: Lane,
    candidate_sha: &str,
    candidate_name: &str,
    candidate: &AcceptReceipt,
    runs: &[(Value, Value)],
    expected_run_id: Option<u64>,
) -> Result<GateRecord, ReceiptError> {
    validate_sha(candidate_sha)?;
    if !candidate_name.starts_with(&artifact_prefix(lane, candidate_sha)) {
        return Err(ReceiptError::Carried(format!(
            "candidate artifact '{candidate_name}' does not match {}",
            artifact_prefix(lane, candidate_sha)
        )));
    }
    if candidate.head != candidate_sha {
        return Err(ReceiptError::Baseline(format!(
            "candidate receipt records head {} but was downloaded for {candidate_sha}",
            candidate.head
        )));
    }
    if !candidate.clean_tree {
        return Err(ReceiptError::Carried(format!(
            "refusing to write bootstrap record for {candidate_sha}: candidate checkout is dirty"
        )));
    }
    let trusted_publishes = runs.iter().any(|(run, artifacts)| {
        trusted_baseline_run(run, candidate_sha)
            && expected_run_id.is_none_or(|id| run["id"].as_u64() == Some(id))
            && artifacts["artifacts"].as_array().is_some_and(|listed| {
                listed.iter().any(|artifact| {
                    artifact["expired"] == false
                        && artifact["name"].as_str() == Some(candidate_name)
                })
            })
    });
    if !trusted_publishes {
        return Err(ReceiptError::Carried(format!(
            "refusing to write bootstrap record for {candidate_sha}: no trusted run publishes unexpired artifact '{candidate_name}'"
        )));
    }
    let unresolved: BTreeMap<String, String> = failure_keys(candidate)
        .into_iter()
        .map(|key| (key, candidate_sha.to_owned()))
        .collect();
    if (candidate.overall != "PASS" || !candidate.failures.is_empty()) && unresolved.is_empty() {
        return Err(ReceiptError::Carried(format!(
            "refusing to write bootstrap record for {candidate_sha}: receipt reports overall={} with {} failure(s) but produced no failure keys",
            candidate.overall,
            candidate.failures.len()
        )));
    }
    Ok(GateRecord {
        lane,
        candidate: candidate_sha.to_owned(),
        receipt: candidate_name.to_owned(),
        origin: RecordOrigin::Bootstrap,
        unresolved,
    })
}

fn write_bootstrap_record(
    lane: Lane,
    candidate_sha: &str,
    candidate_dir: &Path,
    run_attempt: u32,
    record_dir: &Path,
) -> Result<GateRecord, ReceiptError> {
    let (candidate_path, candidate_name) =
        candidate_receipt_with_name(candidate_dir, lane, candidate_sha, run_attempt)?;
    let candidate = load(&candidate_path)?;
    let expected_run_id = match std::env::var("GITHUB_RUN_ID") {
        Ok(raw) if !raw.trim().is_empty() => Some(
            raw.trim()
                .parse::<u64>()
                .map_err(|_| ReceiptError::Carried(format!("invalid GITHUB_RUN_ID '{raw}'")))?,
        ),
        Ok(_) | Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(ReceiptError::Carried(
                "GITHUB_RUN_ID is not valid UTF-8".into(),
            ));
        }
    };
    let runs = trusted_runs_with_artifacts(candidate_sha)?;
    let record = build_bootstrap_record(
        lane,
        candidate_sha,
        &candidate_name,
        &candidate,
        &runs,
        expected_run_id,
    )?;
    std::fs::create_dir_all(record_dir).map_err(|source| source_io(record_dir, source))?;
    let record_path = record_dir.join(GATE_RECORD_FILE);
    let bytes = serde_json::to_vec_pretty(&record).map_err(|source| ReceiptError::Parse {
        path: record_path.clone(),
        source,
    })?;
    std::fs::write(&record_path, bytes).map_err(|source| source_io(&record_path, source))?;
    Ok(record)
}

/// The file a gate writes its record to, inside `--carry-record-dir`.
pub const GATE_RECORD_FILE: &str = "gate-record.json";

/// The artifact name of one lane's gate record for `sha` at a run attempt.
/// The attempt keeps a gate-only re-run from colliding with an earlier
/// upload; the next gate reads the newest attempt, as with receipts.
pub fn gate_record_name(lane: Lane, sha: &str, attempt: u32) -> String {
    format!("{}{attempt}", gate_record_prefix(lane, sha))
}
fn gate_record_prefix(lane: Lane, sha: &str) -> String {
    format!("gate-{}-{sha}-", lane.name())
}

/// A base the next gate may compare against: a receipted commit whose own
/// gate judged that exact receipt (#2818).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// The newest trusted receipt and the record, from the same run, that
    /// judged it.
    Found {
        run: u64,
        receipt: String,
        record: GateRecord,
    },
    /// A receipt or its record may still appear: the run is in progress.
    Pending,
    /// No receipt, no record, or a record that judged another receipt, and
    /// the run has finished. The commit is not a baseline; the selector
    /// walks past it and covers it as a range.
    Missing,
}

impl Judged {
    /// The receipt half, in the selector's terms.
    pub fn baseline(&self) -> Baseline {
        match self {
            Judged::Found { run, receipt, .. } => Baseline::Found(*run, receipt.clone()),
            Judged::Pending => Baseline::Pending,
            Judged::Missing => Baseline::Missing,
        }
    }
}

/// Decide whether `sha` is a judged base from its trusted runs (#2818).
///
/// The base is the newest trusted run whose record (the newest attempt of
/// `gate-<lane>-<sha>-`) names a receipt that run itself still publishes,
/// and it is that named receipt, which the gate then downloads from that
/// run (#3234). A run with a receipt but no record never hides an older
/// run's record: a routine owner dispatch of a main commit publishes a
/// receipt and nothing else, while the push run's gate judged its own. A
/// record naming a receipt its run does not publish is skipped. `fetch`
/// downloads one record by run and name. A record naming another commit or
/// lane is a broken invariant. With no judged run, a trusted run still in
/// progress may yet upload one (`Pending`); otherwise `Missing`.
pub fn judged_decision(
    runs: &[(Value, Value)],
    lane: Lane,
    sha: &str,
    mut fetch: impl FnMut(u64, &str) -> Result<GateRecord, ReceiptError>,
) -> Result<Judged, ReceiptError> {
    let mut trusted: Vec<&(Value, Value)> = runs
        .iter()
        .filter(|(run, _)| trusted_baseline_run(run, sha))
        .collect();
    trusted.sort_by_key(|(run, _)| std::cmp::Reverse(run["id"].as_u64().unwrap_or(0)));
    let receipt_prefix = artifact_prefix(lane, sha);
    for (run, artifacts) in &trusted {
        let Some(run_id) = run["id"].as_u64() else {
            continue;
        };
        let Some((_, name)) = newest_attempt(artifacts, &gate_record_prefix(lane, sha)) else {
            continue;
        };
        let record = fetch(run_id, &name)?;
        if record.lane != lane || record.candidate != sha {
            return Err(ReceiptError::Carried(format!(
                "gate record {name} from run {run_id} is for {} {}, not {} {sha}",
                record.lane.name(),
                record.candidate,
                lane.name()
            )));
        }
        let published = artifacts["artifacts"].as_array().is_some_and(|listed| {
            listed.iter().any(|artifact| {
                artifact["expired"] == false
                    && artifact["name"].as_str() == Some(record.receipt.as_str())
            })
        });
        if !record.receipt.starts_with(&receipt_prefix) || !published {
            println!(
                "gate record {name} from run {run_id} judged {}, which that run does not publish",
                record.receipt
            );
            continue;
        }
        return Ok(Judged::Found {
            run: run_id,
            receipt: record.receipt.clone(),
            record,
        });
    }
    if trusted.iter().any(|(run, _)| run["status"] != "completed") {
        Ok(Judged::Pending)
    } else {
        Ok(Judged::Missing)
    }
}

fn query_judged(lane: Lane, sha: &str, dir: &Path) -> Result<Judged, ReceiptError> {
    judged_decision(
        &trusted_runs_with_artifacts(sha)?,
        lane,
        sha,
        |run, name| download_gate_record(run, name, &dir.join(sha)),
    )
}

/// The candidate tree's accepted failures; an absent file accepts nothing.
fn load_accepted_failures(
    candidate_sha: &str,
    candidate_tree: Option<&Path>,
) -> Result<Vec<AcceptedFailure>, ReceiptError> {
    let path = Path::new(ACCEPTED_FAILURES_PATH);
    let raw = match candidate_tree {
        Some(root) => match std::fs::read_to_string(root.join(path)) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => return Err(source_io(&root.join(path), source)),
        },
        None => {
            let spec = format!("{candidate_sha}:{ACCEPTED_FAILURES_PATH}");
            if !git_object_exists(&spec)? {
                return Ok(Vec::new());
            }
            let output = Command::new("git")
                .args(["show", &spec])
                .output()
                .map_err(|source| ReceiptError::Io {
                    path: PathBuf::from("git"),
                    source,
                })?;
            if !output.status.success() {
                return Err(ReceiptError::Carried(format!("git show {spec} failed")));
            }
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
    };
    parse_accepted_failures(&raw, path)
}

fn load_gate_record(path: &Path) -> Result<GateRecord, ReceiptError> {
    let bytes = std::fs::read(path).map_err(|source| source_io(path, source))?;
    serde_json::from_slice(&bytes).map_err(|source| ReceiptError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

pub(crate) fn download_gate_record(
    run: u64,
    name: &str,
    dir: &Path,
) -> Result<GateRecord, ReceiptError> {
    download_gate_record_command(
        Command::new("gh"),
        run,
        name,
        dir,
        crate::ci_scaler::GH_CALL_TIMEOUT,
    )
}

pub(crate) fn download_gate_record_command(
    mut cmd: Command,
    run: u64,
    name: &str,
    dir: &Path,
    timeout: Duration,
) -> Result<GateRecord, ReceiptError> {
    if dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|source| source_io(dir, source))?;
    }
    std::fs::create_dir_all(dir).map_err(|source| source_io(dir, source))?;
    cmd.args([
        "run",
        "download",
        &run.to_string(),
        "--repo",
        REPOSITORY,
        "--name",
        name,
        "--dir",
    ])
    .arg(dir);
    crate::ci_scaler::execute(&mut cmd, &[], timeout).map_err(|error| {
        ReceiptError::Carried(format!(
            "gh run download {run} --name {name} failed: {error}"
        ))
    })?;
    load_gate_record(&dir.join(GATE_RECORD_FILE))
}

/// Print the carried verdict and add it to the job summary.
fn report_carried(lane: Lane, verdict: &CarriedVerdict) {
    let section = |title: &str, keys: &BTreeMap<String, String>| {
        if keys.is_empty() {
            return String::new();
        }
        let lines: Vec<String> = keys
            .iter()
            .map(|(key, base)| format!("- `{key}` (NEW against `{base}`)"))
            .collect();
        format!("### {title}\n\n{}\n\n", lines.join("\n"))
    };
    for (label, keys) in [
        ("FRESH", &verdict.fresh),
        ("CARRIED", &verdict.carried),
        ("RESOLVED", &verdict.resolved),
        ("ACCEPTED", &verdict.accepted),
    ] {
        for (key, base) in keys {
            println!("{label:<8} {key} (NEW against {base})");
        }
    }
    for warning in &verdict.warnings {
        println!("::warning title=Accepted failures::{warning}");
    }
    for note in &verdict.notes {
        println!("::warning title=Carried failures::{note}");
    }
    let summary = format!(
        "## {} carried failures (#2818)\n\n{} fresh, {} carried, {} resolved, {} accepted.\n\n{}{}{}{}",
        lane.name().to_uppercase(),
        verdict.fresh.len(),
        verdict.carried.len(),
        verdict.resolved.len(),
        verdict.accepted.len(),
        section("Fresh: NEW against this gate's base", &verdict.fresh),
        section(
            "Carried: unresolved against the base they first failed on",
            &verdict.carried
        ),
        section("Resolved", &verdict.resolved),
        section(
            "Accepted (.github/accepted-failures.toml)",
            &verdict.accepted
        ),
    );
    if let Err(error) = append_github_file("GITHUB_STEP_SUMMARY", &summary) {
        eprintln!("could not write gate summary: {error}");
    }
}

/// One owner-reviewed acceptance in `.github/accepted-failures.toml`: it
/// removes a carried key from the unresolved set, never a fresh NEW one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedFailure {
    /// The failure key exactly as the gate reports it.
    pub key: String,
    /// The issue tracking the failure.
    pub issue: u64,
    /// Why it is accepted rather than fixed.
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedFailuresDoc {
    #[serde(default, rename = "accepted")]
    accepted: Vec<AcceptedFailure>,
}

/// Parse `.github/accepted-failures.toml` content and validate its entries.
pub fn parse_accepted_failures(
    raw: &str,
    path: &Path,
) -> Result<Vec<AcceptedFailure>, ReceiptError> {
    let doc: AcceptedFailuresDoc = toml::from_str(raw).map_err(|error| {
        ReceiptError::Carried(format!("{} is not valid TOML: {error}", path.display()))
    })?;
    let mut seen = BTreeSet::new();
    for entry in &doc.accepted {
        if entry.key.trim().is_empty() || entry.reason.trim().is_empty() || entry.issue == 0 {
            return Err(ReceiptError::Carried(format!(
                "{}: an accepted failure needs a key, an issue and a reason",
                path.display()
            )));
        }
        if !seen.insert(entry.key.as_str()) {
            return Err(ReceiptError::Carried(format!(
                "{}: '{}' is accepted twice",
                path.display(),
                entry.key
            )));
        }
    }
    Ok(doc.accepted)
}

/// A gate's verdict once the previous gate's unresolved keys are carried.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CarriedVerdict {
    /// NEW against this gate's own base: key -> that base.
    pub fresh: BTreeMap<String, String>,
    /// Earlier NEW keys not resolved: still NEW against the base they were
    /// NEW against, or not re-checkable, or gone without positive evidence.
    pub carried: BTreeMap<String, String>,
    /// Earlier NEW keys the candidate positively shows fixed.
    pub resolved: BTreeMap<String, String>,
    /// Earlier NEW keys an accepted-failures entry removed.
    pub accepted: BTreeMap<String, String>,
    /// Why a carried key was kept without a clean re-check.
    pub notes: Vec<String>,
    /// Accepted-failures entries that name no carried key.
    pub warnings: Vec<String>,
}

impl CarriedVerdict {
    /// Whether the gate fails: a fresh or still-carried key remains.
    pub fn blocks(&self) -> bool {
        !self.fresh.is_empty() || !self.carried.is_empty()
    }

    /// The record this gate leaves for the next one, bound to the candidate
    /// receipt artifact it judged.
    pub fn record(&self, lane: Lane, candidate: &str, receipt: &str) -> GateRecord {
        let mut unresolved = self.carried.clone();
        for (key, base) in &self.fresh {
            unresolved
                .entry(key.clone())
                .or_insert_with(|| base.clone());
        }
        GateRecord {
            lane,
            candidate: candidate.to_owned(),
            receipt: receipt.to_owned(),
            origin: RecordOrigin::Gate,
            unresolved,
        }
    }

    fn carry(&mut self, key: &str, base: &str) {
        // A carried key keeps its first base, so it is not also reported
        // fresh against this gate's base.
        self.fresh.remove(key);
        self.carried.insert(key.to_owned(), base.to_owned());
    }
}

/// Whether `candidate` positively shows a carried key fixed, beyond the key
/// being absent from a comparison (#2818). A failed test's key also vanishes
/// when the test is deleted, ignored, cfg-gated or NOT-RUN, so `test:` and
/// `missing:` keys resolve only when the test started in a binary that
/// finished and did not fail, or its retirement was verified; `unfinished:`
/// only when the binary finished. Known receipt property keys can resolve by
/// absence from the comparison. Unknown key kinds stay carried.
pub fn positively_resolved(key: &str, candidate: &AcceptReceipt, retired: &[String]) -> bool {
    let passed = |steps: &mut dyn Iterator<Item = &crate::accept::StepResult>, test: &str| {
        if retired.iter().any(|r| r == test) {
            return true;
        }
        let bin = test.split_once("::").map_or(test, |(bin, _)| bin);
        let mut started = false;
        for step in steps {
            if step
                .failed_tests
                .iter()
                .any(|f| f == test || f.strip_prefix("deadline:") == Some(test))
                || step.not_run_tests.iter().any(|t| t == test)
            {
                return false;
            }
            started |= step.started_tests.iter().any(|t| t == test)
                && step.finished_binaries.iter().any(|b| b == bin);
        }
        started
    };
    if let Some(rest) = key.strip_prefix("test:") {
        let Some((step, identity)) = rest.split_once(':') else {
            return false;
        };
        let test = identity.strip_prefix("deadline:").unwrap_or(identity);
        return passed(&mut candidate.steps.iter().filter(|s| s.name == step), test);
    }
    if let Some(test) = key.strip_prefix("missing:") {
        return passed(&mut candidate.steps.iter(), test);
    }
    if let Some(bin) = key.strip_prefix("unfinished:") {
        return !candidate
            .steps
            .iter()
            .any(|step| step.unfinished_binaries.iter().any(|b| b == bin))
            && candidate
                .steps
                .iter()
                .any(|step| step.finished_binaries.iter().any(|b| b == bin));
    }
    if failure_keys(candidate).contains(key) {
        return false;
    }
    matches!(key, "dirty-checkout" | "binary-changed")
        || key.split_once(':').is_some_and(|(kind, identity)| {
            !identity.is_empty()
                && matches!(
                    kind,
                    "step" | "unitemized" | "probe" | "leak" | "not-run" | "cleanup-unknown"
                )
        })
}

/// Carry the previous gate's unresolved keys into this one (#2818).
///
/// `fresh` is this gate's comparison of `candidate` against `base_sha`.
/// Accepted entries are applied first, so an accepted key is never
/// re-checked and never counts toward the base bound. Each remaining key in
/// `prior.unresolved` is re-checked against the base it was NEW against:
/// `rediff(base)` must return the comparison of that base's receipt and tree
/// with this candidate, the same `diff_trees` rule as the fresh one. A key
/// still NEW there stays carried and keeps its first base; a key gone from
/// it resolves only on [`positively_resolved`] evidence. A base that can't
/// be re-checked keeps its keys carried. Each gate checks up to
/// [`MAX_CARRIED_BASES`] bases in SHA order and defers the rest, so resolving
/// bases makes room for the deferred checks on later gates.
pub fn carry_unresolved(
    fresh: &ReceiptDiff,
    base_sha: &str,
    candidate: &AcceptReceipt,
    prior: &GateRecord,
    accepted: &[AcceptedFailure],
    mut rediff: impl FnMut(&str) -> Result<ReceiptDiff, ReceiptError>,
) -> CarriedVerdict {
    let mut verdict = CarriedVerdict {
        fresh: fresh
            .new
            .iter()
            .map(|key| (key.clone(), base_sha.to_owned()))
            .collect(),
        ..CarriedVerdict::default()
    };
    let accepted_keys: BTreeSet<&str> = accepted.iter().map(|entry| entry.key.as_str()).collect();
    let mut by_base: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (key, base) in &prior.unresolved {
        if accepted_keys.contains(key.as_str()) {
            verdict.accepted.insert(key.clone(), base.clone());
        } else {
            by_base.entry(base).or_default().push(key);
        }
    }
    for entry in accepted {
        if !verdict.accepted.contains_key(&entry.key) {
            verdict.warnings.push(format!(
                "{ACCEPTED_FAILURES_PATH}: '{}' (#{}) names no carried failure; remove it",
                entry.key, entry.issue
            ));
        }
    }
    // Records map keys to base SHAs without recording base chronology.
    // The map's SHA order gives the same bounded selection on every run.
    if by_base.len() > MAX_CARRIED_BASES {
        let mut bases = by_base.keys().copied();
        let rechecked = bases.by_ref().take(MAX_CARRIED_BASES).collect::<Vec<_>>();
        let deferred = bases.collect::<Vec<_>>();
        verdict.notes.push(format!(
            "{} distinct unresolved bases exceed the bound of {MAX_CARRIED_BASES}; re-checking {}; carrying {} without a re-check",
            by_base.len(),
            rechecked.join(", "),
            deferred.join(", "),
        ));
    }
    let candidate_failures = failure_keys(candidate);
    for (index, (base, keys)) in by_base.into_iter().enumerate() {
        if index >= MAX_CARRIED_BASES {
            for key in keys {
                verdict.carry(key, base);
            }
            continue;
        }
        let check = if base == base_sha {
            Ok(fresh.clone())
        } else {
            rediff(base)
        };
        let diff = match check {
            Ok(diff) => diff,
            Err(error) => {
                verdict.notes.push(format!(
                    "cannot re-check {} carried key(s) against {base}: {error}; they stay unresolved",
                    keys.len()
                ));
                for key in keys {
                    verdict.carry(key, base);
                }
                continue;
            }
        };
        for key in keys {
            if diff.new.iter().any(|new| new == key) {
                verdict.carry(key, base);
            } else if candidate_failures.contains(key) {
                verdict.notes.push(format!(
                    "'{key}' is absent from the comparison with {base}, but the candidate receipt still reports it; it stays unresolved"
                ));
                verdict.carry(key, base);
            } else if positively_resolved(key, candidate, &diff.retired) {
                verdict.resolved.insert(key.to_owned(), base.to_owned());
            } else {
                verdict.notes.push(format!(
                    "'{key}' is gone from the comparison with {base}, but the candidate does not show it passing or retired; it stays unresolved"
                ));
                verdict.carry(key, base);
            }
        }
    }
    verdict
}

#[derive(clap::Args, Debug)]
pub struct ReceiptArgs {
    #[command(subcommand)]
    pub action: ReceiptAction,
}

#[derive(clap::Subcommand, Debug)]
pub enum ReceiptAction {
    /// Strict signed comparison including populations, with a nonzero FAIL exit.
    SignedDiff {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        /// Also write the complete structured comparison as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Print NEW/FIXED failures of CANDIDATE against BASELINE.
    Diff {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        /// Optional base source tree for verifying `.github/retired-tests/`.
        #[arg(long)]
        base_tree: Option<PathBuf>,
        /// Optional candidate source tree for loading `.github/retired-tests/`.
        #[arg(long)]
        candidate_tree: Option<PathBuf>,
        /// Exit non-zero when NEW is non-empty.
        #[arg(long)]
        fail_on_new: bool,
    },
    /// Select the nearest receipted first-parent ancestor from push event.before
    /// (`--before-sha`) or from a trusted `main` ref (`--main-ref`) for PR and
    /// merge-group runs (#1303). Emits a notice and job summary; writes
    /// `sha`/`reuse` (plus `selector_sha`/`before_sha` for `--main-ref`) to
    /// `GITHUB_OUTPUT`.
    SelectBaseline {
        #[arg(long, value_enum)]
        lane: Lane,
        #[arg(
            long,
            required_unless_present = "main_ref",
            conflicts_with = "main_ref"
        )]
        before_sha: Option<String>,
        #[arg(
            long,
            required_unless_present = "before_sha",
            conflicts_with = "before_sha"
        )]
        main_ref: Option<String>,
        #[arg(long)]
        candidate_sha: String,
        #[arg(long, default_value = ".")]
        history_dir: PathBuf,
        /// One shared upper bound for all pending ancestor receipts.
        #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(0..=90))]
        wait_minutes: u64,
        #[arg(long, default_value_t = 60)]
        poll_seconds: u64,
        /// Offer only judged bases (#2818): a receipt counts only with the
        /// gate record, from its run, that judged it. Unjudged receipts are
        /// covered as a range, like commits with no receipt.
        #[arg(long)]
        require_gate_record: bool,
        /// Write a `bootstrap` gate record to `<dir>/gate-record.json` when a
        /// trusted main push hits `BaselineWalkLimit` or `NoBaseline` (#4257).
        /// The selector still exits non-zero.
        #[arg(
            long,
            requires_all = ["before_sha", "candidate_dir", "run_attempt"],
            conflicts_with = "main_ref"
        )]
        bootstrap_record_dir: Option<PathBuf>,
        /// Directory with `receipt-<lane>-<sha>-<attempt>` candidate artifacts
        /// (required with `--bootstrap-record-dir`).
        #[arg(long, requires = "bootstrap_record_dir")]
        candidate_dir: Option<PathBuf>,
        /// The gate's own run attempt (required with `--bootstrap-record-dir`).
        #[arg(long, requires = "bootstrap_record_dir")]
        run_attempt: Option<u32>,
    },
    /// Fetch the selected BASE-SHA receipt, compare CANDIDATE and fail on NEW.
    /// The workflow runs this command from that baseline's clean checkout.
    Gate {
        #[arg(long, value_enum)]
        lane: Lane,
        #[arg(
            long,
            required_unless_present = "main_ref",
            conflicts_with = "main_ref"
        )]
        base_sha: Option<String>,
        /// Select the nearest receipted first-parent main ancestor of the candidate.
        #[arg(long)]
        main_ref: Option<String>,
        /// Directory with one `receipt-<lane>-<sha>-<attempt>` artifact
        /// directory per downloaded candidate attempt.
        #[arg(long)]
        candidate_dir: PathBuf,
        #[arg(long)]
        candidate_sha: String,
        /// The gate's own run attempt; the newest receipt attempt <= it wins.
        #[arg(long)]
        run_attempt: u32,
        #[arg(long, default_value = "target/ci-receipts/baseline")]
        download_dir: PathBuf,
        /// Upper bound on waiting for an in-progress base run's receipt.
        #[arg(long, default_value_t = 90)]
        wait_minutes: u64,
        #[arg(long, default_value_t = 60)]
        poll_seconds: u64,
        /// Optional base source tree override (otherwise unpacked from the selected ancestor SHA).
        #[arg(long)]
        base_tree: Option<PathBuf>,
        /// Optional candidate source tree override (otherwise unpacked from `--candidate-sha`).
        #[arg(long)]
        candidate_tree: Option<PathBuf>,
        /// Carry the base gate's unresolved failures (#2818) and write this
        /// gate's record to `<dir>/gate-record.json`, even when it fails.
        /// The workflow uploads it as `gate-<lane>-<sha>-<attempt>`.
        #[arg(long)]
        carry_record_dir: Option<PathBuf>,
        /// Use this file as the base's gate record instead of downloading it.
        #[arg(long, requires = "carry_record_dir")]
        prior_record: Option<PathBuf>,
        /// Upper bound on waiting for the base run's gate to upload its record.
        #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(0..=90))]
        record_wait_minutes: u64,
    },
}

pub fn run(args: ReceiptArgs) -> Result<(), ReceiptError> {
    match args.action {
        ReceiptAction::SignedDiff {
            base,
            candidate,
            json,
        } => {
            if let Some(path) = &json {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(ReceiptError::Io {
                            path: path.clone(),
                            source,
                        });
                    }
                }
            }
            let result = crate::signed_receipt::compare(&load(&base)?, &load(&candidate)?)?;
            println!("{}", result.markdown());
            if let Some(path) = json {
                let bytes =
                    serde_json::to_vec_pretty(&result).map_err(|source| ReceiptError::Parse {
                        path: path.clone(),
                        source,
                    })?;
                std::fs::write(&path, bytes).map_err(|source| ReceiptError::Io { path, source })?;
            }
            // Advisory-only NEW entries print "PASS (advisory NEW only)" and pass.
            if result.blocks() {
                return Err(ReceiptError::New {
                    count: result.blocking.len(),
                    base: result.base,
                });
            }
            Ok(())
        }
        ReceiptAction::Diff {
            baseline,
            candidate,
            base_tree,
            candidate_tree,
            fail_on_new,
        } => {
            let base = load(&baseline)?;
            let cand = load(&candidate)?;
            let result = if base_tree.is_some() || candidate_tree.is_some() {
                let base_dir = base_tree.as_deref().unwrap_or_else(|| Path::new("."));
                let cand_dir = candidate_tree.as_deref().unwrap_or_else(|| Path::new("."));
                diff_trees(&base, &cand, base_dir, cand_dir)?
            } else {
                diff(&base, &cand)?
            };
            print_diff(&base.head, &result);
            if fail_on_new && !result.new.is_empty() {
                return Err(ReceiptError::New {
                    count: result.new.len(),
                    base: base.head,
                });
            }
            Ok(())
        }
        ReceiptAction::SelectBaseline {
            lane,
            before_sha,
            main_ref,
            candidate_sha,
            history_dir,
            wait_minutes,
            poll_seconds,
            require_gate_record,
            bootstrap_record_dir,
            candidate_dir,
            run_attempt,
        } => {
            let wait = ReceiptWait::new(
                Duration::from_secs(wait_minutes * 60),
                Duration::from_secs(poll_seconds),
            );
            let records =
                tempfile::tempdir().map_err(|source| source_io(Path::new("."), source))?;
            let mut lookup = |lane: Lane, sha: &str| {
                if require_gate_record {
                    Ok(query_judged(lane, sha, records.path())?.baseline())
                } else {
                    query_baseline(lane, sha)
                }
            };
            let outcome = match (before_sha, main_ref) {
                (Some(before_sha), None) => select_baseline_with_gap(
                    &history_dir,
                    lane,
                    &before_sha,
                    &MainCommit::trusted_push_before(&before_sha),
                    &candidate_sha,
                    &mut lookup,
                    wait,
                )
                .map(|selected| (None, before_sha, selected)),
                (None, Some(main_ref)) => {
                    resolve_main_ancestor(&history_dir, &main_ref, &candidate_sha)
                        .map_err(|error| (error, None))
                        .and_then(|ancestor| {
                            select_baseline_with_gap(
                                &history_dir,
                                lane,
                                ancestor.before_sha.as_str(),
                                &ancestor.before_sha,
                                &candidate_sha,
                                &mut lookup,
                                wait,
                            )
                            .map(|selected| {
                                let before = ancestor.before_sha.as_str().to_owned();
                                (Some(ancestor), before, selected)
                            })
                        })
                }
                _ => Err((
                    ReceiptError::InvalidPushHistory(
                        "specify exactly one of --before-sha or --main-ref".into(),
                    ),
                    None,
                )),
            };
            match outcome {
                Ok((ancestor, before_sha, selected)) => {
                    println!("::notice title=Receipt baseline::{}", selected.notice());
                    append_github_file("GITHUB_STEP_SUMMARY", &selected.markdown())?;
                    let outputs = if let Some(ancestor) = ancestor {
                        format!(
                            "selector_sha={}\nbefore_sha={}\nsha={}\nreuse={}",
                            ancestor.selector_sha,
                            ancestor.before_sha.as_str(),
                            selected.baseline_sha,
                            selected.baseline_sha == ancestor.selector_sha
                        )
                    } else {
                        format!(
                            "sha={}\nreuse={}",
                            selected.baseline_sha,
                            selected.baseline_sha == before_sha
                        )
                    };
                    append_github_file("GITHUB_OUTPUT", &outputs)?;
                    Ok(())
                }
                Err((error, gap)) => {
                    report_selection_error(&error)?;
                    if gap.is_some()
                        && let (Some(record_dir), Some(cand_dir), Some(attempt)) =
                            (bootstrap_record_dir, candidate_dir, run_attempt)
                    {
                        match write_bootstrap_record(
                            lane,
                            &candidate_sha,
                            &cand_dir,
                            attempt,
                            &record_dir,
                        ) {
                            Ok(record) => {
                                let msg = format!(
                                    "wrote bootstrap record for {} ({}) carrying {} unresolved failure key(s) keyed to {candidate_sha}",
                                    record.receipt,
                                    lane.name(),
                                    record.unresolved.len()
                                );
                                println!("::notice title=Bootstrap record::{msg}");
                                append_github_file(
                                    "GITHUB_STEP_SUMMARY",
                                    &format!("## Bootstrap record\n\n{msg}\n"),
                                )?;
                            }
                            Err(boot_err) => {
                                println!("::error title=Bootstrap record refused::{boot_err}");
                                append_github_file(
                                    "GITHUB_STEP_SUMMARY",
                                    &format!("## Bootstrap record refused\n\n{boot_err}\n"),
                                )?;
                            }
                        }
                    }
                    Err(error)
                }
            }
        }
        ReceiptAction::Gate {
            lane,
            base_sha,
            main_ref,
            candidate_dir,
            candidate_sha,
            run_attempt,
            download_dir,
            wait_minutes,
            poll_seconds,
            base_tree,
            candidate_tree,
            carry_record_dir,
            prior_record,
            record_wait_minutes,
        } => {
            validate_sha(&candidate_sha)?;
            let (candidate_path, candidate_name) =
                candidate_receipt_with_name(&candidate_dir, lane, &candidate_sha, run_attempt)?;
            let candidate = load(&candidate_path)?;
            let base_sha = match (base_sha, main_ref) {
                (Some(base_sha), None) => base_sha,
                (None, Some(main_ref)) => {
                    let root = Path::new(".");
                    let ancestor = resolve_main_ancestor(root, &main_ref, &candidate_sha)?;
                    let selected = select_baseline_waiting(
                        root,
                        lane,
                        ancestor.before_sha.as_str(),
                        &ancestor.before_sha,
                        &candidate_sha,
                        |lane: Lane, sha: &str| {
                            // A carrying gate compares only against a judged base.
                            if carry_record_dir.is_some() {
                                Ok(query_judged(lane, sha, &download_dir.join("judged"))?
                                    .baseline())
                            } else {
                                query_baseline(lane, sha)
                            }
                        },
                        ReceiptWait::new(
                            Duration::from_secs(wait_minutes * 60),
                            Duration::from_secs(poll_seconds.max(1)),
                        ),
                    )?;
                    println!("::notice title=Receipt baseline::{}", selected.notice());
                    append_github_file("GITHUB_STEP_SUMMARY", &selected.markdown())?;
                    selected.baseline_sha
                }
                _ => {
                    return Err(ReceiptError::InvalidPushHistory(
                        "specify exactly one of --base-sha or --main-ref".into(),
                    ));
                }
            };
            // The base must be judged (#2818): its own gate's record, and the
            // receipt that record names, from the same run (#3234). The
            // selector offers only judged bases (`--require-gate-record`), so
            // a miss here fails closed and this gate leaves no record; the
            // next push then walks past it. The receipt compared is the one
            // the record judged, never a newer one another run published.
            let judged = match (&carry_record_dir, &prior_record) {
                (Some(_), None) => {
                    let judged_dir = download_dir.join("judged");
                    let mut last = Judged::Missing;
                    ReceiptWait::new(
                        Duration::from_secs(record_wait_minutes * 60),
                        Duration::from_secs(poll_seconds.max(1)),
                    )
                    .resolve(lane, &base_sha, &mut |lane, sha| {
                        last = query_judged(lane, sha, &judged_dir)?;
                        Ok(last.baseline())
                    })
                    .or_else(|error| match error {
                        ReceiptError::NoBaseline(_) => Ok(Baseline::Pending),
                        other => Err(other),
                    })?;
                    match last {
                        Judged::Found {
                            run,
                            receipt,
                            record,
                        } => Some((run, receipt, record)),
                        Judged::Pending | Judged::Missing => {
                            return Err(ReceiptError::Carried(format!(
                                "base {base_sha} has no {} gate record judging a receipt of its own run, so it is not a baseline. The selector must pass `--require-gate-record`",
                                lane.name()
                            )));
                        }
                    }
                }
                _ => None,
            };
            let baseline = match &judged {
                Some((run, receipt, _)) => {
                    download_receipt(*run, receipt.clone(), &base_sha, &download_dir)
                }
                None => download_baseline(
                    lane,
                    &base_sha,
                    &download_dir,
                    Duration::from_secs(wait_minutes * 60),
                    Duration::from_secs(poll_seconds.max(1)),
                ),
            };
            if let Err(error @ ReceiptError::NoBaseline(_)) = &baseline {
                let label = format!("{} receipt gate: No baseline", lane.name().to_uppercase());
                println!("::error title={label}::{error}");
                if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
                    use std::io::Write;
                    let path = PathBuf::from(path);
                    let mut summary = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .map_err(|source| ReceiptError::Io {
                            path: path.clone(),
                            source,
                        })?;
                    writeln!(summary, "## {label}\n\n{error}\n")
                        .map_err(|source| ReceiptError::Io { path, source })?;
                }
            }
            let (path, selected_ancestor, base_receipt) = baseline?;
            let base = load(&path)?;
            if base.head != selected_ancestor {
                return Err(ReceiptError::Baseline(format!(
                    "baseline receipt records head {} but was published for ancestor {selected_ancestor}",
                    base.head
                )));
            }
            println!(
                "selected baseline ancestor {selected_ancestor} (overall {}, {} recorded failure keys); comparing landed commit against its published receipt",
                base.overall,
                failure_keys(&base).len()
            );
            let result = if base_tree.is_some() || candidate_tree.is_some() {
                let base_dir = base_tree.as_deref().unwrap_or_else(|| Path::new("."));
                let cand_dir = candidate_tree.as_deref().unwrap_or_else(|| Path::new("."));
                diff_trees(&base, &candidate, base_dir, cand_dir)?
            } else {
                diff_for_gate_commits(&base, &candidate, &selected_ancestor, &candidate_sha)?
            };
            print_diff(&selected_ancestor, &result);
            let Some(record_dir) = carry_record_dir else {
                return if result.new.is_empty() {
                    Ok(())
                } else {
                    Err(ReceiptError::New {
                        count: result.new.len(),
                        base: selected_ancestor,
                    })
                };
            };
            let prior = match (prior_record, judged) {
                (Some(path), _) => load_gate_record(&path)?,
                (None, Some((_, _, record))) => record,
                (None, None) => {
                    return Err(ReceiptError::Carried(format!(
                        "base {selected_ancestor} has no {} gate record judging its receipt {base_receipt}",
                        lane.name()
                    )));
                }
            };
            if prior.lane != lane
                || prior.candidate != selected_ancestor
                || prior.receipt != base_receipt
            {
                return Err(ReceiptError::Carried(format!(
                    "gate record for {} {} judged {}, not {} {selected_ancestor} receipt {base_receipt}",
                    prior.lane.name(),
                    prior.candidate,
                    prior.receipt,
                    lane.name()
                )));
            }
            let accepted = load_accepted_failures(&candidate_sha, candidate_tree.as_deref())?;
            let verdict = carry_unresolved(
                &result,
                &selected_ancestor,
                &candidate,
                &prior,
                &accepted,
                |carried_base| {
                    let (path, _, _) = download_baseline(
                        lane,
                        carried_base,
                        &download_dir.join(carried_base),
                        Duration::ZERO,
                        Duration::from_secs(1),
                    )?;
                    let carried = load(&path)?;
                    if carried.head != carried_base {
                        return Err(ReceiptError::Baseline(format!(
                            "carried base receipt records head {} but was published for {carried_base}",
                            carried.head
                        )));
                    }
                    match &candidate_tree {
                        Some(cand_dir) => {
                            ensure_git_commit(carried_base)?;
                            let carried_tree = archive_git_tree(carried_base)?;
                            diff_trees(&carried, &candidate, carried_tree.path(), cand_dir)
                        }
                        None => diff_for_gate_commits(
                            &carried,
                            &candidate,
                            carried_base,
                            &candidate_sha,
                        ),
                    }
                },
            );
            report_carried(lane, &verdict);
            std::fs::create_dir_all(&record_dir)
                .map_err(|source| source_io(&record_dir, source))?;
            let record_path = record_dir.join(GATE_RECORD_FILE);
            let bytes =
                serde_json::to_vec_pretty(&verdict.record(lane, &candidate_sha, &candidate_name))
                    .map_err(|source| ReceiptError::Parse {
                    path: record_path.clone(),
                    source,
                })?;
            std::fs::write(&record_path, bytes)
                .map_err(|source| source_io(&record_path, source))?;
            if verdict.blocks() {
                Err(ReceiptError::Carried(format!(
                    "{} fresh and {} carried failure(s) remain unresolved",
                    verdict.fresh.len(),
                    verdict.carried.len()
                )))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod include_inventory_tests {
    use super::*;

    #[test]
    fn kernel_inventory_resolves_literal_includes() -> Result<(), ReceiptError> {
        let kernel = Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-kernel");
        let bin = "carrick_kernel";
        // A test the dispatch module reaches only through its
        // `include!("tests.rs")`, so the receipt gate can resolve it.
        let test = "dispatch::overlay_dispatch_tests::mutation_classifier_exactly_matches_the_typed_handler_tables";

        // The retirement scan refuses unresolved source paths even when the
        // inventory can still list attributed tests alongside opaque macros.
        assert!(tree_has_test(&kernel, bin, test)?);
        let inventory = tree_test_inventory(&kernel)?;
        let included =
            "kernel::scheduler::tests::serial_host::exit_drain_abandons_object_wait_exactly_once";
        for test in [test, included] {
            assert!(
                inventory
                    .iter()
                    .any(|krate| krate.tests.contains_key(&(bin.into(), test.into()))),
                "missing {bin}::{test}"
            );
        }
        // The real crate defines item macros. Its inventory can flag their
        // expansions as unknown even though the include source scan succeeds.
        assert!(inventory.iter().all(|krate| {
            krate
                .unresolved
                .as_ref()
                .is_none_or(|reason| reason.contains("generator"))
        }));
        Ok(())
    }
}

#[cfg(test)]
mod receipt_lane_tests {
    use super::*;

    fn tree_with_lane(lane: &str) -> tempfile::TempDir {
        let tree = tempfile::tempdir().unwrap();
        let krate = tree.path().join("crates/fixture");
        std::fs::create_dir_all(krate.join("tests")).unwrap();
        std::fs::write(
            krate.join("Cargo.toml"),
            format!(
                "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\n\n\
                 [package.metadata.carrick.test-lanes]\nlaned = \"{lane}\"\n"
            ),
        )
        .unwrap();
        std::fs::write(krate.join("tests/laned.rs"), "#[test]\nfn t() {}\n").unwrap();
        tree
    }

    fn el1_native() -> AcceptReceipt {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1, "timestamp": "t", "head": "a".repeat(40),
            "clean_tree": true, "phase": "host", "profile": "el1-native",
            "overall": "PASS", "steps": [], "failures": []
        }))
        .unwrap()
    }

    /// Every lane this build registers is decided by the retirement lane
    /// match; a registered lane missing from it would fail closed as unknown.
    /// A lane added to `LANES` must be given an arm (#3664).
    #[test]
    fn every_registered_lane_has_a_receipt_lane_arm() {
        for lane in crate::test_lanes::LANES {
            let tree = tree_with_lane(lane.name);
            let receipt = el1_native();
            assert!(
                binary_runs_in_receipt_lane(tree.path(), "laned", &receipt).is_ok(),
                "lane `{}` has no arm in binary_runs_in_receipt_lane",
                lane.name
            );
            let graded = is_receipt_graded_lane(lane.name);
            let expected_graded = !matches!(lane.name, "manual" | "soft-x86" | "soft-a64");
            assert_eq!(
                graded, expected_graded,
                "is_receipt_graded_lane disagrees with binary_runs_in_receipt_lane for `{}`",
                lane.name
            );
        }
    }

    /// A lane only the candidate registers runs in no receipt this build
    /// grades, exactly like `manual` (#3664).
    #[test]
    fn a_candidate_defined_lane_runs_in_no_receipt_this_build_grades() {
        let foreign = "soft-x86-fixture";
        assert!(crate::test_lanes::lane_of(foreign).is_none());
        let tree = tree_with_lane(foreign);
        for (phase, profile) in [
            ("host", "el1-native"),
            ("host", "kvm"),
            ("host", "linux-portable"),
            ("signed", "full"),
        ] {
            let mut receipt = el1_native();
            receipt.phase = phase.into();
            receipt.profile = profile.into();
            assert!(!binary_runs_in_receipt_lane(tree.path(), "laned", &receipt).unwrap());
        }
    }
}

#[cfg(test)]
mod bootstrap_tests {
    use super::*;

    fn failing_receipt(sha: &str) -> AcceptReceipt {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "timestamp": "t",
            "head": sha,
            "clean_tree": true,
            "phase": "host",
            "profile": "kvm",
            "overall": "FAIL",
            "steps": [{
                "name": "kvm-tests",
                "command": "just test-kvm",
                "exit_code": 1,
                "log_path": "kvm.log",
                "duration_s": 1.0,
                "passed": false,
                "started_tests": ["cpl0_fork_e2e::flips"],
                "failed_tests": ["cpl0_fork_e2e::flips"],
                "finished_binaries": ["cpl0_fork_e2e"],
                "unitemized_failures": ["SIGSEGV"],
                "not_run_tests": []
            }],
            "cleanup_counts": [{
                "step": "kvm-tests",
                "run_id": "r1",
                "remaining_count": 1
            }],
            "failures": ["step failed"]
        }))
        .unwrap()
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn history(n: usize) -> (tempfile::TempDir, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q", "-b", "main"]);
        git(dir.path(), &["config", "user.email", "t@example.invalid"]);
        git(dir.path(), &["config", "user.name", "Test"]);
        let mut commits = Vec::with_capacity(n);
        for i in 0..n {
            git(
                dir.path(),
                &["commit", "--allow-empty", "-q", "-m", &format!("c{i}")],
            );
            commits.push(git(dir.path(), &["rev-parse", "HEAD"]));
        }
        (dir, commits)
    }

    #[test]
    fn carried_keys_still_present_in_candidate_never_resolve_against_their_own_base() {
        let base_sha = "b".repeat(40);
        let cand_sha = "c".repeat(40);
        let base = failing_receipt(&base_sha);
        let candidate = failing_receipt(&cand_sha);
        let fresh = diff(&base, &candidate).unwrap();
        assert!(fresh.new.is_empty(), "same failure keys in both receipts");
        let keys = failure_keys(&base);
        let prior = GateRecord {
            lane: Lane::Kvm,
            candidate: base_sha.clone(),
            receipt: artifact_name(Lane::Kvm, &base_sha, 1),
            origin: RecordOrigin::Gate,
            unresolved: keys.iter().map(|k| (k.clone(), base_sha.clone())).collect(),
        };
        let verdict = carry_unresolved(&fresh, &base_sha, &candidate, &prior, &[], |_| {
            panic!("base == base_sha reuses fresh diff")
        });
        assert!(
            verdict.resolved.is_empty(),
            "keys still failing in candidate resolved: {:?}",
            verdict.resolved
        );
        assert_eq!(verdict.carried.len(), keys.len(), "{verdict:?}");
        assert!(verdict.blocks());
        for key in &keys {
            assert!(
                !positively_resolved(key, &candidate, &[]),
                "positively_resolved accepted still-failing key {key}"
            );
        }
        let mut mixed = candidate.clone();
        mixed.steps[0].unfinished_binaries = vec!["cpl0_fork_e2e".into()];
        assert!(
            !positively_resolved("unfinished:cpl0_fork_e2e", &mixed, &[]),
            "positively_resolved accepted a binary still listed as unfinished"
        );
    }

    #[test]
    fn selection_gap_errors_state_gap_length_and_population_caveat() {
        let (dir, commits) = history(53);
        let walk_err = select_baseline(
            dir.path(),
            Lane::Kvm,
            &commits[51],
            &MainCommit::trusted_push_before(&commits[51]),
            &commits[52],
            |_, _| Ok(Baseline::Missing),
        )
        .unwrap_err();
        let walk_msg = walk_err.to_string();
        assert!(
            walk_msg.contains("population changes inside the gap cannot be checked")
                && walk_msg.contains("50"),
            "{walk_msg}"
        );

        let (short, short_commits) = history(4);
        let no_base_err = select_baseline(
            short.path(),
            Lane::Kvm,
            &short_commits[2],
            &MainCommit::trusted_push_before(&short_commits[2]),
            &short_commits[3],
            |_, _| Ok(Baseline::Missing),
        )
        .unwrap_err();
        let no_base_msg = no_base_err.to_string();
        assert!(
            no_base_msg.contains("population changes inside the gap cannot be checked")
                && no_base_msg.contains("3"),
            "{no_base_msg}"
        );
    }

    fn passing_receipt(sha: &str) -> AcceptReceipt {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "timestamp": "t",
            "head": sha,
            "clean_tree": true,
            "phase": "host",
            "profile": "kvm",
            "overall": "PASS",
            "steps": [{
                "name": "kvm-tests",
                "command": "just test-kvm",
                "exit_code": 0,
                "log_path": "kvm.log",
                "duration_s": 1.0,
                "passed": true,
                "started_tests": ["cpl0_fork_e2e::flips"],
                "failed_tests": [],
                "finished_binaries": ["cpl0_fork_e2e"],
                "unitemized_failures": [],
                "not_run_tests": []
            }],
            "cleanup_counts": [],
            "failures": []
        }))
        .unwrap()
    }

    fn trusted_run(sha: &str, id: u64, artifact: &str, expired: bool) -> (Value, Value) {
        (
            serde_json::json!({
                "id": id,
                "head_sha": sha,
                "head_branch": "main",
                "event": "push",
                "status": "in_progress",
                "path": KERNEL_RUNTIME_WORKFLOW,
                "repository": { "full_name": REPOSITORY },
                "head_repository": { "full_name": REPOSITORY },
            }),
            serde_json::json!({
                "artifacts": [{ "name": artifact, "expired": expired }]
            }),
        )
    }

    #[test]
    fn build_bootstrap_record_enforces_trust_clean_tree_head_and_keys() {
        let sha = "a".repeat(40);
        let receipt_name = artifact_name(Lane::Kvm, &sha, 1);
        let fail = failing_receipt(&sha);
        let run = trusted_run(&sha, 42, &receipt_name, false);

        // Clean failing trusted push -> all failure keys mapped to its own SHA.
        let rec = build_bootstrap_record(
            Lane::Kvm,
            &sha,
            &receipt_name,
            &fail,
            std::slice::from_ref(&run),
            Some(42),
        )
        .unwrap();
        assert_eq!(rec.origin, RecordOrigin::Bootstrap);
        let json = serde_json::to_string(&rec).unwrap();
        assert!(json.contains("\"origin\":\"bootstrap\""), "{json}");
        assert_eq!(serde_json::from_str::<GateRecord>(&json).unwrap(), rec);
        let expected_keys = failure_keys(&fail);
        assert!(!expected_keys.is_empty());
        assert_eq!(
            rec.unresolved,
            expected_keys
                .into_iter()
                .map(|k| (k, sha.clone()))
                .collect::<BTreeMap<_, _>>()
        );

        // Clean passing trusted push -> empty unresolved set.
        let pass = passing_receipt(&sha);
        let pass_rec = build_bootstrap_record(
            Lane::Kvm,
            &sha,
            &receipt_name,
            &pass,
            std::slice::from_ref(&run),
            None,
        )
        .unwrap();
        assert_eq!(pass_rec.origin, RecordOrigin::Bootstrap);
        assert!(pass_rec.unresolved.is_empty());

        // Dirty checkout refused.
        let mut dirty = fail.clone();
        dirty.clean_tree = false;
        assert!(
            build_bootstrap_record(
                Lane::Kvm,
                &sha,
                &receipt_name,
                &dirty,
                std::slice::from_ref(&run),
                Some(42)
            )
            .is_err()
        );

        // Wrong receipt head refused.
        let wrong_head = failing_receipt(&"b".repeat(40));
        assert!(
            build_bootstrap_record(
                Lane::Kvm,
                &sha,
                &receipt_name,
                &wrong_head,
                std::slice::from_ref(&run),
                Some(42)
            )
            .is_err()
        );

        // Untrusted PR run refused.
        let mut pr_run = run.clone();
        pr_run.0["event"] = "pull_request".into();
        assert!(
            build_bootstrap_record(Lane::Kvm, &sha, &receipt_name, &fail, &[pr_run], None).is_err()
        );

        // Wrong expected run id refused.
        assert!(
            build_bootstrap_record(
                Lane::Kvm,
                &sha,
                &receipt_name,
                &fail,
                std::slice::from_ref(&run),
                Some(99)
            )
            .is_err()
        );

        // Expired artifact refused.
        let expired = trusted_run(&sha, 42, &receipt_name, true);
        assert!(
            build_bootstrap_record(Lane::Kvm, &sha, &receipt_name, &fail, &[expired], Some(42))
                .is_err()
        );

        // Unrecognized failure with no failure keys refused (fail closed).
        let mut opaque_fail = pass;
        opaque_fail.overall = "FAIL".into();
        assert!(
            build_bootstrap_record(
                Lane::Kvm,
                &sha,
                &receipt_name,
                &opaque_fail,
                std::slice::from_ref(&run),
                Some(42)
            )
            .is_err()
        );
    }

    #[test]
    fn bootstrap_record_is_selectable_and_carries_across_hops_until_fixed() {
        let b_sha = "b".repeat(40);
        let c_sha = "c".repeat(40);
        let d_sha = "d".repeat(40);
        let e_sha = "e".repeat(40);
        let receipt_name = artifact_name(Lane::Kvm, &b_sha, 1);
        let rec_name = gate_record_name(Lane::Kvm, &b_sha, 1);
        let b_rec = failing_receipt(&b_sha);
        let run = (
            serde_json::json!({
                "id": 7,
                "head_sha": b_sha,
                "head_branch": "main",
                "event": "push",
                "status": "completed",
                "path": KERNEL_RUNTIME_WORKFLOW,
                "repository": { "full_name": REPOSITORY },
                "head_repository": { "full_name": REPOSITORY },
            }),
            serde_json::json!({
                "artifacts": [
                    { "name": receipt_name, "expired": false },
                    { "name": rec_name, "expired": false }
                ]
            }),
        );
        let bootstrap = build_bootstrap_record(
            Lane::Kvm,
            &b_sha,
            &receipt_name,
            &b_rec,
            std::slice::from_ref(&run),
            Some(7),
        )
        .unwrap();
        let found =
            judged_decision(&[run], Lane::Kvm, &b_sha, |_, _| Ok(bootstrap.clone())).unwrap();
        assert_eq!(
            found,
            Judged::Found {
                run: 7,
                receipt: receipt_name.clone(),
                record: bootstrap.clone(),
            }
        );

        // Hop 1 (B -> C): C still fails identically -> everything stays carried against B.
        let c_rec = failing_receipt(&c_sha);
        let fresh_bc = diff(&b_rec, &c_rec).unwrap();
        let verdict_c = carry_unresolved(&fresh_bc, &b_sha, &c_rec, &bootstrap, &[], |_| {
            panic!("base == base_sha reuses fresh diff")
        });
        assert!(verdict_c.resolved.is_empty(), "{verdict_c:?}");
        assert_eq!(verdict_c.carried, bootstrap.unresolved);
        assert!(verdict_c.blocks());
        let record_c = verdict_c.record(Lane::Kvm, &c_sha, &artifact_name(Lane::Kvm, &c_sha, 1));
        assert_eq!(record_c.origin, RecordOrigin::Gate);

        // Hop 2 (C -> D): D still fails identically, re-checked via rediff(B) -> still carried.
        let d_rec = failing_receipt(&d_sha);
        let fresh_cd = diff(&c_rec, &d_rec).unwrap();
        let verdict_d = carry_unresolved(&fresh_cd, &c_sha, &d_rec, &record_c, &[], |base| {
            assert_eq!(base, b_sha);
            diff(&b_rec, &d_rec)
        });
        assert!(verdict_d.resolved.is_empty(), "{verdict_d:?}");
        assert_eq!(verdict_d.carried, bootstrap.unresolved);
        assert!(verdict_d.blocks());
        let record_d = verdict_d.record(Lane::Kvm, &d_sha, &artifact_name(Lane::Kvm, &d_sha, 1));

        // Hop 3 (D -> E): E runs and passes the test cleanly with no leak/unitemized failure.
        let e_rec = passing_receipt(&e_sha);
        let fresh_de = diff(&d_rec, &e_rec).unwrap();
        let verdict_e = carry_unresolved(&fresh_de, &d_sha, &e_rec, &record_d, &[], |base| {
            assert_eq!(base, b_sha);
            diff(&b_rec, &e_rec)
        });
        assert_eq!(verdict_e.resolved, bootstrap.unresolved);
        assert!(!verdict_e.blocks());
    }

    #[test]
    fn pending_wait_timeout_does_not_report_a_bootstrap_gap() {
        let (dir, commits) = history(4);
        let err = select_baseline_with_gap(
            dir.path(),
            Lane::Kvm,
            &commits[2],
            &MainCommit::trusted_push_before(&commits[2]),
            &commits[3],
            |_, _| Ok(Baseline::Pending),
            ReceiptWait::new(Duration::ZERO, Duration::from_secs(1)),
        )
        .unwrap_err();
        assert!(matches!(err.0, ReceiptError::NoBaseline(_)), "{:?}", err.0);
        assert!(
            err.1.is_none(),
            "pending timeout must not trigger bootstrap"
        );
    }
}
