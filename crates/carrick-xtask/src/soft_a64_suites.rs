//! Language-suite CI helper (#3568, #3691, #3991).
//!
//! Keeps `.github/workflows/soft-a64-suites.yml` thin by owning:
//! - `plan`: validating `backend` (`kvm-x86`/`soft-x86`/`soft-a64`), `suite`
//!   (`go`/`cpython`/`node`), optional `rows` filter, and shard count against
//!   `scripts/conformance/suites.toml`, and emitting GitHub Actions outputs.
//! - `plan-matrix`: computing target and flat shard matrices for either a single
//!   `workflow_dispatch` target or the full nightly 9-population matrix
//!   (`{kvm-x86, soft-x86, soft-a64} × {go, cpython, node}`).
//! - `write-rootfs-map`: binding a pre-exported OCI rootfs directory + metadata
//!   JSON to its digest-pinned image reference for `--lane soft-a64
//!   --soft-rootfs-map`.
//! - `render-table`: rendering the #3535-format summary and per-row tables
//!   (`row-table.md`, `row-table.tsv`, `summary.json`) from a
//!   `carrick-conformance` JSONL report.
//! - `summarize`: aggregating one or more `language-suites-*-results` artifacts
//!   into the #3948 population table (rows, pass, fail, timeout, median/worst
//!   guest/Docker ratio, and rows at or under 2x).
//! - `publish-comment`: creating or editing in place the marker-bound summary
//!   comment on a GitHub issue.

use crate::command;
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Minimum default shard counts per full language suite (director, 2026-12-03:
/// org has ~60 concurrent hosted jobs, so 8-12 shards per large suite cuts wall
/// time cleanly without hitting concurrency limits). `build_plan` raises the
/// shard count above these floors whenever scaled oracle durations exceed
/// [`SHARD_TARGET_DURATION_S`].
pub const DEFAULT_GO_SHARDS: usize = 8;
pub const DEFAULT_CPYTHON_SHARDS: usize = 12;
pub const DEFAULT_NODE_SHARDS: usize = 1;

/// Per-shard GitHub Actions job limit (seconds), matching `timeout-minutes: 180`
/// in `.github/workflows/soft-a64-suites.yml`.
pub const SHARD_JOB_LIMIT_S: u64 = 180 * 60;

/// Target maximum expected shard duration (seconds) when planning shard count:
/// two-thirds of the 180-minute job limit, leaving 60 minutes of headroom for
/// runner setup, rootfs unpack, and runtime variance (#3602).
pub const SHARD_TARGET_DURATION_S: u64 = 120 * 60;

/// Per-shard fixed job setup overhead (seconds): checkout, prep artifact
/// download, and rootfs unpack, calibrated from run `47301409812` (observed
/// 24–42 s across all 12 CPython shards; median 30 s) (#3602).
pub const SHARD_SETUP_S: u64 = 30;

/// Per-row fixed soft-a64 startup overhead (seconds), fitted via OLS on the
/// 222 non-hung CPython rows of run `47301409812` (`carrick_s = 228.35 +
/// 0.45 * oracle_s`; all non-hung rows crashed during startup/early execution
/// at 175–324 s, so per-row startup dominated shard wall time) (#3602).
pub const ROW_SETUP_S: u64 = 228;

/// Soft AArch64 per-oracle-second slope fitted from the 222 non-hung rows of
/// run `47301409812` (OLS slope `0.45`, rounded up to integer `1`). With
/// `SHARD_SETUP_S = 30` and `ROW_SETUP_S = 228`, the 12-shard CPython plan
/// predicts `10,827 s` vs observed `10,814 s` max job wall time (+0.1%) and
/// `9,666 s` max completed shard (+12.0%) — within 20% of observed. Re-fit
/// once soft-a64 rows complete past startup (#3602).
pub const SOFT_A64_DURATION_SCALE: u64 = 1;

/// Per-row fixed setup overhead (seconds) for hardware-virtualized shards.
pub const HARDWARE_ROW_SETUP_S: u64 = 2;

/// Per-oracle-second slope for hardware-virtualized shards (2x headroom).
pub const HARDWARE_DURATION_SCALE: u64 = 2;

/// Upper bound on automatic shard fan-out to stay within hosted runner limits.
pub const MAX_AUTO_SHARDS: usize = 24;

/// Fallback oracle elapsed duration (ms) for rows absent from the timings file,
/// matching `carrick-conformance/src/shard.rs::UNKNOWN_TIMING_MS`.
const UNKNOWN_TIMING_MS: u64 = 1_000;

/// Completed-row ratio threshold flagged as pathological (AGENTS.md / #3535).
pub const PATHOLOGICAL_RATIO_THRESHOLD: f64 = 5.0;

/// Completed-row ratio target bar (AGENTS.md / #3948: `<= 2x` native Docker).
pub const TARGET_RATIO_THRESHOLD: f64 = 2.0;

/// GitHub Actions hard ceiling on matrix jobs per job definition.
pub const GITHUB_ACTIONS_MAX_MATRIX_JOBS: usize = 256;

/// Hidden HTML comment marker identifying the standing nightly summary comment
/// edited in place on #3948 (#3991).
pub const NIGHTLY_SUMMARY_MARKER: &str = "<!-- carrick-nightly-language-suites -->";

/// Default tracking issue updated by the nightly language-suite summary (#3991).
pub const DEFAULT_NIGHTLY_SUMMARY_ISSUE: u64 = 3948;

/// Default GitHub login that owns the standing nightly summary comment (#3991).
pub const DEFAULT_NIGHTLY_COMMENT_AUTHOR: &str = "github-actions[bot]";

#[derive(Error, Debug)]
pub enum SoftA64SuitesError {
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse manifest {}: {source}", path.display())]
    Manifest {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to parse JSON at {}: {source}", path.display())]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("external command failed: {0}")]
    Command(#[from] command::CommandError),
    #[error("{0}")]
    Invalid(String),
    #[error("language suite has {count} hung/timed-out row(s): {rows}")]
    HungRows { count: usize, rows: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize)]
pub enum SuiteBackend {
    #[value(name = "kvm-x86")]
    #[serde(rename = "kvm-x86")]
    KvmX86,
    #[value(name = "soft-x86")]
    #[serde(rename = "soft-x86")]
    SoftX86,
    #[value(name = "soft-a64")]
    #[serde(rename = "soft-a64")]
    SoftA64,
}

impl SuiteBackend {
    pub const ALL: [Self; 3] = [Self::KvmX86, Self::SoftX86, Self::SoftA64];

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw {
            "kvm-x86" => Some(Self::KvmX86),
            "soft-x86" => Some(Self::SoftX86),
            "soft-a64" => Some(Self::SoftA64),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::KvmX86 => "kvm-x86",
            Self::SoftX86 => "soft-x86",
            Self::SoftA64 => "soft-a64",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::KvmX86 => "x86 KVM",
            Self::SoftX86 => "soft x86",
            Self::SoftA64 => "soft AArch64",
        }
    }

    /// Short backend label used in the #3948/#3991 population summary table
    /// (e.g. `Go, KVM x86`, `Go, soft x86`, `Go, soft AArch64`).
    pub fn population_label(self) -> &'static str {
        match self {
            Self::KvmX86 => "KVM x86",
            Self::SoftX86 => "soft x86",
            Self::SoftA64 => "soft AArch64",
        }
    }

    pub fn github_runner(self) -> &'static str {
        match self {
            Self::KvmX86 | Self::SoftX86 => "ubuntu-24.04",
            Self::SoftA64 => "ubuntu-24.04-arm",
        }
    }

    pub fn conformance_lane(self) -> &'static str {
        match self {
            Self::KvmX86 => "kvm-local",
            Self::SoftX86 => "soft-x86",
            Self::SoftA64 => "soft-a64",
        }
    }

    pub fn docker_platform(self) -> &'static str {
        match self {
            Self::KvmX86 | Self::SoftX86 => "linux/amd64",
            Self::SoftA64 => "linux/arm64",
        }
    }

    pub fn default_timeout_scale(self) -> &'static str {
        match self {
            Self::KvmX86 => "1.0",
            Self::SoftX86 | Self::SoftA64 => "2.0",
        }
    }

    pub fn row_setup_s(self) -> u64 {
        match self {
            Self::KvmX86 => HARDWARE_ROW_SETUP_S,
            Self::SoftX86 | Self::SoftA64 => ROW_SETUP_S,
        }
    }

    pub fn duration_scale(self) -> u64 {
        match self {
            Self::KvmX86 => HARDWARE_DURATION_SCALE,
            Self::SoftX86 | Self::SoftA64 => SOFT_A64_DURATION_SCALE,
        }
    }

    /// Pinned `python:3.12.13` base manifest digest override for
    /// `docker/cpython-test` when a backend does not use the Dockerfile's
    /// default base image digest.
    pub fn cpython_base_digest(self) -> Option<&'static str> {
        match self {
            Self::KvmX86 | Self::SoftX86 => {
                Some("sha256:cfdcc988c45d6a933e0ec3fd9ce46e6f78174d3f082eea8f2f4d6f1f72f32b89")
            }
            Self::SoftA64 => None,
        }
    }

    pub fn extra_build_args(self, suite: LanguageSuite) -> String {
        match (self, suite) {
            (Self::KvmX86 | Self::SoftX86, LanguageSuite::Go) => {
                "--build-arg GOARCH=amd64".to_string()
            }
            (Self::SoftA64, LanguageSuite::Go) => String::new(),
            (_, LanguageSuite::Cpython) => match self.cpython_base_digest() {
                Some(digest) => format!("--build-arg CPYTHON_BASE_DIGEST={digest}"),
                None => String::new(),
            },
            (_, LanguageSuite::Node) => "--build-arg NODE_PREBUILT=1".to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageSuite {
    Go,
    Cpython,
    Node,
}

impl LanguageSuite {
    pub const ALL: [Self; 3] = [Self::Go, Self::Cpython, Self::Node];

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw {
            "go" => Some(Self::Go),
            "cpython" => Some(Self::Cpython),
            "node" => Some(Self::Node),
            _ => None,
        }
    }

    pub fn ecosystem(self) -> &'static str {
        match self {
            Self::Go => "go",
            Self::Cpython => "cpython",
            Self::Node => "node",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Go => "Go",
            Self::Cpython => "CPython",
            Self::Node => "Node",
        }
    }

    pub fn default_shards(self) -> usize {
        match self {
            Self::Go => DEFAULT_GO_SHARDS,
            Self::Cpython => DEFAULT_CPYTHON_SHARDS,
            Self::Node => DEFAULT_NODE_SHARDS,
        }
    }

    pub fn fixture_spec(self) -> FixtureSpec {
        match self {
            Self::Go => FixtureSpec {
                image_tag: "localhost:5005/carrick-go-conformance:1.24",
                registry_port: 5005,
                dockerfile_dir: "docker/go-conformance",
                extra_build_args: "",
            },
            Self::Cpython => FixtureSpec {
                image_tag: "localhost:5050/cpython-test:3.12.13",
                registry_port: 5050,
                dockerfile_dir: "docker/cpython-test",
                extra_build_args: "",
            },
            Self::Node => FixtureSpec {
                image_tag: "localhost:5005/carrick-nodejs-conformance:24.16.0-26.2.0",
                registry_port: 5005,
                dockerfile_dir: "docker/nodejs-conformance",
                extra_build_args: "--build-arg NODE_PREBUILT=1",
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureSpec {
    pub image_tag: &'static str,
    pub registry_port: u16,
    pub dockerfile_dir: &'static str,
    pub extra_build_args: &'static str,
}

#[derive(Args, Debug)]
pub struct SoftA64SuitesArgs {
    #[command(subcommand)]
    pub command: SoftA64SuitesCommand,
}

#[derive(Subcommand, Debug)]
pub enum SoftA64SuitesCommand {
    /// Validate suite + optional row filter and compute shard matrix outputs.
    Plan(PlanArgs),
    /// Compute target and flat shard matrices for single dispatch or nightly runs.
    PlanMatrix(PlanMatrixArgs),
    /// Bind an extracted OCI rootfs directory and metadata JSON to a pinned image ref.
    WriteRootfsMap(WriteRootfsMapArgs),
    /// Render the #3535-format summary and row table from a conformance JSONL report.
    RenderTable(RenderTableArgs),
    /// Aggregate language-suite result artifacts into the #3948 population summary table.
    Summarize(SummarizeArgs),
    /// Create or edit in place the marker-bound summary comment on a GitHub issue.
    PublishComment(PublishCommentArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatrixMode {
    Single,
    Nightly,
}

#[derive(Args, Debug)]
pub struct PlanMatrixArgs {
    /// `single` plans one `(backend, suite)` dispatch; `nightly` plans all 9 populations.
    #[arg(long, value_enum)]
    pub mode: MatrixMode,
    /// Target execution backend (required for `--mode single`).
    #[arg(long, value_enum)]
    pub backend: Option<SuiteBackend>,
    /// Target language suite (required for `--mode single`).
    #[arg(long, value_enum)]
    pub suite: Option<LanguageSuite>,
    /// Optional comma- or whitespace-separated row filter (`--mode single` only).
    #[arg(long, default_value = "")]
    pub rows: String,
    /// Optional shard count override (`--mode single` only).
    #[arg(long)]
    pub shards: Option<usize>,
    /// Path to `suites.toml` (relative to `--root` when not absolute).
    #[arg(long, default_value = "scripts/conformance/suites.toml")]
    pub manifest: PathBuf,
    /// Path to `oracle-cache.timings.jsonl` (relative to `--root` when not absolute).
    #[arg(long, default_value = "scripts/conformance/oracle-cache.timings.jsonl")]
    pub timings: PathBuf,
    /// Optional `$GITHUB_OUTPUT` file to append `targets` and `shards` JSON matrices to.
    #[arg(long)]
    pub github_output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct SummarizeArgs {
    /// Directory containing `language-suites-*-results` subdirectories, or a
    /// single result directory (repeatable).
    #[arg(long = "results-dir", required = true)]
    pub results_dirs: Vec<PathBuf>,
    /// Emit all 9 canonical `(suite × backend)` populations, flagging missing ones.
    #[arg(long, default_value_t = false)]
    pub all_populations: bool,
    /// Override commit SHA shown in the summary heading and metadata.
    #[arg(long)]
    pub head: Option<String>,
    /// Override UTC date (`YYYY-MM-DD`) shown in the summary heading.
    #[arg(long)]
    pub date: Option<String>,
    /// Optional workflow run URL linked below the table.
    #[arg(long)]
    pub run_url: Option<String>,
    /// Heading prefix rendered above the table.
    #[arg(
        long,
        default_value = "Nightly full-population language suites on main"
    )]
    pub title: String,
    /// Hidden HTML marker appended to the rendered Markdown for in-place edits.
    #[arg(long, default_value = NIGHTLY_SUMMARY_MARKER)]
    pub marker: String,
    /// Optional destination path for the rendered Markdown.
    #[arg(long)]
    pub out_md: Option<PathBuf>,
    /// Optional destination path for the machine-readable JSON report.
    #[arg(long)]
    pub out_json: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct PublishCommentArgs {
    /// Target GitHub repository (`owner/repo`).
    #[arg(long)]
    pub repo: String,
    /// Target GitHub issue number.
    #[arg(long, default_value_t = DEFAULT_NIGHTLY_SUMMARY_ISSUE)]
    pub issue: u64,
    /// Hidden HTML marker identifying the single comment to edit in place.
    #[arg(long, default_value = NIGHTLY_SUMMARY_MARKER)]
    pub marker: String,
    /// GitHub login whose comment is eligible for marker matching and in-place edits.
    #[arg(long, default_value = DEFAULT_NIGHTLY_COMMENT_AUTHOR)]
    pub author: String,
    /// Path to the Markdown comment body (must contain `--marker`).
    #[arg(long)]
    pub body_file: PathBuf,
    /// Inspect existing comments and print the planned create/update action without mutating GitHub.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
}

#[derive(Args, Debug)]
pub struct PlanArgs {
    /// Target execution backend (`kvm-x86`, `soft-x86`, or `soft-a64`).
    #[arg(long, value_enum, default_value_t = SuiteBackend::SoftA64)]
    pub backend: SuiteBackend,
    /// Target language suite.
    #[arg(long, value_enum)]
    pub suite: LanguageSuite,
    /// Optional comma- or whitespace-separated row filter (empty runs the full suite).
    #[arg(long, default_value = "")]
    pub rows: String,
    /// Optional shard count override (empty uses suite default, or 1 when `rows` is set).
    #[arg(long)]
    pub shards: Option<usize>,
    /// Path to `suites.toml` (relative to `--root` when not absolute).
    #[arg(long, default_value = "scripts/conformance/suites.toml")]
    pub manifest: PathBuf,
    /// Path to `oracle-cache.timings.jsonl` (relative to `--root` when not absolute).
    #[arg(long, default_value = "scripts/conformance/oracle-cache.timings.jsonl")]
    pub timings: PathBuf,
    /// Optional path to write validated row names (one per line) when filtered.
    #[arg(long)]
    pub rows_file: Option<PathBuf>,
    /// Optional `$GITHUB_OUTPUT` file to append workflow outputs to.
    #[arg(long)]
    pub github_output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct WriteRootfsMapArgs {
    /// Digest-pinned OCI image reference (`repo@sha256:...`).
    #[arg(long)]
    pub image_pin: String,
    /// Path to the JSON emitted by `carrick rootfs export`.
    #[arg(long)]
    pub meta: PathBuf,
    /// Extracted rootfs directory on this runner.
    #[arg(long)]
    pub root_dir: PathBuf,
    /// Destination path for the `{ "<image_pin>": NativeRootfs }` map JSON.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Args, Debug)]
pub struct RenderTableArgs {
    /// Merged `carrick-conformance` JSONL report.
    #[arg(long)]
    pub jsonl: PathBuf,
    /// Target execution backend (`kvm-x86`, `soft-x86`, or `soft-a64`).
    #[arg(long, value_enum, default_value_t = SuiteBackend::SoftA64)]
    pub backend: SuiteBackend,
    /// Target language suite.
    #[arg(long, value_enum)]
    pub suite: LanguageSuite,
    /// Full git commit SHA under test.
    #[arg(long)]
    pub head: String,
    /// SHA-256 of the `carrick` binary used across all shards.
    #[arg(long)]
    pub carrick_sha256: String,
    /// Digest-pinned fixture image reference (`repo@sha256:...`).
    #[arg(long)]
    pub image_pin: String,
    /// Total rows in the suite manifest (for `observed/total` accounting).
    #[arg(long)]
    pub total_manifest_rows: Option<usize>,
    /// Output directory for `row-table.md`, `row-table.tsv`, and `summary.json`.
    #[arg(long)]
    pub out_dir: PathBuf,
}

#[derive(Deserialize)]
struct ManifestFile {
    suite: Vec<ManifestSuite>,
}

#[derive(Deserialize)]
struct ManifestSuite {
    name: String,
    ecosystem: String,
    image: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuitePlan {
    pub backend: String,
    pub lane: String,
    pub docker_platform: String,
    pub default_timeout_scale: String,
    pub suite: String,
    pub total_manifest_rows: usize,
    pub selected_rows: Vec<String>,
    pub filtered: bool,
    pub shard_count: usize,
    pub shards: Vec<usize>,
    pub shard_setup_s: u64,
    pub row_setup_s: u64,
    pub soft_duration_scale: u64,
    pub expected_max_shard_s: u64,
    pub image_tag: String,
    pub registry_port: u16,
    pub dockerfile_dir: String,
    pub extra_build_args: String,
}

pub fn run(
    root: &Path,
    args: SoftA64SuitesArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), SoftA64SuitesError> {
    match args.command {
        SoftA64SuitesCommand::Plan(plan_args) => run_plan(root, plan_args, writer),
        SoftA64SuitesCommand::PlanMatrix(matrix_args) => run_plan_matrix(root, matrix_args, writer),
        SoftA64SuitesCommand::WriteRootfsMap(map_args) => run_write_rootfs_map(map_args),
        SoftA64SuitesCommand::RenderTable(render_args) => run_render_table(render_args, writer),
        SoftA64SuitesCommand::Summarize(summary_args) => run_summarize(summary_args, writer),
        SoftA64SuitesCommand::PublishComment(publish_args) => {
            run_publish_comment(publish_args, writer)
        }
    }
}

fn load_timings(path: &Path) -> Result<BTreeMap<String, u64>, SoftA64SuitesError> {
    let text = std::fs::read_to_string(path).map_err(|source| SoftA64SuitesError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut timings = BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value =
            serde_json::from_str(line).map_err(|source| SoftA64SuitesError::Json {
                path: path.to_path_buf(),
                source,
            })?;
        let Some(name) = row["name"].as_str() else {
            return Err(SoftA64SuitesError::Invalid(format!(
                "timing entry in {} missing name",
                path.display()
            )));
        };
        let Some(elapsed_ms) = row["elapsed_ms"].as_u64() else {
            return Err(SoftA64SuitesError::Invalid(format!(
                "timing entry for {name:?} in {} missing elapsed_ms",
                path.display()
            )));
        };
        timings
            .entry(name.to_string())
            .and_modify(|v: &mut u64| *v = (*v).max(elapsed_ms))
            .or_insert(elapsed_ms);
    }
    Ok(timings)
}

/// Predicted longest-shard duration (seconds) under the longest-first partition
/// matching `carrick-conformance/src/shard.rs::partition`:
/// `SHARD_SETUP_S + row_count * row_setup_s + ceil(oracle_ms * duration_scale / 1000)`.
fn max_shard_duration_s(
    names: &[String],
    timings: &BTreeMap<String, u64>,
    shard_count: usize,
    row_setup_s: u64,
    duration_scale: u64,
) -> u64 {
    let cost = |name: &String| {
        timings
            .get(name)
            .copied()
            .unwrap_or(UNKNOWN_TIMING_MS)
            .max(1)
    };
    let mut order = names.to_vec();
    order.sort_by(|a, b| cost(b).cmp(&cost(a)).then_with(|| a.cmp(b)));
    let k = shard_count.max(1);
    let mut loads = vec![0_u64; k];
    let mut counts = vec![0_u64; k];
    for name in order {
        let idx = loads
            .iter()
            .enumerate()
            .min_by_key(|(i, load)| (**load, *i))
            .map_or(0, |(i, _)| i);
        loads[idx] = loads[idx].saturating_add(cost(&name));
        counts[idx] = counts[idx].saturating_add(1);
    }
    loads
        .into_iter()
        .zip(counts)
        .map(|(oracle_ms, row_count)| {
            let scaled_oracle_s = oracle_ms
                .saturating_mul(duration_scale)
                .saturating_add(999)
                .saturating_div(1_000);
            SHARD_SETUP_S
                .saturating_add(row_count.saturating_mul(row_setup_s))
                .saturating_add(scaled_oracle_s)
        })
        .max()
        .unwrap_or(SHARD_SETUP_S)
}

/// Choose the smallest shard count in `min_shards..=max_shards` whose predicted
/// longest-shard duration fits within [`SHARD_TARGET_DURATION_S`]. If no shard
/// count up to `max_shards` fits, return the smallest shard count achieving the
/// minimum predicted duration.
fn plan_shard_count(
    selected_rows: &[String],
    timings: &BTreeMap<String, u64>,
    min_shards: usize,
    max_shards: usize,
    row_setup_s: u64,
    duration_scale: u64,
) -> (usize, u64) {
    let start_k = min_shards.max(1);
    let end_k = max_shards.max(start_k);
    let mut best_k = start_k;
    let mut best_dur =
        max_shard_duration_s(selected_rows, timings, start_k, row_setup_s, duration_scale);
    if best_dur <= SHARD_TARGET_DURATION_S {
        return (best_k, best_dur);
    }
    for k in (start_k + 1)..=end_k {
        let dur = max_shard_duration_s(selected_rows, timings, k, row_setup_s, duration_scale);
        if dur < best_dur {
            best_k = k;
            best_dur = dur;
        }
        if dur <= SHARD_TARGET_DURATION_S {
            return (k, dur);
        }
    }
    (best_k, best_dur)
}

pub fn build_plan(
    manifest_path: &Path,
    timings_path: &Path,
    suite: LanguageSuite,
    rows_input: &str,
    shards_override: Option<usize>,
) -> Result<SuitePlan, SoftA64SuitesError> {
    build_plan_for_backend(
        manifest_path,
        timings_path,
        SuiteBackend::SoftA64,
        suite,
        rows_input,
        shards_override,
    )
}

pub fn build_plan_for_backend(
    manifest_path: &Path,
    timings_path: &Path,
    backend: SuiteBackend,
    suite: LanguageSuite,
    rows_input: &str,
    shards_override: Option<usize>,
) -> Result<SuitePlan, SoftA64SuitesError> {
    let raw = std::fs::read_to_string(manifest_path).map_err(|source| SoftA64SuitesError::Io {
        path: manifest_path.to_path_buf(),
        source,
    })?;
    let manifest: ManifestFile =
        toml::from_str(&raw).map_err(|source| SoftA64SuitesError::Manifest {
            path: manifest_path.to_path_buf(),
            source,
        })?;
    let timings = load_timings(timings_path)?;
    let eco = suite.ecosystem();
    let eco_suites: Vec<&ManifestSuite> = manifest
        .suite
        .iter()
        .filter(|s| s.ecosystem == eco)
        .collect();
    if eco_suites.is_empty() {
        return Err(SoftA64SuitesError::Invalid(format!(
            "manifest {} has no suites for ecosystem {eco:?}",
            manifest_path.display()
        )));
    }
    let spec = suite.fixture_spec();
    let images: BTreeSet<&str> = eco_suites.iter().map(|s| s.image.as_str()).collect();
    if images.len() != 1 || !images.contains(spec.image_tag) {
        return Err(SoftA64SuitesError::Invalid(format!(
            "ecosystem {eco:?} manifest images {images:?} do not match expected fixture {:?}",
            spec.image_tag
        )));
    }
    let known: BTreeSet<&str> = eco_suites.iter().map(|s| s.name.as_str()).collect();
    let requested = parse_row_filter(rows_input);
    let filtered = !requested.is_empty();
    let selected_rows: Vec<String> = if filtered {
        let mut unknown = Vec::new();
        for name in &requested {
            if !known.contains(name.as_str()) {
                unknown.push(name.as_str());
            }
        }
        if !unknown.is_empty() {
            return Err(SoftA64SuitesError::Invalid(format!(
                "unknown row(s) for suite {eco:?}: {}",
                unknown.join(", ")
            )));
        }
        requested
    } else {
        eco_suites.iter().map(|s| s.name.clone()).collect()
    };

    let row_setup_s = backend.row_setup_s();
    let duration_scale = backend.duration_scale();
    let row_count = selected_rows.len();
    let (shard_count, expected_max_shard_s) = match shards_override {
        Some(0) => {
            return Err(SoftA64SuitesError::Invalid(
                "--shards must be at least 1".into(),
            ));
        }
        Some(n) => {
            let count = n.min(row_count).max(1);
            let dur =
                max_shard_duration_s(&selected_rows, &timings, count, row_setup_s, duration_scale);
            (count, dur)
        }
        None => {
            let min_shards = if filtered { 1 } else { suite.default_shards() }
                .min(row_count)
                .max(1);
            let max_shards = MAX_AUTO_SHARDS.min(row_count).max(1);
            plan_shard_count(
                &selected_rows,
                &timings,
                min_shards,
                max_shards,
                row_setup_s,
                duration_scale,
            )
        }
    };
    let shards: Vec<usize> = (1..=shard_count).collect();

    Ok(SuitePlan {
        backend: backend.as_str().to_string(),
        lane: backend.conformance_lane().to_string(),
        docker_platform: backend.docker_platform().to_string(),
        default_timeout_scale: backend.default_timeout_scale().to_string(),
        suite: eco.to_string(),
        total_manifest_rows: eco_suites.len(),
        selected_rows,
        filtered,
        shard_count,
        shards,
        shard_setup_s: SHARD_SETUP_S,
        row_setup_s,
        soft_duration_scale: duration_scale,
        expected_max_shard_s,
        image_tag: spec.image_tag.to_string(),
        registry_port: spec.registry_port,
        dockerfile_dir: spec.dockerfile_dir.to_string(),
        extra_build_args: backend.extra_build_args(suite),
    })
}

fn parse_row_filter(raw: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let trimmed = token.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            rows.push(trimmed.to_string());
        }
    }
    rows
}

fn run_plan(
    root: &Path,
    args: PlanArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), SoftA64SuitesError> {
    let manifest_path = if args.manifest.is_absolute() {
        args.manifest
    } else {
        root.join(args.manifest)
    };
    let timings_path = if args.timings.is_absolute() {
        args.timings
    } else {
        root.join(args.timings)
    };
    let plan = build_plan_for_backend(
        &manifest_path,
        &timings_path,
        args.backend,
        args.suite,
        &args.rows,
        args.shards,
    )?;
    if let Some(rows_file) = args.rows_file {
        if let Some(parent) = rows_file.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| SoftA64SuitesError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let content = if plan.filtered {
            format!("{}\n", plan.selected_rows.join("\n"))
        } else {
            String::new()
        };
        std::fs::write(&rows_file, content).map_err(|source| SoftA64SuitesError::Io {
            path: rows_file,
            source,
        })?;
    }
    if let Some(gh_out) = args.github_output {
        let shards_json =
            serde_json::to_string(&plan.shards).map_err(|source| SoftA64SuitesError::Json {
                path: gh_out.clone(),
                source,
            })?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&gh_out)
            .map_err(|source| SoftA64SuitesError::Io {
                path: gh_out.clone(),
                source,
            })?;
        writeln!(file, "backend={}", plan.backend)
            .and_then(|()| writeln!(file, "lane={}", plan.lane))
            .and_then(|()| writeln!(file, "docker_platform={}", plan.docker_platform))
            .and_then(|()| writeln!(file, "default_timeout_scale={}", plan.default_timeout_scale))
            .and_then(|()| writeln!(file, "suite={}", plan.suite))
            .and_then(|()| writeln!(file, "total_manifest_rows={}", plan.total_manifest_rows))
            .and_then(|()| writeln!(file, "row_count={}", plan.selected_rows.len()))
            .and_then(|()| writeln!(file, "filtered={}", plan.filtered))
            .and_then(|()| writeln!(file, "shard_count={}", plan.shard_count))
            .and_then(|()| writeln!(file, "shards={shards_json}"))
            .and_then(|()| writeln!(file, "shard_setup_s={}", plan.shard_setup_s))
            .and_then(|()| writeln!(file, "row_setup_s={}", plan.row_setup_s))
            .and_then(|()| writeln!(file, "soft_duration_scale={}", plan.soft_duration_scale))
            .and_then(|()| writeln!(file, "expected_max_shard_s={}", plan.expected_max_shard_s))
            .and_then(|()| writeln!(file, "image_tag={}", plan.image_tag))
            .and_then(|()| writeln!(file, "registry_port={}", plan.registry_port))
            .and_then(|()| writeln!(file, "dockerfile_dir={}", plan.dockerfile_dir))
            .and_then(|()| writeln!(file, "extra_build_args={}", plan.extra_build_args))
            .map_err(|source| SoftA64SuitesError::Io {
                path: gh_out,
                source,
            })?;
    }
    let json = serde_json::to_string_pretty(&plan).map_err(|source| SoftA64SuitesError::Json {
        path: PathBuf::from("<stdout>"),
        source,
    })?;
    writeln!(writer, "{json}").map_err(|source| SoftA64SuitesError::Io {
        path: PathBuf::from("<stdout>"),
        source,
    })?;
    Ok(())
}

fn run_write_rootfs_map(args: WriteRootfsMapArgs) -> Result<(), SoftA64SuitesError> {
    if !args.root_dir.is_dir() {
        return Err(SoftA64SuitesError::Invalid(format!(
            "--root-dir {} is not a directory",
            args.root_dir.display()
        )));
    }
    if !args.image_pin.contains("@sha256:") {
        return Err(SoftA64SuitesError::Invalid(format!(
            "--image-pin {:?} must be a digest-pinned reference",
            args.image_pin
        )));
    }
    let bytes = std::fs::read(&args.meta).map_err(|source| SoftA64SuitesError::Io {
        path: args.meta.clone(),
        source,
    })?;
    let mut meta: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|source| SoftA64SuitesError::Json {
            path: args.meta.clone(),
            source,
        })?;
    let Some(obj) = meta.as_object_mut() else {
        return Err(SoftA64SuitesError::Invalid(format!(
            "rootfs metadata {} is not a JSON object",
            args.meta.display()
        )));
    };
    obj.insert(
        "root".to_string(),
        serde_json::Value::String(args.root_dir.to_string_lossy().into_owned()),
    );
    let mut map = BTreeMap::new();
    map.insert(args.image_pin, meta);
    if let Some(parent) = args.out.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| SoftA64SuitesError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let encoded = serde_json::to_vec_pretty(&map).map_err(|source| SoftA64SuitesError::Json {
        path: args.out.clone(),
        source,
    })?;
    std::fs::write(&args.out, encoded).map_err(|source| SoftA64SuitesError::Io {
        path: args.out,
        source,
    })?;
    Ok(())
}

/// Typed `verdict` values emitted by `carrick-conformance` JSONL reports
/// (mirrors `carrick_conformance::verdict::Verdict` in `snake_case`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowVerdict {
    Match,
    Incomplete,
    Diff,
    Regression,
    New,
    CarrickCrash,
    Timeout,
    Hung,
    BudgetKill,
    Capped,
    NotRun,
    ShardCrash,
    OracleFail,
}

impl RowVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Incomplete => "incomplete",
            Self::Diff => "diff",
            Self::Regression => "regression",
            Self::New => "new",
            Self::CarrickCrash => "carrick_crash",
            Self::Timeout => "timeout",
            Self::Hung => "hung",
            Self::BudgetKill => "budget_kill",
            Self::Capped => "capped",
            Self::NotRun => "not_run",
            Self::ShardCrash => "shard_crash",
            Self::OracleFail => "oracle_fail",
        }
    }
}

/// Typed side-level `result` values emitted by `carrick-conformance`
/// (mirrors `carrick_conformance::parsers::SuiteOutcome` in `snake_case`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideOutcome {
    Success,
    Failure,
    None,
    Empty,
    Truncated,
}

impl SideOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::None => "none",
            Self::Empty => "empty",
            Self::Truncated => "truncated",
        }
    }
}

/// Typed classification of a language-suite row for the summary line and
/// `render-table` gate verdict (#3876).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowOutcome {
    Matched,
    Capped,
    Hung,
    Incomplete,
    Divergent,
}

impl RowOutcome {
    pub const fn classify(verdict: RowVerdict, carrick_result: SideOutcome) -> Self {
        match verdict {
            RowVerdict::NotRun | RowVerdict::ShardCrash | RowVerdict::BudgetKill => {
                Self::Incomplete
            }
            RowVerdict::Capped => Self::Capped,
            RowVerdict::Hung | RowVerdict::Timeout => Self::Hung,
            _ if matches!(carrick_result, SideOutcome::Truncated) => Self::Hung,
            RowVerdict::Match => Self::Matched,
            RowVerdict::Incomplete => Self::Incomplete,
            RowVerdict::Diff
            | RowVerdict::Regression
            | RowVerdict::New
            | RowVerdict::CarrickCrash
            | RowVerdict::OracleFail => Self::Divergent,
        }
    }

    /// Whether this outcome fails the `render-table` gate.
    pub const fn fails_gate(self) -> bool {
        matches!(self, Self::Hung)
    }
}

#[derive(Debug, Deserialize)]
struct ConformanceTotals {
    #[serde(default)]
    passed: usize,
    #[serde(default)]
    failed: usize,
    #[serde(default)]
    skipped: usize,
}

#[derive(Debug, Deserialize)]
struct ConformanceSide {
    result: SideOutcome,
    totals: ConformanceTotals,
}

#[derive(Debug, Deserialize)]
struct ConformancePerf {
    carrick_ms: u64,
    #[serde(default)]
    oracle_ms: Option<u64>,
    #[serde(default)]
    carrick_to_oracle_ratio: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct ConformanceRow {
    name: String,
    verdict: RowVerdict,
    carrick: ConformanceSide,
    docker: ConformanceSide,
    #[serde(default)]
    perf: Option<ConformancePerf>,
    #[serde(default)]
    new_diffs: Vec<String>,
    #[serde(default)]
    carrick_run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RenderedSummary {
    pub backend: String,
    pub suite: String,
    pub head: String,
    pub carrick_sha256: String,
    pub image_pin: String,
    pub total_manifest_rows: usize,
    pub rows_with_verdict: usize,
    pub pass: usize,
    pub fail_abort: usize,
    pub timeout: usize,
    pub hung: usize,
    pub incomplete: usize,
    pub divergent: usize,
    pub capped: usize,
    pub not_run: usize,
    pub shard_crash: usize,
    pub skip: usize,
    pub completed_paired_rows: usize,
    pub completed_guest_ms: u64,
    pub completed_docker_ms: u64,
    pub completed_aggregate_ratio: Option<f64>,
    #[serde(default)]
    pub median_completed_ratio: Option<f64>,
    #[serde(default)]
    pub worst_completed_ratio: Option<f64>,
    #[serde(default)]
    pub rows_at_or_under_2x: usize,
    pub pathological_rows: Vec<String>,
    pub timed_out_rows: Vec<String>,
    pub capped_rows: Vec<String>,
    pub not_run_rows: Vec<String>,
    pub shard_crash_rows: Vec<String>,
}

pub struct RenderedArtifacts {
    pub markdown: String,
    pub tsv: String,
    pub summary: RenderedSummary,
}

pub fn render_from_jsonl(
    jsonl_path: &Path,
    suite: LanguageSuite,
    head: &str,
    carrick_sha256: &str,
    image_pin: &str,
    total_manifest_rows: Option<usize>,
) -> Result<RenderedArtifacts, SoftA64SuitesError> {
    render_from_jsonl_for_backend(
        jsonl_path,
        SuiteBackend::SoftA64,
        suite,
        head,
        carrick_sha256,
        image_pin,
        total_manifest_rows,
    )
}

pub fn render_from_jsonl_for_backend(
    jsonl_path: &Path,
    backend: SuiteBackend,
    suite: LanguageSuite,
    head: &str,
    carrick_sha256: &str,
    image_pin: &str,
    total_manifest_rows: Option<usize>,
) -> Result<RenderedArtifacts, SoftA64SuitesError> {
    let text = std::fs::read_to_string(jsonl_path).map_err(|source| SoftA64SuitesError::Io {
        path: jsonl_path.to_path_buf(),
        source,
    })?;
    let mut rows: Vec<ConformanceRow> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: ConformanceRow =
            serde_json::from_str(line).map_err(|source| SoftA64SuitesError::Json {
                path: jsonl_path.to_path_buf(),
                source,
            })?;
        rows.push(row);
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));

    let mut pass = 0usize;
    let mut fail_abort = 0usize;
    let mut timeout = 0usize;
    let mut hung = 0usize;
    let mut incomplete = 0usize;
    let mut divergent = 0usize;
    let mut capped = 0usize;
    let mut not_run = 0usize;
    let mut shard_crash = 0usize;
    let mut skip = 0usize;
    let mut completed_paired_rows = 0usize;
    let mut completed_guest_ms = 0u64;
    let mut completed_docker_ms = 0u64;
    let mut completed_ratios: Vec<f64> = Vec::new();
    let mut pathological_rows = Vec::new();
    let mut timed_out_rows = Vec::new();
    let mut capped_rows = Vec::new();
    let mut not_run_rows = Vec::new();
    let mut shard_crash_rows = Vec::new();

    let mut tsv = String::from(
        "suite\trun_id\tguest_outcome\tcomparison\tguest_ms\tdocker_ms\tcompleted_ratio\tguest_pass_fail_skip\tdocker_pass_fail_skip\n",
    );
    let mut table_rows = String::new();

    for row in &rows {
        let outcome = RowOutcome::classify(row.verdict, row.carrick.result);
        match outcome {
            RowOutcome::Hung => hung += 1,
            RowOutcome::Incomplete => incomplete += 1,
            RowOutcome::Divergent => divergent += 1,
            RowOutcome::Matched | RowOutcome::Capped => {}
        }

        let is_not_run = row.verdict == RowVerdict::NotRun;
        let is_shard_crash = row.verdict == RowVerdict::ShardCrash;
        let is_capped = row.verdict == RowVerdict::Capped;
        let is_timeout = outcome.fails_gate();
        let is_all_skipped = !is_not_run
            && !is_shard_crash
            && !is_capped
            && row.carrick.result == SideOutcome::Success
            && row.carrick.totals.passed == 0
            && row.carrick.totals.failed == 0
            && row.carrick.totals.skipped > 0;

        let shard_crash_label = if is_shard_crash {
            row.new_diffs
                .iter()
                .find(|d| d.starts_with("shard crash"))
                .map(String::as_str)
                .unwrap_or("shard crash")
        } else {
            ""
        };

        if is_not_run {
            not_run += 1;
            not_run_rows.push(row.name.clone());
        } else if is_shard_crash {
            shard_crash += 1;
            shard_crash_rows.push(format!("{} ({shard_crash_label})", row.name));
        } else if is_capped {
            capped += 1;
            capped_rows.push(row.name.clone());
        } else if is_timeout {
            timeout += 1;
            timed_out_rows.push(row.name.clone());
        } else if is_all_skipped {
            skip += 1;
        } else if row.carrick.result == SideOutcome::Success {
            pass += 1;
        } else {
            fail_abort += 1;
        }

        let guest_ms = row.perf.as_ref().map(|p| p.carrick_ms);
        let docker_ms = row.perf.as_ref().and_then(|p| p.oracle_ms);
        let completed_ratio = if row.carrick.result == SideOutcome::Success
            && !is_timeout
            && !is_capped
            && !is_not_run
            && !is_shard_crash
        {
            let ratio = row
                .perf
                .as_ref()
                .and_then(|p| p.carrick_to_oracle_ratio)
                .or_else(|| match (guest_ms, docker_ms) {
                    (Some(g), Some(d)) if d > 0 => Some(g as f64 / d as f64),
                    _ => None,
                });
            if let (Some(g), Some(d)) = (guest_ms, docker_ms) {
                completed_paired_rows += 1;
                completed_guest_ms = completed_guest_ms.saturating_add(g);
                completed_docker_ms = completed_docker_ms.saturating_add(d);
            }
            if let Some(r) = ratio
                && r.is_finite()
            {
                completed_ratios.push(r);
                if r > PATHOLOGICAL_RATIO_THRESHOLD {
                    pathological_rows.push(format!("{} ({r:.2}x)", row.name));
                }
            }
            ratio
        } else {
            None
        };

        let guest_ms_str = guest_ms
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".into());
        let docker_ms_str = docker_ms
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".into());
        let ratio_str = completed_ratio
            .map(|r| format!("{r:.2}x"))
            .unwrap_or_else(|| "—".into());
        let (guest_outcome, guest_pfs, docker_pfs) = if is_not_run {
            ("not run (job limit)", "—".to_string(), "—".to_string())
        } else if is_shard_crash {
            (shard_crash_label, "—".to_string(), "—".to_string())
        } else {
            let outcome = if is_capped {
                "capped"
            } else {
                row.carrick.result.as_str()
            };
            (
                outcome,
                format!(
                    "{}/{}/{}",
                    row.carrick.totals.passed,
                    row.carrick.totals.failed,
                    row.carrick.totals.skipped
                ),
                format!(
                    "{}/{}/{}",
                    row.docker.totals.passed, row.docker.totals.failed, row.docker.totals.skipped
                ),
            )
        };
        let run_id = if row.carrick_run_id.is_empty() {
            "—"
        } else {
            row.carrick_run_id.as_str()
        };

        let _ = writeln!(
            table_rows,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            row.name,
            run_id,
            guest_outcome,
            row.verdict.as_str(),
            guest_ms_str,
            docker_ms_str,
            ratio_str,
            guest_pfs,
            docker_pfs
        );
        let _ = writeln!(
            tsv,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.name,
            run_id,
            guest_outcome,
            row.verdict.as_str(),
            guest_ms_str,
            docker_ms_str,
            ratio_str,
            guest_pfs,
            docker_pfs
        );
    }

    let rows_with_verdict = rows
        .len()
        .saturating_sub(not_run)
        .saturating_sub(shard_crash);
    let total_rows = total_manifest_rows.unwrap_or(rows.len());
    let short_head: String = head.chars().take(10).collect();
    let completed_aggregate_ratio =
        (completed_docker_ms > 0).then_some(completed_guest_ms as f64 / completed_docker_ms as f64);

    let mut markdown = String::new();
    let _ = writeln!(
        markdown,
        "### {}, {} (`{short_head}`)\n",
        suite.display_name(),
        backend.display_name()
    );
    let _ = writeln!(
        markdown,
        "| Population | Snapshot | Rows with verdict | Pass | Fail/abort | Timeout | Capped | Not run (job limit) | Shard crash | Skip |"
    );
    let _ = writeln!(
        markdown,
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    let _ = writeln!(
        markdown,
        "| {}, {} | `{short_head}` | {rows_with_verdict}/{total_rows} | {pass} | {fail_abort} | {timeout} | {capped} | {not_run} | {shard_crash} | {skip} |\n",
        suite.display_name(),
        backend.display_name(),
    );
    let _ = writeln!(markdown, "- **HEAD**: `{head}`");
    let _ = writeln!(markdown, "- **Carrick SHA-256**: `{carrick_sha256}`");
    let _ = writeln!(markdown, "- **Fixture image**: `{image_pin}`");
    let _ = writeln!(
        markdown,
        "- **Outcome summary**: hung: {hung}, incomplete: {incomplete}, divergent: {divergent}"
    );
    if let Some(agg) = completed_aggregate_ratio {
        let _ = writeln!(
            markdown,
            "- **Completed paired timing**: {completed_paired_rows} rows, {:.3} s guest vs {:.3} s Docker ({agg:.2}x aggregate); {} completed rows > {:.0}x",
            completed_guest_ms as f64 / 1000.0,
            completed_docker_ms as f64 / 1000.0,
            pathological_rows.len(),
            PATHOLOGICAL_RATIO_THRESHOLD
        );
    }
    if !timed_out_rows.is_empty() {
        let _ = writeln!(
            markdown,
            "- **Timeouts ({})**: {}",
            timed_out_rows.len(),
            timed_out_rows.join(", ")
        );
    }
    if !capped_rows.is_empty() {
        let _ = writeln!(
            markdown,
            "- **Capped ({})**: {}",
            capped_rows.len(),
            capped_rows.join(", ")
        );
    }
    if !not_run_rows.is_empty() {
        let _ = writeln!(
            markdown,
            "- **Not run (job limit) ({})**: {}",
            not_run_rows.len(),
            not_run_rows.join(", ")
        );
    }
    if !shard_crash_rows.is_empty() {
        let _ = writeln!(
            markdown,
            "- **Shard crash ({})**: {}",
            shard_crash_rows.len(),
            shard_crash_rows.join(", ")
        );
    }
    if !pathological_rows.is_empty() {
        let _ = writeln!(
            markdown,
            "- **Pathological ratios (>5x, {})**: {}",
            pathological_rows.len(),
            pathological_rows.join(", ")
        );
    }
    let _ = writeln!(markdown);
    let _ = writeln!(
        markdown,
        "| suite | run id | guest outcome | comparison | guest ms | Docker ms | guest/Docker | guest pass/fail/skip | Docker pass/fail/skip |"
    );
    let _ = writeln!(
        markdown,
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"
    );
    markdown.push_str(&table_rows);

    let ratio_summary = compute_ratio_stats(&completed_ratios);

    let summary = RenderedSummary {
        backend: backend.as_str().to_string(),
        suite: suite.ecosystem().to_string(),
        head: head.to_string(),
        carrick_sha256: carrick_sha256.to_string(),
        image_pin: image_pin.to_string(),
        total_manifest_rows: total_rows,
        rows_with_verdict,
        pass,
        fail_abort,
        timeout,
        hung,
        incomplete,
        divergent,
        capped,
        not_run,
        shard_crash,
        skip,
        completed_paired_rows,
        completed_guest_ms,
        completed_docker_ms,
        completed_aggregate_ratio,
        median_completed_ratio: ratio_summary.median,
        worst_completed_ratio: ratio_summary.worst,
        rows_at_or_under_2x: ratio_summary.at_or_under_2x,
        pathological_rows,
        timed_out_rows,
        capped_rows,
        not_run_rows,
        shard_crash_rows,
    };

    Ok(RenderedArtifacts {
        markdown,
        tsv,
        summary,
    })
}

fn run_render_table(
    args: RenderTableArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), SoftA64SuitesError> {
    let rendered = render_from_jsonl_for_backend(
        &args.jsonl,
        args.backend,
        args.suite,
        &args.head,
        &args.carrick_sha256,
        &args.image_pin,
        args.total_manifest_rows,
    )?;
    std::fs::create_dir_all(&args.out_dir).map_err(|source| SoftA64SuitesError::Io {
        path: args.out_dir.clone(),
        source,
    })?;
    let md_path = args.out_dir.join("row-table.md");
    let tsv_path = args.out_dir.join("row-table.tsv");
    let summary_path = args.out_dir.join("summary.json");
    std::fs::write(&md_path, &rendered.markdown).map_err(|source| SoftA64SuitesError::Io {
        path: md_path,
        source,
    })?;
    std::fs::write(&tsv_path, &rendered.tsv).map_err(|source| SoftA64SuitesError::Io {
        path: tsv_path,
        source,
    })?;
    let summary_bytes = serde_json::to_vec_pretty(&rendered.summary).map_err(|source| {
        SoftA64SuitesError::Json {
            path: summary_path.clone(),
            source,
        }
    })?;
    std::fs::write(&summary_path, summary_bytes).map_err(|source| SoftA64SuitesError::Io {
        path: summary_path,
        source,
    })?;
    writer
        .write_all(rendered.markdown.as_bytes())
        .map_err(|source| SoftA64SuitesError::Io {
            path: PathBuf::from("<stdout>"),
            source,
        })?;
    if rendered.summary.hung > 0 {
        return Err(SoftA64SuitesError::HungRows {
            count: rendered.summary.hung,
            rows: rendered.summary.timed_out_rows.join(", "),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct RatioStats {
    median: Option<f64>,
    worst: Option<f64>,
    at_or_under_2x: usize,
}

fn compute_ratio_stats(ratios: &[f64]) -> RatioStats {
    let mut sorted: Vec<f64> = ratios.iter().copied().filter(|r| r.is_finite()).collect();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    if n == 0 {
        return RatioStats {
            median: None,
            worst: None,
            at_or_under_2x: 0,
        };
    }
    let median = if n % 2 == 1 {
        Some(sorted[n / 2])
    } else {
        Some((sorted[n / 2 - 1] + sorted[n / 2]) / 2.0)
    };
    let worst = sorted.last().copied();
    let at_or_under_2x = sorted
        .iter()
        .filter(|&&r| r <= TARGET_RATIO_THRESHOLD)
        .count();
    RatioStats {
        median,
        worst,
        at_or_under_2x,
    }
}

fn format_median_ratio(value: f64) -> String {
    if value >= 100.0 {
        format!("{value:.0}x")
    } else {
        format!("{value:.1}x")
    }
}

fn format_median_cell(completed_count: usize, median: Option<f64>) -> String {
    match (completed_count, median) {
        (0, _) | (_, None) => "—".to_string(),
        (1, Some(v)) => format!("{} (1 row)", format_median_ratio(v)),
        (_, Some(v)) => format_median_ratio(v),
    }
}

fn format_worst_cell(completed_count: usize, worst: Option<f64>) -> String {
    if completed_count < 2 {
        return String::new();
    }
    match worst {
        None => String::new(),
        Some(v) if v >= 10.0 => format!("{v:.0}x"),
        Some(v) => format!("{v:.1}x"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatrixTarget {
    pub backend: String,
    pub suite: String,
    pub runner: String,
    pub lane: String,
    pub docker_platform: String,
    pub default_timeout_scale: String,
    pub total_manifest_rows: usize,
    pub row_count: usize,
    pub filtered: bool,
    pub shard_count: usize,
    pub image_tag: String,
    pub registry_port: u16,
    pub dockerfile_dir: String,
    pub extra_build_args: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatrixShard {
    pub backend: String,
    pub suite: String,
    pub runner: String,
    pub lane: String,
    pub default_timeout_scale: String,
    pub shard: usize,
    pub shard_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuiteMatrixPlan {
    pub mode: MatrixMode,
    pub targets: Vec<MatrixTarget>,
    pub shards: Vec<MatrixShard>,
}

pub fn build_matrix_plan(
    manifest_path: &Path,
    timings_path: &Path,
    mode: MatrixMode,
    backend: Option<SuiteBackend>,
    suite: Option<LanguageSuite>,
    rows_input: &str,
    shards_override: Option<usize>,
) -> Result<SuiteMatrixPlan, SoftA64SuitesError> {
    let pairs: Vec<(SuiteBackend, LanguageSuite)> = match mode {
        MatrixMode::Single => {
            let b = backend.ok_or_else(|| {
                SoftA64SuitesError::Invalid("--backend is required for --mode single".into())
            })?;
            let s = suite.ok_or_else(|| {
                SoftA64SuitesError::Invalid("--suite is required for --mode single".into())
            })?;
            vec![(b, s)]
        }
        MatrixMode::Nightly => {
            if !rows_input.trim().is_empty() {
                return Err(SoftA64SuitesError::Invalid(
                    "--rows is not allowed in --mode nightly (nightly always runs full suites)"
                        .into(),
                ));
            }
            if shards_override.is_some() {
                return Err(SoftA64SuitesError::Invalid(
                    "--shards is not allowed in --mode nightly".into(),
                ));
            }
            let mut all = Vec::with_capacity(LanguageSuite::ALL.len() * SuiteBackend::ALL.len());
            for s in LanguageSuite::ALL {
                for b in SuiteBackend::ALL {
                    all.push((b, s));
                }
            }
            all
        }
    };

    let mut targets = Vec::with_capacity(pairs.len());
    let mut shards = Vec::new();
    for (b, s) in pairs {
        let plan = build_plan_for_backend(
            manifest_path,
            timings_path,
            b,
            s,
            rows_input,
            shards_override,
        )?;
        let runner = b.github_runner().to_string();
        targets.push(MatrixTarget {
            backend: plan.backend.clone(),
            suite: plan.suite.clone(),
            runner: runner.clone(),
            lane: plan.lane.clone(),
            docker_platform: plan.docker_platform.clone(),
            default_timeout_scale: plan.default_timeout_scale.clone(),
            total_manifest_rows: plan.total_manifest_rows,
            row_count: plan.selected_rows.len(),
            filtered: plan.filtered,
            shard_count: plan.shard_count,
            image_tag: plan.image_tag.clone(),
            registry_port: plan.registry_port,
            dockerfile_dir: plan.dockerfile_dir.clone(),
            extra_build_args: plan.extra_build_args.clone(),
        });
        for shard_idx in plan.shards {
            shards.push(MatrixShard {
                backend: plan.backend.clone(),
                suite: plan.suite.clone(),
                runner: runner.clone(),
                lane: plan.lane.clone(),
                default_timeout_scale: plan.default_timeout_scale.clone(),
                shard: shard_idx,
                shard_count: plan.shard_count,
            });
        }
    }

    if shards.len() > GITHUB_ACTIONS_MAX_MATRIX_JOBS {
        return Err(SoftA64SuitesError::Invalid(format!(
            "planned shard matrix has {} jobs, exceeding GitHub Actions limit of {GITHUB_ACTIONS_MAX_MATRIX_JOBS}",
            shards.len()
        )));
    }

    Ok(SuiteMatrixPlan {
        mode,
        targets,
        shards,
    })
}

fn run_plan_matrix(
    root: &Path,
    args: PlanMatrixArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), SoftA64SuitesError> {
    let manifest_path = if args.manifest.is_absolute() {
        args.manifest
    } else {
        root.join(args.manifest)
    };
    let timings_path = if args.timings.is_absolute() {
        args.timings
    } else {
        root.join(args.timings)
    };
    let plan = build_matrix_plan(
        &manifest_path,
        &timings_path,
        args.mode,
        args.backend,
        args.suite,
        &args.rows,
        args.shards,
    )?;
    if let Some(gh_out) = args.github_output {
        let targets_json =
            serde_json::to_string(&plan.targets).map_err(|source| SoftA64SuitesError::Json {
                path: gh_out.clone(),
                source,
            })?;
        let shards_json =
            serde_json::to_string(&plan.shards).map_err(|source| SoftA64SuitesError::Json {
                path: gh_out.clone(),
                source,
            })?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&gh_out)
            .map_err(|source| SoftA64SuitesError::Io {
                path: gh_out.clone(),
                source,
            })?;
        writeln!(file, "targets={targets_json}")
            .and_then(|()| writeln!(file, "shards={shards_json}"))
            .and_then(|()| writeln!(file, "target_count={}", plan.targets.len()))
            .and_then(|()| writeln!(file, "shard_job_count={}", plan.shards.len()))
            .map_err(|source| SoftA64SuitesError::Io {
                path: gh_out,
                source,
            })?;
    }
    let json = serde_json::to_string_pretty(&plan).map_err(|source| SoftA64SuitesError::Json {
        path: PathBuf::from("<stdout>"),
        source,
    })?;
    writeln!(writer, "{json}").map_err(|source| SoftA64SuitesError::Io {
        path: PathBuf::from("<stdout>"),
        source,
    })?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PopulationSummaryRow {
    pub backend: String,
    pub suite: String,
    pub population: String,
    pub present: bool,
    pub total_manifest_rows: Option<usize>,
    pub rows_with_verdict: Option<usize>,
    pub pass: Option<usize>,
    pub fail: Option<usize>,
    pub timeout: Option<usize>,
    pub skip: Option<usize>,
    pub capped: Option<usize>,
    pub not_run: Option<usize>,
    pub shard_crash: Option<usize>,
    pub completed_paired_rows: Option<usize>,
    pub median_completed_ratio: Option<f64>,
    pub worst_completed_ratio: Option<f64>,
    pub rows_at_or_under_2x: Option<usize>,
    pub head: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PopulationSummaryReport {
    pub title: String,
    pub date: String,
    pub head: Option<String>,
    pub run_url: Option<String>,
    pub marker: String,
    pub rows: Vec<PopulationSummaryRow>,
}

pub struct RenderedPopulationSummary {
    pub markdown: String,
    pub report: PopulationSummaryReport,
}

fn parse_artifact_dir_name(dir: &Path) -> Option<(SuiteBackend, LanguageSuite)> {
    let name = dir.file_name()?.to_str()?;
    let middle = name
        .strip_prefix("language-suites-")?
        .strip_suffix("-results")?;
    let (backend_str, suite_str) = middle.rsplit_once('-')?;
    Some((
        SuiteBackend::from_name(backend_str)?,
        LanguageSuite::from_name(suite_str)?,
    ))
}

fn is_artifact_dir(dir: &Path) -> bool {
    dir.join("merged.jsonl").is_file() || dir.join("summary.json").is_file()
}

fn discover_artifact_dirs(roots: &[PathBuf]) -> Result<Vec<PathBuf>, SoftA64SuitesError> {
    let mut dirs = Vec::new();
    for root in roots {
        if !root.is_dir() {
            return Err(SoftA64SuitesError::Invalid(format!(
                "--results-dir {} is not a directory",
                root.display()
            )));
        }
        if is_artifact_dir(root) {
            dirs.push(root.clone());
            continue;
        }
        let mut children: Vec<PathBuf> = std::fs::read_dir(root)
            .map_err(|source| SoftA64SuitesError::Io {
                path: root.clone(),
                source,
            })?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        children.sort();
        for child in children {
            if is_artifact_dir(&child) {
                dirs.push(child);
            }
        }
    }
    if dirs.is_empty() {
        return Err(SoftA64SuitesError::Invalid(
            "no language-suite result artifacts (merged.jsonl or summary.json) found under --results-dir"
                .into(),
        ));
    }
    Ok(dirs)
}

fn load_artifact_summary(
    dir: &Path,
) -> Result<(LanguageSuite, SuiteBackend, RenderedSummary), SoftA64SuitesError> {
    let summary_path = dir.join("summary.json");
    let merged_path = dir.join("merged.jsonl");

    let parsed_summary: Option<RenderedSummary> = if summary_path.is_file() {
        let bytes = std::fs::read(&summary_path).map_err(|source| SoftA64SuitesError::Io {
            path: summary_path.clone(),
            source,
        })?;
        let summary: RenderedSummary =
            serde_json::from_slice(&bytes).map_err(|source| SoftA64SuitesError::Json {
                path: summary_path.clone(),
                source,
            })?;
        Some(summary)
    } else {
        None
    };

    let dir_identity = parse_artifact_dir_name(dir);
    let summary_identity = match &parsed_summary {
        Some(s) => {
            let b = SuiteBackend::from_name(&s.backend).ok_or_else(|| {
                SoftA64SuitesError::Invalid(format!(
                    "unknown backend {:?} in {}",
                    s.backend,
                    summary_path.display()
                ))
            })?;
            let suite = LanguageSuite::from_name(&s.suite).ok_or_else(|| {
                SoftA64SuitesError::Invalid(format!(
                    "unknown suite {:?} in {}",
                    s.suite,
                    summary_path.display()
                ))
            })?;
            Some((b, suite))
        }
        None => None,
    };

    let (backend, suite) = match (summary_identity, dir_identity) {
        (Some(s_id), Some(d_id)) if s_id != d_id => {
            return Err(SoftA64SuitesError::Invalid(format!(
                "artifact directory {} identity ({}, {}) disagrees with summary.json ({}, {})",
                dir.display(),
                d_id.0.as_str(),
                d_id.1.ecosystem(),
                s_id.0.as_str(),
                s_id.1.ecosystem()
            )));
        }
        (Some(id), _) | (None, Some(id)) => id,
        (None, None) => {
            return Err(SoftA64SuitesError::Invalid(format!(
                "cannot identify backend/suite for {}: neither summary.json nor canonical language-suites-<backend>-<suite>-results directory name is present",
                dir.display()
            )));
        }
    };

    if merged_path.is_file() {
        let (head, carrick_sha, image_pin, total_manifest_rows) = match &parsed_summary {
            Some(s) => (
                s.head.as_str(),
                s.carrick_sha256.as_str(),
                s.image_pin.as_str(),
                Some(s.total_manifest_rows),
            ),
            None => ("", "", "", None),
        };
        let rendered = render_from_jsonl_for_backend(
            &merged_path,
            backend,
            suite,
            head,
            carrick_sha,
            image_pin,
            total_manifest_rows,
        )?;
        Ok((suite, backend, rendered.summary))
    } else if let Some(summary) = parsed_summary {
        if summary.completed_paired_rows > 0 && summary.median_completed_ratio.is_none() {
            return Err(SoftA64SuitesError::Invalid(format!(
                "{} has {} completed paired row(s) but no median_completed_ratio and merged.jsonl is missing",
                summary_path.display(),
                summary.completed_paired_rows
            )));
        }
        Ok((suite, backend, summary))
    } else {
        Err(SoftA64SuitesError::Invalid(format!(
            "artifact directory {} contains neither merged.jsonl nor summary.json",
            dir.display()
        )))
    }
}

/// Convert Unix epoch seconds to UTC `YYYY-MM-DD` (Howard Hinnant's civil-from-days).
fn format_utc_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn utc_today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_utc_date(secs)
}

#[allow(clippy::too_many_arguments)]
pub fn summarize_results(
    results_dirs: &[PathBuf],
    all_populations: bool,
    head_override: Option<&str>,
    date_override: Option<&str>,
    run_url: Option<&str>,
    title: &str,
    marker: &str,
) -> Result<RenderedPopulationSummary, SoftA64SuitesError> {
    let artifact_dirs = discover_artifact_dirs(results_dirs)?;
    let mut loaded: BTreeMap<(LanguageSuite, SuiteBackend), RenderedSummary> = BTreeMap::new();
    for dir in artifact_dirs {
        let (suite, backend, summary) = load_artifact_summary(&dir)?;
        if loaded.insert((suite, backend), summary).is_some() {
            return Err(SoftA64SuitesError::Invalid(format!(
                "duplicate language-suite artifact for ({}, {})",
                backend.as_str(),
                suite.ecosystem()
            )));
        }
    }

    let inferred_heads: BTreeSet<&str> = loaded
        .values()
        .map(|s| s.head.as_str())
        .filter(|h| !h.is_empty())
        .collect();
    let effective_head: Option<String> = match head_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => Some(h.to_string()),
        None if inferred_heads.len() == 1 => inferred_heads.into_iter().next().map(str::to_string),
        None => None,
    };
    let date = match date_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => d.to_string(),
        None => utc_today(),
    };

    let ordered_keys: Vec<(LanguageSuite, SuiteBackend)> = if all_populations {
        let mut keys = Vec::with_capacity(LanguageSuite::ALL.len() * SuiteBackend::ALL.len());
        for s in LanguageSuite::ALL {
            for b in SuiteBackend::ALL {
                keys.push((s, b));
            }
        }
        keys
    } else {
        loaded.keys().copied().collect()
    };

    let mut rows = Vec::with_capacity(ordered_keys.len());
    let mut table_lines = String::new();
    let mut caveat_notes: Vec<String> = Vec::new();
    let mut missing_count = 0usize;

    for (suite, backend) in ordered_keys {
        let pop_label = format!("{}, {}", suite.display_name(), backend.population_label());
        if let Some(s) = loaded.get(&(suite, backend)) {
            let rows_cell = if s.rows_with_verdict == s.total_manifest_rows {
                s.total_manifest_rows.to_string()
            } else {
                format!("{}/{}", s.rows_with_verdict, s.total_manifest_rows)
            };
            let median_cell = format_median_cell(s.completed_paired_rows, s.median_completed_ratio);
            let worst_cell = format_worst_cell(s.completed_paired_rows, s.worst_completed_ratio);
            if worst_cell.is_empty() {
                let _ = writeln!(
                    table_lines,
                    "| {pop_label} | {rows_cell} | {} | {} | {} | {median_cell} | | {} |",
                    s.pass, s.fail_abort, s.timeout, s.rows_at_or_under_2x
                );
            } else {
                let _ = writeln!(
                    table_lines,
                    "| {pop_label} | {rows_cell} | {} | {} | {} | {median_cell} | {worst_cell} | {} |",
                    s.pass, s.fail_abort, s.timeout, s.rows_at_or_under_2x
                );
            }
            if s.capped > 0 || s.not_run > 0 || s.shard_crash > 0 {
                caveat_notes.push(format!(
                    "{pop_label}: capped={}, not_run={}, shard_crash={}",
                    s.capped, s.not_run, s.shard_crash
                ));
            }
            rows.push(PopulationSummaryRow {
                backend: backend.as_str().to_string(),
                suite: suite.ecosystem().to_string(),
                population: pop_label,
                present: true,
                total_manifest_rows: Some(s.total_manifest_rows),
                rows_with_verdict: Some(s.rows_with_verdict),
                pass: Some(s.pass),
                fail: Some(s.fail_abort),
                timeout: Some(s.timeout),
                skip: Some(s.skip),
                capped: Some(s.capped),
                not_run: Some(s.not_run),
                shard_crash: Some(s.shard_crash),
                completed_paired_rows: Some(s.completed_paired_rows),
                median_completed_ratio: s.median_completed_ratio,
                worst_completed_ratio: s.worst_completed_ratio,
                rows_at_or_under_2x: Some(s.rows_at_or_under_2x),
                head: (!s.head.is_empty()).then(|| s.head.clone()),
            });
        } else {
            missing_count += 1;
            let _ = writeln!(
                table_lines,
                "| {pop_label} | missing (run failed or not uploaded) | | | | | | |"
            );
            rows.push(PopulationSummaryRow {
                backend: backend.as_str().to_string(),
                suite: suite.ecosystem().to_string(),
                population: pop_label,
                present: false,
                total_manifest_rows: None,
                rows_with_verdict: None,
                pass: None,
                fail: None,
                timeout: None,
                skip: None,
                capped: None,
                not_run: None,
                shard_crash: None,
                completed_paired_rows: None,
                median_completed_ratio: None,
                worst_completed_ratio: None,
                rows_at_or_under_2x: None,
                head: None,
            });
        }
    }

    let mut markdown = String::new();
    if let Some(ref head) = effective_head {
        let short_head: String = head.chars().take(10).collect();
        let _ = writeln!(markdown, "**{title} `{short_head}` ({date})**\n");
    } else {
        let _ = writeln!(markdown, "**{title} ({date})**\n");
    }
    let _ = writeln!(
        markdown,
        "| Population | Rows | Pass | Fail | Timeout | Median guest/Docker | Worst | Rows at or under 2x |"
    );
    let _ = writeln!(markdown, "|---|---:|---:|---:|---:|---:|---:|---:|");
    markdown.push_str(&table_lines);

    let mut footer = Vec::new();
    if let Some(url) = run_url.map(str::trim).filter(|s| !s.is_empty()) {
        footer.push(format!("- **Run**: {url}"));
    }
    if let Some(ref head) = effective_head {
        footer.push(format!("- **HEAD**: `{head}`"));
    }
    if !caveat_notes.is_empty() {
        footer.push(format!(
            "- **Incomplete/capped populations**: {}",
            caveat_notes.join("; ")
        ));
    }
    if missing_count > 0 {
        footer.push(format!(
            "- **Missing populations**: {missing_count} expected population(s) produced no results artifact"
        ));
    }
    if !footer.is_empty() {
        let _ = writeln!(markdown);
        for line in footer {
            let _ = writeln!(markdown, "{line}");
        }
    }
    if !marker.trim().is_empty() {
        let _ = writeln!(markdown, "\n{marker}");
    }

    let report = PopulationSummaryReport {
        title: title.to_string(),
        date,
        head: effective_head,
        run_url: run_url.map(str::to_string),
        marker: marker.to_string(),
        rows,
    };

    Ok(RenderedPopulationSummary { markdown, report })
}

fn run_summarize(
    args: SummarizeArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), SoftA64SuitesError> {
    let rendered = summarize_results(
        &args.results_dirs,
        args.all_populations,
        args.head.as_deref(),
        args.date.as_deref(),
        args.run_url.as_deref(),
        &args.title,
        &args.marker,
    )?;
    if let Some(out_md) = args.out_md {
        if let Some(parent) = out_md.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| SoftA64SuitesError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        std::fs::write(&out_md, &rendered.markdown).map_err(|source| SoftA64SuitesError::Io {
            path: out_md,
            source,
        })?;
    }
    if let Some(out_json) = args.out_json {
        if let Some(parent) = out_json.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| SoftA64SuitesError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let encoded = serde_json::to_vec_pretty(&rendered.report).map_err(|source| {
            SoftA64SuitesError::Json {
                path: out_json.clone(),
                source,
            }
        })?;
        std::fs::write(&out_json, encoded).map_err(|source| SoftA64SuitesError::Io {
            path: out_json,
            source,
        })?;
    }
    writer
        .write_all(rendered.markdown.as_bytes())
        .map_err(|source| SoftA64SuitesError::Io {
            path: PathBuf::from("<stdout>"),
            source,
        })?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct IssueCommentAuthor {
    pub login: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct IssueComment {
    pub id: u64,
    #[serde(default)]
    pub user: Option<IssueCommentAuthor>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentUpsertTarget {
    Create,
    Update { comment_id: u64 },
}

pub fn validate_publish_request(
    repo: &str,
    issue: u64,
    marker: &str,
    author: &str,
    body: &str,
) -> Result<(), SoftA64SuitesError> {
    let mut parts = repo.split('/');
    let owner = parts.next().unwrap_or_default();
    let name = parts.next().unwrap_or_default();
    if owner.is_empty()
        || name.is_empty()
        || parts.next().is_some()
        || repo.chars().any(char::is_whitespace)
    {
        return Err(SoftA64SuitesError::Invalid(format!(
            "--repo must be in owner/repo format, got {repo:?}"
        )));
    }
    if issue == 0 {
        return Err(SoftA64SuitesError::Invalid(
            "--issue must be a positive GitHub issue number".into(),
        ));
    }
    if marker.trim().is_empty() {
        return Err(SoftA64SuitesError::Invalid(
            "--marker must not be empty".into(),
        ));
    }
    if author.trim().is_empty() {
        return Err(SoftA64SuitesError::Invalid(
            "--author must not be empty".into(),
        ));
    }
    if !body.contains(marker) {
        return Err(SoftA64SuitesError::Invalid(format!(
            "comment body does not contain marker {marker:?}; refusing to post an un-updatable comment"
        )));
    }
    Ok(())
}

pub fn parse_paginated_comments(raw: &str) -> Result<Vec<IssueComment>, SoftA64SuitesError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let pages: Vec<Vec<IssueComment>> =
        serde_json::from_str(raw).map_err(|source| SoftA64SuitesError::Json {
            path: PathBuf::from("<gh-api-comments>"),
            source,
        })?;
    Ok(pages.into_iter().flatten().collect())
}

pub fn select_marker_comment(
    comments: &[IssueComment],
    marker: &str,
    author: &str,
) -> Result<CommentUpsertTarget, SoftA64SuitesError> {
    if marker.trim().is_empty() {
        return Err(SoftA64SuitesError::Invalid(
            "marker must not be empty".into(),
        ));
    }
    if author.trim().is_empty() {
        return Err(SoftA64SuitesError::Invalid(
            "author must not be empty".into(),
        ));
    }
    let matches: Vec<u64> = comments
        .iter()
        .filter(|c| c.user.as_ref().is_some_and(|u| u.login == author))
        .filter(|c| c.body.as_deref().is_some_and(|b| b.contains(marker)))
        .map(|c| c.id)
        .collect();
    match matches.as_slice() {
        [] => Ok(CommentUpsertTarget::Create),
        [id] => Ok(CommentUpsertTarget::Update { comment_id: *id }),
        many => {
            let ids: Vec<String> = many.iter().map(u64::to_string).collect();
            Err(SoftA64SuitesError::Invalid(format!(
                "found {} comments by {author:?} containing marker {marker:?} (ids: {}); refusing ambiguous edit",
                many.len(),
                ids.join(", ")
            )))
        }
    }
}

fn gh_api_json_stdin(
    method: &str,
    endpoint: &str,
    payload: &serde_json::Value,
) -> Result<String, SoftA64SuitesError> {
    let encoded = serde_json::to_vec(payload).map_err(|source| SoftA64SuitesError::Json {
        path: PathBuf::from("<gh-api-payload>"),
        source,
    })?;
    let mut child = Command::new("gh")
        .args(["api", "--method", method, endpoint, "--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| {
            SoftA64SuitesError::Command(command::CommandError::Spawn {
                program: "gh".into(),
                source,
            })
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&encoded)
            .map_err(|source| SoftA64SuitesError::Io {
                path: PathBuf::from("<gh-stdin>"),
                source,
            })?;
    }
    let output = child.wait_with_output().map_err(|source| {
        SoftA64SuitesError::Command(command::CommandError::Spawn {
            program: "gh".into(),
            source,
        })
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(SoftA64SuitesError::Command(
            command::CommandError::NonZeroExit {
                program: "gh".into(),
                status: output.status,
                stdout,
                stderr,
            },
        ));
    }
    Ok(stdout)
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishCommentResult {
    pub action: String,
    pub repo: String,
    pub issue: u64,
    pub comment_id: Option<u64>,
    pub dry_run: bool,
}

fn run_publish_comment(
    args: PublishCommentArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), SoftA64SuitesError> {
    let body =
        std::fs::read_to_string(&args.body_file).map_err(|source| SoftA64SuitesError::Io {
            path: args.body_file.clone(),
            source,
        })?;
    validate_publish_request(&args.repo, args.issue, &args.marker, &args.author, &body)?;

    let list_endpoint = format!(
        "repos/{}/issues/{}/comments?per_page=100",
        args.repo, args.issue
    );
    let listed =
        command::run_checked("gh", ["api", "--paginate", "--slurp", &list_endpoint], None)?;
    let comments = parse_paginated_comments(&listed.stdout)?;
    let target = select_marker_comment(&comments, &args.marker, &args.author)?;

    let result = if args.dry_run {
        match target {
            CommentUpsertTarget::Create => PublishCommentResult {
                action: "create".into(),
                repo: args.repo,
                issue: args.issue,
                comment_id: None,
                dry_run: true,
            },
            CommentUpsertTarget::Update { comment_id } => PublishCommentResult {
                action: "update".into(),
                repo: args.repo,
                issue: args.issue,
                comment_id: Some(comment_id),
                dry_run: true,
            },
        }
    } else {
        let payload = serde_json::json!({ "body": body });
        match target {
            CommentUpsertTarget::Create => {
                let endpoint = format!("repos/{}/issues/{}/comments", args.repo, args.issue);
                let resp = gh_api_json_stdin("POST", &endpoint, &payload)?;
                let created_id = serde_json::from_str::<serde_json::Value>(&resp)
                    .ok()
                    .and_then(|v| v["id"].as_u64());
                PublishCommentResult {
                    action: "create".into(),
                    repo: args.repo,
                    issue: args.issue,
                    comment_id: created_id,
                    dry_run: false,
                }
            }
            CommentUpsertTarget::Update { comment_id } => {
                let endpoint = format!("repos/{}/issues/comments/{comment_id}", args.repo);
                let _ = gh_api_json_stdin("PATCH", &endpoint, &payload)?;
                PublishCommentResult {
                    action: "update".into(),
                    repo: args.repo,
                    issue: args.issue,
                    comment_id: Some(comment_id),
                    dry_run: false,
                }
            }
        }
    };

    let json =
        serde_json::to_string_pretty(&result).map_err(|source| SoftA64SuitesError::Json {
            path: PathBuf::from("<stdout>"),
            source,
        })?;
    writeln!(writer, "{json}").map_err(|source| SoftA64SuitesError::Io {
        path: PathBuf::from("<stdout>"),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_manifest() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/conformance/suites.toml")
    }

    fn repo_timings() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/conformance/oracle-cache.timings.jsonl")
    }

    #[test]
    fn plan_validates_all_three_suites_against_real_manifest() {
        let manifest = repo_manifest();
        let timings = repo_timings();
        let go = build_plan(&manifest, &timings, LanguageSuite::Go, "", None).expect("go plan");
        assert_eq!(go.total_manifest_rows, 194);
        assert_eq!(go.selected_rows.len(), 194);
        assert_eq!(go.shard_count, DEFAULT_GO_SHARDS);
        assert_eq!(go.shards, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(!go.filtered);
        assert_eq!(go.soft_duration_scale, SOFT_A64_DURATION_SCALE);
        assert!(go.expected_max_shard_s <= SHARD_TARGET_DURATION_S);

        let cpy = build_plan(&manifest, &timings, LanguageSuite::Cpython, "", None)
            .expect("cpython plan");
        assert_eq!(cpy.total_manifest_rows, 438);
        assert!(
            cpy.shard_count > DEFAULT_CPYTHON_SHARDS && cpy.shard_count <= MAX_AUTO_SHARDS,
            "calibrated model must raise CPython shards above 12 (got {})",
            cpy.shard_count
        );
        assert_eq!(cpy.registry_port, 5050);
        assert!(cpy.expected_max_shard_s <= SHARD_TARGET_DURATION_S);

        let node =
            build_plan(&manifest, &timings, LanguageSuite::Node, "", None).expect("node plan");
        assert_eq!(node.total_manifest_rows, 3);
        assert_eq!(node.shard_count, 1);
        assert_eq!(node.extra_build_args, "--build-arg NODE_PREBUILT=1");
        assert!(node.expected_max_shard_s <= SHARD_TARGET_DURATION_S);
    }

    #[test]
    fn plan_scales_shard_count_from_oracle_timings_to_fit_job_limit() {
        let manifest = repo_manifest();
        let timings = repo_timings();
        for suite in [
            LanguageSuite::Go,
            LanguageSuite::Cpython,
            LanguageSuite::Node,
        ] {
            let plan = build_plan(&manifest, &timings, suite, "", None).expect("plan");
            assert!(
                plan.expected_max_shard_s < SHARD_JOB_LIMIT_S,
                "{}: expected max shard {}s must fit under {}s job limit",
                plan.suite,
                plan.expected_max_shard_s,
                SHARD_JOB_LIMIT_S
            );
        }

        // Synthetic heavy timings: 60 rows of 10s oracle each => per-row cost
        // 228 + 10 = 238s, total ~14,310s (238.5m) on 1 shard, ~7,170s (119.5m)
        // on 2 shards <= 7,200s target.
        let rows: Vec<String> = (0..60).map(|i| format!("row-{i:02}")).collect();
        let synthetic_timings: BTreeMap<String, u64> =
            rows.iter().map(|r| (r.clone(), 10_000)).collect();
        let (shards, expected_s) = plan_shard_count(
            &rows,
            &synthetic_timings,
            1,
            MAX_AUTO_SHARDS,
            ROW_SETUP_S,
            SOFT_A64_DURATION_SCALE,
        );
        assert_eq!(shards, 2);
        assert_eq!(expected_s, SHARD_SETUP_S + 30 * (ROW_SETUP_S + 10));
    }

    #[test]
    fn plan_for_x86_backends_emits_amd64_platform_build_args_and_lanes() {
        let manifest = repo_manifest();
        let timings = repo_timings();

        let kvm_go = build_plan_for_backend(
            &manifest,
            &timings,
            SuiteBackend::KvmX86,
            LanguageSuite::Go,
            "",
            None,
        )
        .expect("kvm-x86 go plan");
        assert_eq!(kvm_go.backend, "kvm-x86");
        assert_eq!(kvm_go.lane, "kvm-local");
        assert_eq!(kvm_go.docker_platform, "linux/amd64");
        assert_eq!(kvm_go.default_timeout_scale, "1.0");
        assert_eq!(kvm_go.extra_build_args, "--build-arg GOARCH=amd64");
        assert_eq!(kvm_go.shard_count, DEFAULT_GO_SHARDS);

        let soft_cpy = build_plan_for_backend(
            &manifest,
            &timings,
            SuiteBackend::SoftX86,
            LanguageSuite::Cpython,
            "",
            None,
        )
        .expect("soft-x86 cpython plan");
        assert_eq!(soft_cpy.backend, "soft-x86");
        assert_eq!(soft_cpy.lane, "soft-x86");
        assert_eq!(soft_cpy.docker_platform, "linux/amd64");
        assert_eq!(soft_cpy.default_timeout_scale, "2.0");
        assert_eq!(
            soft_cpy.extra_build_args,
            "--build-arg CPYTHON_BASE_DIGEST=sha256:cfdcc988c45d6a933e0ec3fd9ce46e6f78174d3f082eea8f2f4d6f1f72f32b89"
        );

        let kvm_node = build_plan_for_backend(
            &manifest,
            &timings,
            SuiteBackend::KvmX86,
            LanguageSuite::Node,
            "",
            None,
        )
        .expect("kvm-x86 node plan");
        assert_eq!(kvm_node.extra_build_args, "--build-arg NODE_PREBUILT=1");
    }

    #[test]
    fn plan_filters_rows_deduplicates_clamps_shards_and_rejects_unknown() {
        let manifest = repo_manifest();
        let timings = repo_timings();
        let filtered = build_plan(
            &manifest,
            &timings,
            LanguageSuite::Go,
            "go-archive_tar, go-bufio go-archive_tar",
            Some(10),
        )
        .expect("filtered plan");
        assert!(filtered.filtered);
        assert_eq!(filtered.selected_rows, vec!["go-archive_tar", "go-bufio"]);
        assert_eq!(filtered.shard_count, 2, "shards clamp to row count");

        let err = build_plan(&manifest, &timings, LanguageSuite::Go, "cpython-json", None)
            .expect_err("wrong ecosystem row must fail");
        assert!(err.to_string().contains("unknown row(s)"));

        let zero = build_plan(&manifest, &timings, LanguageSuite::Node, "", Some(0))
            .expect_err("zero shards must fail");
        assert!(zero.to_string().contains("at least 1"));
    }

    #[test]
    fn render_table_produces_3535_format_counts_and_pathological_ratios() {
        let dir = tempfile::tempdir().expect("tempdir");
        let jsonl = dir.path().join("merged.jsonl");
        let lines = [
            serde_json::json!({
                "name": "go-archive_tar",
                "verdict": "incomplete",
                "carrick": { "result": "success", "totals": { "passed": 98, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 98, "failed": 0, "skipped": 0 } },
                "perf": { "carrick_ms": 8000, "oracle_ms": 400, "carrick_to_oracle_ratio": 20.0 },
                "carrick_run_id": "sb-1-c00"
            }),
            serde_json::json!({
                "name": "go-runtime_debug",
                "verdict": "incomplete",
                "carrick": { "result": "failure", "totals": { "passed": 8, "failed": 1, "skipped": 1 } },
                "docker": { "result": "success", "totals": { "passed": 9, "failed": 0, "skipped": 1 } },
                "perf": { "carrick_ms": 5800, "oracle_ms": 600, "carrick_to_oracle_ratio": 9.67 },
                "carrick_run_id": "sb-1-c01"
            }),
            serde_json::json!({
                "name": "go-syscall",
                "verdict": "hung",
                "carrick": { "result": "truncated", "totals": { "passed": 4, "failed": 2, "skipped": 5 } },
                "docker": { "result": "success", "totals": { "passed": 36, "failed": 0, "skipped": 22 } },
                "perf": { "carrick_ms": 180000, "oracle_ms": 6000 },
                "carrick_run_id": "sb-1-c02"
            }),
            serde_json::json!({
                "name": "go-skiponly",
                "verdict": "match",
                "carrick": { "result": "success", "totals": { "passed": 0, "failed": 0, "skipped": 3 } },
                "docker": { "result": "success", "totals": { "passed": 0, "failed": 0, "skipped": 3 } },
                "perf": { "carrick_ms": 500, "oracle_ms": 500, "carrick_to_oracle_ratio": 1.0 },
                "carrick_run_id": "sb-1-c03"
            }),
            serde_json::json!({
                "name": "go-slow-capped",
                "verdict": "capped",
                "carrick": { "result": "truncated", "totals": { "passed": 2, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 10, "failed": 0, "skipped": 0 } },
                "perf": { "carrick_ms": 60000, "oracle_ms": 2000 },
                "carrick_run_id": "sb-1-c04"
            }),
            serde_json::json!({
                "name": "go-unreached",
                "verdict": "not_run",
                "carrick": { "result": "none", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "docker": { "result": "none", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "carrick_run_id": ""
            }),
        ];
        let body: String = lines
            .iter()
            .map(|v| format!("{}\n", serde_json::to_string(v).expect("json")))
            .collect();
        std::fs::write(&jsonl, body).expect("write jsonl");

        let rendered = render_from_jsonl(
            &jsonl,
            LanguageSuite::Go,
            "ec709f40921b1f0d82e385dad195d121dcf53793",
            "deadbeef",
            "localhost:5005/carrick-go-conformance@sha256:0000",
            Some(194),
        )
        .expect("render");

        assert_eq!(rendered.summary.rows_with_verdict, 5);
        assert_eq!(rendered.summary.pass, 1);
        assert_eq!(rendered.summary.fail_abort, 1);
        assert_eq!(rendered.summary.timeout, 1);
        assert_eq!(rendered.summary.capped, 1);
        assert_eq!(rendered.summary.not_run, 1);
        assert_eq!(rendered.summary.shard_crash, 0);
        assert_eq!(rendered.summary.skip, 1);
        assert_eq!(
            rendered.summary.pathological_rows,
            vec!["go-archive_tar (20.00x)"]
        );
        assert_eq!(rendered.summary.timed_out_rows, vec!["go-syscall"]);
        assert_eq!(rendered.summary.capped_rows, vec!["go-slow-capped"]);
        assert_eq!(rendered.summary.not_run_rows, vec!["go-unreached"]);
        assert!(
            rendered.markdown.contains(
                "| Go, soft AArch64 | `ec709f4092` | 5/194 | 1 | 1 | 1 | 1 | 1 | 0 | 1 |"
            )
        );
        assert!(rendered.markdown.contains(
            "| go-archive_tar | sb-1-c00 | success | incomplete | 8000 | 400 | 20.00x | 98/0/0 | 98/0/0 |"
        ));
        assert!(rendered.markdown.contains(
            "| go-syscall | sb-1-c02 | truncated | hung | 180000 | 6000 | — | 4/2/5 | 36/0/22 |"
        ));
        assert!(rendered.markdown.contains(
            "| go-slow-capped | sb-1-c04 | capped | capped | 60000 | 2000 | — | 2/0/0 | 10/0/0 |"
        ));
        assert!(
            rendered.markdown.contains(
                "| go-unreached | — | not run (job limit) | not_run | — | — | — | — | — |"
            )
        );
    }

    #[test]
    fn write_rootfs_map_rewrites_root_and_binds_pin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let extracted = dir.path().join("extracted");
        std::fs::create_dir(&extracted).expect("mkdir");
        let meta = dir.path().join("meta.json");
        std::fs::write(
            &meta,
            r#"{"root":"/old/path","image_digest":"sha256:abcd","env":["PATH=/bin"],"entrypoint":[],"cmd":["sh"],"workdir":"/"}"#,
        )
        .expect("write meta");
        let out = dir.path().join("map.json");
        run_write_rootfs_map(WriteRootfsMapArgs {
            image_pin: "localhost:5050/cpython-test@sha256:abcd".into(),
            meta,
            root_dir: extracted.clone(),
            out: out.clone(),
        })
        .expect("write map");
        let parsed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&out).expect("read")).expect("json");
        assert_eq!(
            parsed["localhost:5050/cpython-test@sha256:abcd"]["root"],
            extracted.to_string_lossy().as_ref()
        );
    }

    #[test]
    fn plan_predicted_max_matches_run_47301409812_observed_within_20_percent() {
        let manifest = repo_manifest();
        let timings = repo_timings();
        let plan = build_plan(&manifest, &timings, LanguageSuite::Cpython, "", Some(12))
            .expect("cpython 12-shard plan");
        let observed_max_s: f64 = 10_814.0;
        let observed_completed_max_s: f64 = 9_666.0;
        let pred_s = plan.expected_max_shard_s as f64;
        let rel_err_max = (pred_s - observed_max_s).abs() / observed_max_s;
        let rel_err_completed =
            (pred_s - observed_completed_max_s).abs() / observed_completed_max_s;
        assert!(
            rel_err_max <= 0.20,
            "predicted max shard {pred_s:.0}s must be within 20% of observed max {observed_max_s:.0}s (err {:.1}%)",
            rel_err_max * 100.0
        );
        assert!(
            rel_err_completed <= 0.20,
            "predicted max shard {pred_s:.0}s must be within 20% of observed completed max {observed_completed_max_s:.0}s (err {:.1}%)",
            rel_err_completed * 100.0
        );
    }

    #[test]
    fn render_table_reports_shard_crash_distinct_from_not_run_and_names_shard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let jsonl = dir.path().join("merged.jsonl");
        let lines = [
            serde_json::json!({
                "name": "cpython-crashed-row",
                "verdict": "shard_crash",
                "carrick": { "result": "none", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "docker": { "result": "none", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "new_diffs": ["shard crash (shard 3/12)"],
                "carrick_run_id": ""
            }),
            serde_json::json!({
                "name": "cpython-cancelled-row",
                "verdict": "not_run",
                "carrick": { "result": "none", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "docker": { "result": "none", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "new_diffs": ["not run (job limit)"],
                "carrick_run_id": ""
            }),
        ];
        let body: String = lines
            .iter()
            .map(|v| format!("{}\n", serde_json::to_string(v).expect("json")))
            .collect();
        std::fs::write(&jsonl, body).expect("write jsonl");

        let rendered = render_from_jsonl(
            &jsonl,
            LanguageSuite::Cpython,
            "ec709f40921b1f0d82e385dad195d121dcf53793",
            "deadbeef",
            "localhost:5050/cpython-test@sha256:0000",
            Some(2),
        )
        .expect("render");

        assert_eq!(rendered.summary.rows_with_verdict, 0);
        assert_eq!(rendered.summary.fail_abort, 0);
        assert_eq!(rendered.summary.not_run, 1);
        assert_eq!(rendered.summary.hung, 0);
        assert_eq!(rendered.summary.incomplete, 2);
        assert_eq!(rendered.summary.divergent, 0);
        assert!(
            rendered
                .markdown
                .contains("hung: 0, incomplete: 2, divergent: 0")
        );
        assert!(rendered.markdown.contains("shard crash (shard 3/12)"));
        assert!(rendered.markdown.contains("Shard crash"));
    }

    #[test]
    fn render_table_exits_nonzero_on_hung_or_timeout_after_writing_all_outputs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hung_jsonl = dir.path().join("with-hung.jsonl");
        let hung_lines = [
            serde_json::json!({
                "name": "cpython-test_ok",
                "verdict": "match",
                "carrick": { "result": "success", "totals": { "passed": 5, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 5, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-1-c00"
            }),
            serde_json::json!({
                "name": "cpython-test_hung",
                "verdict": "hung",
                "carrick": { "result": "truncated", "totals": { "passed": 1, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 10, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-1-c01"
            }),
            serde_json::json!({
                "name": "cpython-test_incomplete",
                "verdict": "incomplete",
                "carrick": { "result": "success", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 4, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-1-c02"
            }),
            serde_json::json!({
                "name": "cpython-test_diff",
                "verdict": "diff",
                "carrick": { "result": "failure", "totals": { "passed": 3, "failed": 1, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 4, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-1-c03"
            }),
        ];
        let body: String = hung_lines
            .iter()
            .map(|v| format!("{}\n", serde_json::to_string(v).expect("json")))
            .collect();
        std::fs::write(&hung_jsonl, body).expect("write hung jsonl");

        let out_hung = dir.path().join("out-hung");
        let mut stdout = Vec::new();
        let err = run(
            dir.path(),
            SoftA64SuitesArgs {
                command: SoftA64SuitesCommand::RenderTable(RenderTableArgs {
                    jsonl: hung_jsonl,
                    backend: SuiteBackend::SoftX86,
                    suite: LanguageSuite::Cpython,
                    head: "0123456789abcdef0123456789abcdef01234567".into(),
                    carrick_sha256: "deadbeef".into(),
                    image_pin: "localhost:5050/cpython-test@sha256:0000".into(),
                    total_manifest_rows: Some(4),
                    out_dir: out_hung.clone(),
                }),
            },
            &mut stdout,
        )
        .expect_err("hung row must fail render-table");
        assert!(
            matches!(err, SoftA64SuitesError::HungRows { count: 1, .. }),
            "expected HungRows(1), got {err:?}"
        );
        // All outputs must still be written before exiting non-zero so CI uploads them.
        let md = std::fs::read_to_string(out_hung.join("row-table.md")).expect("row-table.md");
        assert!(md.contains("hung: 1, incomplete: 1, divergent: 1"), "{md}");
        assert!(out_hung.join("row-table.tsv").is_file());
        assert!(out_hung.join("summary.json").is_file());
        assert!(!stdout.is_empty());

        // Timeout verdict also fails render-table after writing outputs.
        let timeout_jsonl = dir.path().join("with-timeout.jsonl");
        let timeout_row = serde_json::json!({
            "name": "cpython-test_timeout",
            "verdict": "timeout",
            "carrick": { "result": "truncated", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
            "docker": { "result": "success", "totals": { "passed": 2, "failed": 0, "skipped": 0 } },
            "carrick_run_id": "sb-2-c00"
        });
        std::fs::write(
            &timeout_jsonl,
            format!("{}\n", serde_json::to_string(&timeout_row).expect("json")),
        )
        .expect("write timeout jsonl");
        let out_timeout = dir.path().join("out-timeout");
        let mut stdout_timeout = Vec::new();
        let err = run(
            dir.path(),
            SoftA64SuitesArgs {
                command: SoftA64SuitesCommand::RenderTable(RenderTableArgs {
                    jsonl: timeout_jsonl,
                    backend: SuiteBackend::SoftX86,
                    suite: LanguageSuite::Cpython,
                    head: "0123456789abcdef0123456789abcdef01234567".into(),
                    carrick_sha256: "deadbeef".into(),
                    image_pin: "localhost:5050/cpython-test@sha256:0000".into(),
                    total_manifest_rows: Some(1),
                    out_dir: out_timeout.clone(),
                }),
            },
            &mut stdout_timeout,
        )
        .expect_err("timeout row must fail render-table");
        assert!(matches!(err, SoftA64SuitesError::HungRows { count: 1, .. }));
        let md_timeout =
            std::fs::read_to_string(out_timeout.join("row-table.md")).expect("row-table.md");
        assert!(
            md_timeout.contains("hung: 1, incomplete: 0, divergent: 0"),
            "{md_timeout}"
        );

        // Clean fixture (match + capped truncated + incomplete + diff, no hung/timeout) exits 0.
        let clean_jsonl = dir.path().join("no-hung.jsonl");
        let clean_lines = [
            serde_json::json!({
                "name": "cpython-test_ok",
                "verdict": "match",
                "carrick": { "result": "success", "totals": { "passed": 5, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 5, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-3-c00"
            }),
            serde_json::json!({
                "name": "cpython-test_capped",
                "verdict": "capped",
                "carrick": { "result": "truncated", "totals": { "passed": 1, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 5, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-3-c01"
            }),
            serde_json::json!({
                "name": "cpython-test_incomplete",
                "verdict": "incomplete",
                "carrick": { "result": "success", "totals": { "passed": 0, "failed": 0, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 2, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-3-c02"
            }),
            serde_json::json!({
                "name": "cpython-test_diff",
                "verdict": "diff",
                "carrick": { "result": "failure", "totals": { "passed": 1, "failed": 1, "skipped": 0 } },
                "docker": { "result": "success", "totals": { "passed": 2, "failed": 0, "skipped": 0 } },
                "carrick_run_id": "sb-3-c03"
            }),
        ];
        let clean_body: String = clean_lines
            .iter()
            .map(|v| format!("{}\n", serde_json::to_string(v).expect("json")))
            .collect();
        std::fs::write(&clean_jsonl, clean_body).expect("write clean jsonl");
        let out_clean = dir.path().join("out-clean");
        let mut stdout_clean = Vec::new();
        run(
            dir.path(),
            SoftA64SuitesArgs {
                command: SoftA64SuitesCommand::RenderTable(RenderTableArgs {
                    jsonl: clean_jsonl,
                    backend: SuiteBackend::SoftX86,
                    suite: LanguageSuite::Cpython,
                    head: "0123456789abcdef0123456789abcdef01234567".into(),
                    carrick_sha256: "deadbeef".into(),
                    image_pin: "localhost:5050/cpython-test@sha256:0000".into(),
                    total_manifest_rows: Some(4),
                    out_dir: out_clean.clone(),
                }),
            },
            &mut stdout_clean,
        )
        .expect("fixture without hung rows must exit 0");
        let md_clean =
            std::fs::read_to_string(out_clean.join("row-table.md")).expect("row-table.md");
        assert!(
            md_clean.contains("hung: 0, incomplete: 1, divergent: 1"),
            "{md_clean}"
        );
    }

    #[test]
    fn row_outcome_classifies_every_verdict_variant() {
        assert_eq!(
            RowOutcome::classify(RowVerdict::Match, SideOutcome::Success),
            RowOutcome::Matched
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::Capped, SideOutcome::Truncated),
            RowOutcome::Capped
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::Hung, SideOutcome::Truncated),
            RowOutcome::Hung
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::Timeout, SideOutcome::Failure),
            RowOutcome::Hung
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::Diff, SideOutcome::Truncated),
            RowOutcome::Hung
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::Incomplete, SideOutcome::Success),
            RowOutcome::Incomplete
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::NotRun, SideOutcome::None),
            RowOutcome::Incomplete
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::ShardCrash, SideOutcome::None),
            RowOutcome::Incomplete
        );
        assert_eq!(
            RowOutcome::classify(RowVerdict::BudgetKill, SideOutcome::Truncated),
            RowOutcome::Incomplete
        );
        for v in [
            RowVerdict::Diff,
            RowVerdict::Regression,
            RowVerdict::New,
            RowVerdict::CarrickCrash,
            RowVerdict::OracleFail,
        ] {
            assert_eq!(
                RowOutcome::classify(v, SideOutcome::Failure),
                RowOutcome::Divergent
            );
        }
    }

    #[test]
    fn ratio_stats_and_formatting_match_3991_baseline_conventions() {
        let empty = compute_ratio_stats(&[]);
        assert_eq!(empty.median, None);
        assert_eq!(empty.worst, None);
        assert_eq!(empty.at_or_under_2x, 0);
        assert_eq!(format_median_cell(0, empty.median), "—");
        assert_eq!(format_worst_cell(0, empty.worst), "");

        let single_low = compute_ratio_stats(&[62.57]);
        assert_eq!(format_median_cell(1, single_low.median), "62.6x (1 row)");
        assert_eq!(format_worst_cell(1, single_low.worst), "");

        let single_high = compute_ratio_stats(&[117.12]);
        assert_eq!(format_median_cell(1, single_high.median), "117x (1 row)");
        assert_eq!(format_worst_cell(1, single_high.worst), "");

        let odd = compute_ratio_stats(&[2.0, 6.35, 16.05]);
        assert_eq!(odd.at_or_under_2x, 1);
        assert_eq!(format_median_cell(3, odd.median), "6.3x");
        assert_eq!(format_worst_cell(3, odd.worst), "16x");

        let even = compute_ratio_stats(&[10.0, 40.0, 60.22, 438.31]);
        assert_eq!(even.at_or_under_2x, 0);
        assert_eq!(format_median_cell(4, even.median), "50.1x");
        assert_eq!(format_worst_cell(4, even.worst), "438x");

        // Sub-10x worst retains one decimal place.
        assert_eq!(format_worst_cell(2, Some(3.45)), "3.5x");
    }

    #[test]
    fn utc_date_conversion_handles_epoch_leap_day_and_2026_12_12() {
        assert_eq!(format_utc_date(0), "1970-01-01");
        // 2024-02-29 12:00:00 UTC = 1709208000
        assert_eq!(format_utc_date(1_709_208_000), "2024-02-29");
        // 2026-12-12 22:26:25 UTC = 1797114385
        assert_eq!(format_utc_date(1_797_114_385), "2026-12-12");
    }

    fn author(login: &str) -> Option<IssueCommentAuthor> {
        Some(IssueCommentAuthor {
            login: login.into(),
        })
    }

    #[test]
    fn select_marker_comment_distinguishes_absent_single_and_duplicate() {
        let comments = vec![
            IssueComment {
                id: 10,
                user: author(DEFAULT_NIGHTLY_COMMENT_AUTHOR),
                body: Some("ordinary discussion".into()),
            },
            IssueComment {
                id: 20,
                user: author(DEFAULT_NIGHTLY_COMMENT_AUTHOR),
                body: None,
            },
        ];
        assert_eq!(
            select_marker_comment(
                &comments,
                NIGHTLY_SUMMARY_MARKER,
                DEFAULT_NIGHTLY_COMMENT_AUTHOR,
            )
            .expect("create"),
            CommentUpsertTarget::Create
        );

        let mut with_one = comments.clone();
        with_one.push(IssueComment {
            id: 30,
            user: author(DEFAULT_NIGHTLY_COMMENT_AUTHOR),
            body: Some(format!("table\n{NIGHTLY_SUMMARY_MARKER}\n")),
        });
        assert_eq!(
            select_marker_comment(
                &with_one,
                NIGHTLY_SUMMARY_MARKER,
                DEFAULT_NIGHTLY_COMMENT_AUTHOR,
            )
            .expect("update"),
            CommentUpsertTarget::Update { comment_id: 30 }
        );

        let mut with_two = with_one;
        with_two.push(IssueComment {
            id: 40,
            user: author(DEFAULT_NIGHTLY_COMMENT_AUTHOR),
            body: Some(format!("duplicate\n{NIGHTLY_SUMMARY_MARKER}")),
        });
        let err = select_marker_comment(
            &with_two,
            NIGHTLY_SUMMARY_MARKER,
            DEFAULT_NIGHTLY_COMMENT_AUTHOR,
        )
        .expect_err("duplicate marker must be refused");
        assert!(err.to_string().contains("30, 40"), "{err}");
    }

    #[test]
    fn select_marker_comment_ignores_human_and_missing_author_quotes() {
        let human_quote = IssueComment {
            id: 101,
            user: author("reviewer"),
            body: Some(format!(
                "Review note quoting {NIGHTLY_SUMMARY_MARKER} in prose"
            )),
        };
        let ghost_quote = IssueComment {
            id: 102,
            user: None,
            body: Some(format!("Deleted account quoting {NIGHTLY_SUMMARY_MARKER}")),
        };

        // Human/missing-author quotes alone must never be PATCHed -> Create.
        assert_eq!(
            select_marker_comment(
                &[human_quote.clone(), ghost_quote.clone()],
                NIGHTLY_SUMMARY_MARKER,
                DEFAULT_NIGHTLY_COMMENT_AUTHOR,
            )
            .expect("create when only non-bot comments quote marker"),
            CommentUpsertTarget::Create
        );

        // Human quote + missing-author quote + one bot comment -> select the bot comment
        // without treating the human quote as a duplicate.
        let bot_comment = IssueComment {
            id: 202,
            user: author(DEFAULT_NIGHTLY_COMMENT_AUTHOR),
            body: Some(format!("Nightly table\n{NIGHTLY_SUMMARY_MARKER}\n")),
        };
        assert_eq!(
            select_marker_comment(
                &[human_quote, ghost_quote, bot_comment],
                NIGHTLY_SUMMARY_MARKER,
                DEFAULT_NIGHTLY_COMMENT_AUTHOR,
            )
            .expect("select bot comment and ignore human/ghost quotes"),
            CommentUpsertTarget::Update { comment_id: 202 }
        );

        // Blank author must be refused.
        let err = select_marker_comment(&[], NIGHTLY_SUMMARY_MARKER, "   ")
            .expect_err("blank author must fail");
        assert!(
            err.to_string().contains("author must not be empty"),
            "{err}"
        );
    }
}
