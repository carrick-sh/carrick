//! Soft AArch64 language-suite CI helper (#3568).
//!
//! Keeps `.github/workflows/soft-a64-suites.yml` thin by owning:
//! - `plan`: validating `suite` (`go`/`cpython`/`node`), optional `rows`
//!   filter, and shard count against `scripts/conformance/suites.toml`, and
//!   emitting GitHub Actions outputs.
//! - `write-rootfs-map`: binding a pre-exported OCI rootfs directory + metadata
//!   JSON to its digest-pinned image reference for `--lane soft-a64
//!   --soft-rootfs-map`.
//! - `render-table`: rendering the #3535-format summary and per-row tables
//!   (`row-table.md`, `row-table.tsv`, `summary.json`) from a
//!   `carrick-conformance` JSONL report.

use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Default shard counts per full language suite (director, 2026-12-03: org has
/// ~60 concurrent hosted jobs, so 8-12 shards per large suite cuts wall time
/// cleanly without hitting concurrency limits).
pub const DEFAULT_GO_SHARDS: usize = 8;
pub const DEFAULT_CPYTHON_SHARDS: usize = 12;
pub const DEFAULT_NODE_SHARDS: usize = 1;

/// Hard per-row timeout cap (seconds) passed via `--carrick-timeout-cap-s`
/// in `.github/workflows/soft-a64-suites.yml` (#3602). Keeps even a worst-case
/// all-hanging shard (47 CPython rows => 47 min) well below the 180-minute
/// shard job limit while remaining strictly `<=` every manifest `timeout_s`.
pub const DEFAULT_ROW_TIMEOUT_CAP_S: u64 = 60;

/// Completed-row ratio threshold flagged as pathological (AGENTS.md / #3535).
pub const PATHOLOGICAL_RATIO_THRESHOLD: f64 = 5.0;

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
    #[error("{0}")]
    Invalid(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageSuite {
    Go,
    Cpython,
    Node,
}

impl LanguageSuite {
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
    /// Bind an extracted OCI rootfs directory and metadata JSON to a pinned image ref.
    WriteRootfsMap(WriteRootfsMapArgs),
    /// Render the #3535-format summary and row table from a conformance JSONL report.
    RenderTable(RenderTableArgs),
}

#[derive(Args, Debug)]
pub struct PlanArgs {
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
    #[serde(default)]
    timeout_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuitePlan {
    pub suite: String,
    pub total_manifest_rows: usize,
    pub selected_rows: Vec<String>,
    pub filtered: bool,
    pub shard_count: usize,
    pub shards: Vec<usize>,
    pub row_timeout_cap_s: u64,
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
        SoftA64SuitesCommand::WriteRootfsMap(map_args) => run_write_rootfs_map(map_args),
        SoftA64SuitesCommand::RenderTable(render_args) => run_render_table(render_args, writer),
    }
}

pub fn build_plan(
    manifest_path: &Path,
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

    let row_count = selected_rows.len();
    let raw_shards = match shards_override {
        Some(0) => {
            return Err(SoftA64SuitesError::Invalid(
                "--shards must be at least 1".into(),
            ));
        }
        Some(n) => n,
        None if filtered => 1,
        None => suite.default_shards(),
    };
    let shard_count = raw_shards.min(row_count).max(1);
    let shards: Vec<usize> = (1..=shard_count).collect();
    let row_timeout_cap_s = eco_suites
        .iter()
        .filter(|s| s.timeout_s > 0)
        .map(|s| s.timeout_s)
        .min()
        .map_or(DEFAULT_ROW_TIMEOUT_CAP_S, |min_s| {
            DEFAULT_ROW_TIMEOUT_CAP_S.min(min_s)
        });

    Ok(SuitePlan {
        suite: eco.to_string(),
        total_manifest_rows: eco_suites.len(),
        selected_rows,
        filtered,
        shard_count,
        shards,
        row_timeout_cap_s,
        image_tag: spec.image_tag.to_string(),
        registry_port: spec.registry_port,
        dockerfile_dir: spec.dockerfile_dir.to_string(),
        extra_build_args: spec.extra_build_args.to_string(),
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
    let plan = build_plan(&manifest_path, args.suite, &args.rows, args.shards)?;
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
        writeln!(file, "suite={}", plan.suite)
            .and_then(|()| writeln!(file, "total_manifest_rows={}", plan.total_manifest_rows))
            .and_then(|()| writeln!(file, "row_count={}", plan.selected_rows.len()))
            .and_then(|()| writeln!(file, "filtered={}", plan.filtered))
            .and_then(|()| writeln!(file, "shard_count={}", plan.shard_count))
            .and_then(|()| writeln!(file, "shards={shards_json}"))
            .and_then(|()| writeln!(file, "row_timeout_cap_s={}", plan.row_timeout_cap_s))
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
    result: String,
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
    verdict: String,
    carrick: ConformanceSide,
    docker: ConformanceSide,
    #[serde(default)]
    perf: Option<ConformancePerf>,
    #[serde(default)]
    carrick_run_id: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct RenderedSummary {
    pub suite: String,
    pub head: String,
    pub carrick_sha256: String,
    pub image_pin: String,
    pub total_manifest_rows: usize,
    pub rows_with_verdict: usize,
    pub pass: usize,
    pub fail_abort: usize,
    pub timeout: usize,
    pub skip: usize,
    pub completed_paired_rows: usize,
    pub completed_guest_ms: u64,
    pub completed_docker_ms: u64,
    pub completed_aggregate_ratio: Option<f64>,
    pub pathological_rows: Vec<String>,
    pub timed_out_rows: Vec<String>,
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
    let mut skip = 0usize;
    let mut completed_paired_rows = 0usize;
    let mut completed_guest_ms = 0u64;
    let mut completed_docker_ms = 0u64;
    let mut pathological_rows = Vec::new();
    let mut timed_out_rows = Vec::new();

    let mut tsv = String::from(
        "suite\trun_id\tguest_outcome\tcomparison\tguest_ms\tdocker_ms\tcompleted_ratio\tguest_pass_fail_skip\tdocker_pass_fail_skip\n",
    );
    let mut table_rows = String::new();

    for row in &rows {
        let is_timeout =
            row.carrick.result == "truncated" || row.verdict == "timeout" || row.verdict == "hung";
        let is_all_skipped = row.carrick.result == "success"
            && row.carrick.totals.passed == 0
            && row.carrick.totals.failed == 0
            && row.carrick.totals.skipped > 0;

        if is_timeout {
            timeout += 1;
            timed_out_rows.push(row.name.clone());
        } else if is_all_skipped {
            skip += 1;
        } else if row.carrick.result == "success" {
            pass += 1;
        } else {
            fail_abort += 1;
        }

        let guest_ms = row.perf.as_ref().map(|p| p.carrick_ms);
        let docker_ms = row.perf.as_ref().and_then(|p| p.oracle_ms);
        let completed_ratio = if row.carrick.result == "success" && !is_timeout {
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
            if ratio.is_some_and(|r| r > PATHOLOGICAL_RATIO_THRESHOLD) {
                pathological_rows.push(format!("{} ({:.2}x)", row.name, ratio.unwrap_or_default()));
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
        let guest_pfs = format!(
            "{}/{}/{}",
            row.carrick.totals.passed, row.carrick.totals.failed, row.carrick.totals.skipped
        );
        let docker_pfs = format!(
            "{}/{}/{}",
            row.docker.totals.passed, row.docker.totals.failed, row.docker.totals.skipped
        );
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
            row.carrick.result,
            row.verdict,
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
            row.carrick.result,
            row.verdict,
            guest_ms_str,
            docker_ms_str,
            ratio_str,
            guest_pfs,
            docker_pfs
        );
    }

    let total_rows = total_manifest_rows.unwrap_or(rows.len());
    let short_head: String = head.chars().take(10).collect();
    let completed_aggregate_ratio =
        (completed_docker_ms > 0).then_some(completed_guest_ms as f64 / completed_docker_ms as f64);

    let mut markdown = String::new();
    let _ = writeln!(
        markdown,
        "### {}, soft AArch64 (`{short_head}`)\n",
        suite.display_name()
    );
    let _ = writeln!(
        markdown,
        "| Population | Snapshot | Rows with verdict | Pass | Fail/abort | Timeout | Skip |"
    );
    let _ = writeln!(markdown, "| --- | --- | ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        markdown,
        "| {}, soft AArch64 | `{short_head}` | {}/{total_rows} | {pass} | {fail_abort} | {timeout} | {skip} |\n",
        suite.display_name(),
        rows.len()
    );
    let _ = writeln!(markdown, "- **HEAD**: `{head}`");
    let _ = writeln!(markdown, "- **Carrick SHA-256**: `{carrick_sha256}`");
    let _ = writeln!(markdown, "- **Fixture image**: `{image_pin}`");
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

    let summary = RenderedSummary {
        suite: suite.ecosystem().to_string(),
        head: head.to_string(),
        carrick_sha256: carrick_sha256.to_string(),
        image_pin: image_pin.to_string(),
        total_manifest_rows: total_rows,
        rows_with_verdict: rows.len(),
        pass,
        fail_abort,
        timeout,
        skip,
        completed_paired_rows,
        completed_guest_ms,
        completed_docker_ms,
        completed_aggregate_ratio,
        pathological_rows,
        timed_out_rows,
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
    let rendered = render_from_jsonl(
        &args.jsonl,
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_manifest() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/conformance/suites.toml")
    }

    #[test]
    fn plan_validates_all_three_suites_against_real_manifest() {
        let manifest = repo_manifest();
        let go = build_plan(&manifest, LanguageSuite::Go, "", None).expect("go plan");
        assert_eq!(go.total_manifest_rows, 194);
        assert_eq!(go.selected_rows.len(), 194);
        assert_eq!(go.shard_count, DEFAULT_GO_SHARDS);
        assert_eq!(go.shards, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(!go.filtered);

        let cpy = build_plan(&manifest, LanguageSuite::Cpython, "", None).expect("cpython plan");
        assert_eq!(cpy.total_manifest_rows, 438);
        assert_eq!(cpy.shard_count, DEFAULT_CPYTHON_SHARDS);
        assert_eq!(cpy.registry_port, 5050);

        let node = build_plan(&manifest, LanguageSuite::Node, "", None).expect("node plan");
        assert_eq!(node.total_manifest_rows, 3);
        assert_eq!(node.shard_count, 1);
        assert_eq!(node.extra_build_args, "--build-arg NODE_PREBUILT=1");
        assert_eq!(go.row_timeout_cap_s, DEFAULT_ROW_TIMEOUT_CAP_S);
        assert_eq!(cpy.row_timeout_cap_s, DEFAULT_ROW_TIMEOUT_CAP_S);
        assert_eq!(node.row_timeout_cap_s, DEFAULT_ROW_TIMEOUT_CAP_S);
    }

    #[test]
    fn row_timeout_cap_never_loosens_declared_budgets_and_fits_shard_job_limit() {
        let manifest_path = repo_manifest();
        let raw = std::fs::read_to_string(&manifest_path).expect("read manifest");
        let manifest: ManifestFile = toml::from_str(&raw).expect("parse manifest");
        const SHARD_JOB_TIMEOUT_S: u64 = 180 * 60;

        for suite in [
            LanguageSuite::Go,
            LanguageSuite::Cpython,
            LanguageSuite::Node,
        ] {
            let eco = suite.ecosystem();
            let eco_suites: Vec<&ManifestSuite> = manifest
                .suite
                .iter()
                .filter(|s| s.ecosystem == eco)
                .collect();
            let min_declared = eco_suites
                .iter()
                .map(|s| s.timeout_s)
                .min()
                .expect("non-empty ecosystem");
            assert!(
                DEFAULT_ROW_TIMEOUT_CAP_S <= min_declared,
                "{eco}: row cap {}s must not loosen minimum declared timeout {}s",
                DEFAULT_ROW_TIMEOUT_CAP_S,
                min_declared
            );
            let plan = build_plan(&manifest_path, suite, "", None).expect("plan");
            let avg_rows_per_shard = plan.total_manifest_rows.div_ceil(plan.shard_count) as u64;
            assert!(
                avg_rows_per_shard * plan.row_timeout_cap_s < SHARD_JOB_TIMEOUT_S / 2,
                "{eco}: {} rows/shard * {}s exceeds half the shard job limit",
                avg_rows_per_shard,
                plan.row_timeout_cap_s
            );
        }
    }

    #[test]
    fn plan_filters_rows_deduplicates_clamps_shards_and_rejects_unknown() {
        let manifest = repo_manifest();
        let filtered = build_plan(
            &manifest,
            LanguageSuite::Go,
            "go-archive_tar, go-bufio go-archive_tar",
            Some(10),
        )
        .expect("filtered plan");
        assert!(filtered.filtered);
        assert_eq!(filtered.selected_rows, vec!["go-archive_tar", "go-bufio"]);
        assert_eq!(filtered.shard_count, 2, "shards clamp to row count");

        let err = build_plan(&manifest, LanguageSuite::Go, "cpython-json", None)
            .expect_err("wrong ecosystem row must fail");
        assert!(err.to_string().contains("unknown row(s)"));

        let zero = build_plan(&manifest, LanguageSuite::Node, "", Some(0))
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

        assert_eq!(rendered.summary.rows_with_verdict, 4);
        assert_eq!(rendered.summary.pass, 1);
        assert_eq!(rendered.summary.fail_abort, 1);
        assert_eq!(rendered.summary.timeout, 1);
        assert_eq!(rendered.summary.skip, 1);
        assert_eq!(
            rendered.summary.pathological_rows,
            vec!["go-archive_tar (20.00x)"]
        );
        assert_eq!(rendered.summary.timed_out_rows, vec!["go-syscall"]);
        assert!(
            rendered
                .markdown
                .contains("| Go, soft AArch64 | `ec709f4092` | 4/194 | 1 | 1 | 1 | 1 |")
        );
        assert!(rendered.markdown.contains(
            "| go-archive_tar | sb-1-c00 | success | incomplete | 8000 | 400 | 20.00x | 98/0/0 | 98/0/0 |"
        ));
        assert!(rendered.markdown.contains(
            "| go-syscall | sb-1-c02 | truncated | hung | 180000 | 6000 | — | 4/2/5 | 36/0/22 |"
        ));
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
}
