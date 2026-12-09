//! `carrick-conformance` — the unified differential conformance harness.
//!
//! Runs each suite in `scripts/conformance/suites.toml` under `carrick run` AND
//! `docker run` (the Linux oracle), parses both with a per-ecosystem verdict
//! parser, classifies the diff against a committed baseline, writes per-suite
//! JSONL, and (on `--bless`/`--render-matrix`) renders the canonical
//! `docs/support-matrix.md`. A pure orchestrator — it links none of the guest
//! stack; it shells out to the signed `carrick` binary and the `docker` CLI.
//!
//! Invariants: identical trailing argv to both engines; carrick‖docker never
//! overlap (two-phase); every kill is SCOPED to one run-id (no unscoped reap).

use carrick_conformance::argv;
mod closure;
use carrick_conformance::diagnostics;
use carrick_conformance::engine;
mod generate;
mod images;
use carrick_conformance::lane;
use carrick_conformance::manifest;
mod matrix;
mod suiteboard;
use carrick_conformance::oracle;
use carrick_conformance::parsers;
use carrick_conformance::verdict;
use carrick_conformance::{native, shard};

use crate::closure::{ClosurePolicy, validate_closure_reports, validate_closure_selection};
use crate::manifest::{Ecosystem, Manifest, Suite, Tier, Weight};
use crate::verdict::{
    Baseline, CarrickRunFacts, ConfirmReason, PerfSummary, SerialConfirmation, SideSummary,
    SuiteReport, Verdict, classify, classify_closure, classify_suiteboard,
};
use clap::Parser as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

/// Runtime crates whose change should out-date the signed binary (the soft
/// freshness backstop — §4.5). Deliberately NOT all of `crates/`.
const RUNTIME_CRATES: &[&str] = &[
    "carrick-runtime",
    "carrick-vmm-hvf",
    "carrick-vmm-kvm",
    "carrick-vmm-bhyve",
    "carrick-vmm-nvmm",
    "carrick-x86",
    "carrick-host",
    "carrick-host-bsd",
    "carrick-host-linux",
    "carrick-abi",
    "carrick-mem",
    "carrick-guest-mem",
    "carrick-cli",
];

const DEFAULT_MAX_GATING: usize = 50;
const PERF_WARN_RATIO: f64 = 10.0;
const PERF_CRITICAL_RATIO: f64 = 100.0;

#[derive(::clap::Parser, ::core::fmt::Debug)]
#[command(about = "Differential conformance harness (carrick vs docker)")]
struct Args {
    /// Which tier to run: `smoke` (fast gate) or `full` (everything).
    #[arg(long, default_value = "full")]
    tier: String,
    /// Run the strict, baseline-free closure gate: full unfiltered HVF coverage
    /// with no retries or waivers, where every selected suite must MATCH. The
    /// first authoritative discovery may add `--refresh-oracle`; later closure
    /// checkpoints may add `--require-cached-oracle` against its frozen cache.
    #[arg(long)]
    closure: bool,
    /// WHERE the carrick side runs — not which backend it uses; carrick has one
    /// (HVPatch) and no lane selects it. `hvf` (the local signed binary on this
    /// mac, the default, and the owner of the shared baseline), `kvm` (carrick
    /// in the lima guest), `kvm-local` (direct platform-linux carrick on this
    /// host), `bhyve-local` (direct platform-freebsd carrick on this host), or
    /// `nvmm-local` (direct platform-netbsd carrick on this host).
    #[arg(long, default_value = "hvf")]
    lane: String,
    /// lima VM name for `--lane kvm`.
    #[arg(long, default_value = "carrick", env = "LIMA_INSTANCE")]
    lima_vm: String,
    /// Host the lima guest resolves to the mac (for the conformance registry).
    #[arg(long, default_value = "host.lima.internal")]
    lima_gateway: String,
    /// Timeout multiplier for CARRICK runs on the kvm lane (docker oracles and
    /// the hvf lane keep the unscaled suite budget). Nested KVM roughly
    /// doubles toolchain-heavy suites — go-build straddles its 180 s budget at
    /// 1.0, which makes the gate flaky.
    #[arg(long, default_value_t = 2.0)]
    lima_timeout_scale: f64,
    /// Timeout multiplier for direct local lanes (`kvm-local`, `bhyve-local`,
    /// `nvmm-local`, `soft-a64`). Defaults to 1.0 on native hardware lanes;
    /// `soft-a64` refuses to run at 1.0 unless `--allow-unscaled-soft-timeout`
    /// is passed explicitly.
    #[arg(long, env = "CARRICK_CONFORMANCE_LOCAL_TIMEOUT_SCALE")]
    local_timeout_scale: Option<f64>,
    /// Explicitly allow `--lane soft-a64` to run at timeout scale 1.0 (without
    /// this flag, `soft-a64` requires `--local-timeout-scale` > 1.0).
    #[arg(long)]
    allow_unscaled_soft_timeout: bool,
    /// Fast wall-clock budget for each Carrick run. A cached Docker duration
    /// may raise this to 2x oracle + 2s so intentionally slow Linux cases stay
    /// measurable. Docker keys and declared suite budgets are unchanged.
    #[arg(long, default_value_t = 5, env = "CARRICK_CONFORMANCE_FAST_TIMEOUT_S")]
    carrick_fast_timeout_s: u64,
    /// Optional hard ceiling for every Carrick deadline. Zero explicitly uses
    /// each suite's declared budget for a deliberate long-run investigation.
    #[arg(long, env = "CARRICK_CONFORMANCE_TIMEOUT_CAP_S")]
    carrick_timeout_cap_s: Option<u64>,
    /// Filter to these ecosystems (repeatable): cpython|go|node|ltp.
    #[arg(long)]
    ecosystem: Vec<String>,
    /// Select named language census slices (repeatable, union).
    #[arg(long, value_enum)]
    slice: Vec<suiteboard::Slice>,
    /// Run N independent census samples with the declared suite deadlines.
    /// Census runs require cached Docker oracles and write a suiteboard receipt.
    #[arg(long)]
    runs: Option<std::num::NonZeroUsize>,
    /// TOML mapping from manifest image tags to published digest references.
    #[arg(long)]
    suiteboard_images: Option<PathBuf>,
    /// Linked production EL1 ELF for `--lane soft-a64`.
    #[arg(long)]
    el1_elf: Option<PathBuf>,
    /// Optional pre-exported `{ "<image-ref>": NativeRootfs }` JSON map for
    /// `--lane soft-a64` (avoids touching Docker or a registry during Carrick shards).
    #[arg(long)]
    soft_rootfs_map: Option<PathBuf>,
    /// Filter to these suite names (repeatable).
    #[arg(long)]
    suite: Vec<String>,
    #[arg(long, default_value = "scripts/conformance/suites.toml")]
    manifest: PathBuf,
    #[arg(long, default_value = "scripts/conformance/baseline.jsonl")]
    baseline: PathBuf,
    /// Additional baseline UNIONed onto `--baseline` before classification: a
    /// divergence is excused iff it matches the shared baseline OR this overlay.
    /// DEFAULT IS LANE-DERIVED (`baseline.<lane>.jsonl` next to `--baseline`):
    /// the kvm/bhyve/nvmm bring-up lanes each carry their OWN overlay (starts
    /// empty) so every lane-only divergence is a gap until proven environmental,
    /// and the mature hvf lane carries NO overlay (it IS the shared ground
    /// truth). Pass an explicit path to override the lane-derived default;
    /// absent/empty -> no-op.
    #[arg(long)]
    baseline_overlay: Option<PathBuf>,
    /// Where to write this run's per-suite results. Defaults to a path derived
    /// from lane/tier/filtering (see [`default_results_path`]) so a cheap run
    /// cannot destroy an expensive one's data.
    #[arg(long)]
    jsonl: Option<PathBuf>,
    /// Directory for bounded per-row failure transcript artifacts (last 64 KiB
    /// of stdout and stderr, exit/signal, `CARRICK_LAST_FATAL`, and refusals).
    /// Defaults to `<results-dir>/transcripts` whenever `--shard` is used.
    #[arg(long, value_name = "DIR")]
    transcript_dir: Option<PathBuf>,
    /// Write a merged Markdown failure-diagnostics summary (`failures.md`:
    /// row, status, first error line, top refusals) to this path. Defaults to
    /// `<results-dir>/failures.md` during `--merge-shards`.
    #[arg(long, value_name = "PATH")]
    failures_md: Option<PathBuf>,
    /// Rewrite baseline.jsonl + support-matrix.md from this run (guarded).
    #[arg(long)]
    bless: bool,
    /// Render docs/support-matrix.md from the latest results.jsonl and exit.
    #[arg(long)]
    render_matrix: bool,
    /// Verify docs/support-matrix.md matches a fresh render of the checked-in
    /// `--baseline`, exiting non-zero if it has drifted. Writes nothing to disk.
    /// Deterministic and fast (no conformance run) — the `just ci` drift gate
    /// that keeps the committed matrix in sync with the blessed baseline.
    #[arg(long)]
    check_matrix: bool,
    /// Print the planned carrick + docker argv for each suite, run nothing.
    #[arg(long)]
    dry_run: bool,
    /// Regenerate the manifest (suites.toml) for full coverage by enumerating
    /// every module per ecosystem via docker, then exit. With --dry-run, print
    /// counts only and do not write.
    #[arg(long)]
    generate_suites: bool,
    /// Total suite worker threads. Defaults to host parallelism minus two,
    /// capped at eight for unattended runs; explicit values are honored.
    #[arg(long, env = "CARRICK_CONFORMANCE_WORKERS")]
    workers: Option<usize>,
    /// Maximum concurrent CPython suites marked `weight = "heavy"`. Defaults
    /// to min(workers, 4); other heavy ecosystems remain serialized.
    #[arg(long, env = "CARRICK_CONFORMANCE_CPYTHON_WORKERS")]
    cpython_workers: Option<usize>,
    /// Retry-on-flake: re-run each gating suite up to N times (carrick only,
    /// reusing the cached oracle), adopting the first non-gating attempt. This is
    /// opt-in for targeted flaky-suite investigations; a broad red gate should be
    /// triaged, not retried suite-by-suite. 0 disables.
    #[arg(long, default_value = "0", env = "CARRICK_CONFORMANCE_FLAKE_RETRIES")]
    flake_retries: usize,
    /// Abort once MORE than this many gating verdicts are observed. Cached
    /// oracle verdicts can stop phase 1 early; uncached/refresh runs check after
    /// classification. Use --force for an exhaustive run.
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_GATING,
        env = "CARRICK_CONFORMANCE_MAX_GATING"
    )]
    max_gating: usize,
    /// Force an exhaustive run even when the fail-fast threshold is exceeded.
    #[arg(long)]
    force: bool,
    #[arg(long, default_value = "target/release/carrick")]
    carrick_bin: PathBuf,
    /// Committed docker-oracle cache (parsed results, one JSONL line per suite).
    /// Docker is run only for suites whose determinant key is absent here — so a
    /// routine gate executes ONLY carrick and diffs against the cached oracle.
    #[arg(long, default_value = "scripts/conformance/oracle-cache.jsonl")]
    oracle_cache: PathBuf,
    /// Linux oracle authority. Native requires local x86_64 Linux/KVM.
    #[arg(long, value_enum, default_value = "docker")]
    oracle: lane::OracleBackend,
    /// Deterministic longest-first partition, 1-based i/N.
    #[arg(long)]
    shard: Option<String>,
    /// Merge shard reports with identical execution headers, then exit.
    #[arg(long, num_args = 1..)]
    merge_shards: Vec<PathBuf>,
    /// Accept partial or missing shard files in `--merge-shards`, emitting
    /// `not_run` ("not run (job limit)") only for shards with no terminal
    /// sentinel that are listed in `--cancelled-shard`, and `shard_crash`
    /// (gating, naming the shard) for every other missing row.
    #[arg(long)]
    allow_partial_shards: bool,
    /// 1-based shard index reported as `cancelled` by the CI runner (repeatable
    /// or comma-separated; requires `--merge-shards --allow-partial-shards`).
    /// Missing rows from a shard without a sentinel are classified as
    /// `not_run` ("not run (job limit)") ONLY for shards listed here; all other
    /// missing rows become `shard_crash`.
    #[arg(long = "cancelled-shard", value_delimiter = ',')]
    cancelled_shards: Vec<usize>,
    /// Ignore the oracle cache: re-run docker for every selected suite and
    /// overwrite their cached results (use after rebuilding an image's contents).
    #[arg(long)]
    refresh_oracle: bool,
    /// Bless even though these suites TIMED OUT or CRASHED (repeatable).
    ///
    /// A timeout normally blocks a bless because there is no measured result to
    /// bless. This is the deliberate, named exception for a KNOWN hang that we
    /// are choosing to carry rather than let it hold the whole lane hostage.
    ///
    /// An allow-listed suite is NOT written to the baseline/overlay: recording
    /// its timeout as the expected verdict would make a future run's identical
    /// hang compare MATCH and silently stop gating. Leaving it unblessed means
    /// it keeps failing against the shared baseline until it is actually fixed,
    /// so every subsequent bless must name it again — the acknowledgement is
    /// explicit and repeated, never inherited silently.
    #[arg(long = "allow-hang", value_name = "SUITE")]
    allow_hang: Vec<String>,
    /// Bless from a COMPLETED run's results jsonl instead of re-running the gate.
    ///
    /// The bless is a pure function of a full run's reports, so a finished run
    /// should not have to be repeated (hours) just to record it. Every
    /// full-tier suite must be present in the file, otherwise a truncated or
    /// filtered run would silently bless a subset.
    #[arg(long, value_name = "PATH")]
    bless_from: Option<PathBuf>,
    /// Require every selected suite to have a cached oracle, and FAIL UP FRONT
    /// naming the misses instead of falling back to docker.
    ///
    /// For docker-less runners (a GitHub-hosted macOS runner has no Docker).
    /// There, a cache miss would otherwise surface as a confusing mid-run docker
    /// failure, or as a determinant-field change silently invalidating every key
    /// and triggering a full fresh docker pass. Failing early, naming the
    /// uncached suites, keeps the lane deterministic.
    #[arg(long)]
    require_cached_oracle: bool,
    /// Skip the pre-run image-freshness guard (which re-pulls carrick's copy of
    /// any image whose registry digest moved, so carrick and docker run the same
    /// bytes). Use offline or when you deliberately want carrick's cached image.
    #[arg(long)]
    no_image_refresh: bool,
    /// Seed the oracle cache from a completed gate's results.jsonl (reconstructs
    /// each suite's docker side from its recorded per-id pairs) and exit —
    /// capturing a finished run's docker work without re-running any container.
    #[arg(long)]
    seed_oracle: Option<PathBuf>,
    /// Re-run DOCKER ONLY for the `--suite`/`--ecosystem` selection, under
    /// `--oracle-fill-profile`, rewrite just those cache rows, and exit.
    ///
    /// A suite's docker oracle is keyed by its DECLARATION, so repairing a
    /// declaration (e.g. removing a wrong `docker_flags` entry) mints a new key
    /// whose row does not exist yet. The closure gate refuses suite filters —
    /// correctly, it is the gate — and `--refresh-oracle` on a full closure run
    /// would re-run all 2,127 oracles to capture one. This is the narrow
    /// docker-side repair path: no carrick runs, no classification, no gate
    /// verdict, no baseline. It is a measurement tool, not a gate, so it always
    /// runs the container fresh and NEVER accepts an existing cached row.
    ///
    /// Requires an explicit selection: filling the whole surface must be a
    /// deliberate `--refresh-oracle` run, never a side effect of this flag.
    #[arg(long)]
    oracle_fill: bool,
    /// Total wall-clock seconds the Phase 1b serial confirmation pass may
    /// spend, across ALL rows. Exact `0` disables the pass (the bisection
    /// hatch); every candidate is then named as unconfirmed and keeps blocking
    /// bless.
    ///
    /// Phase 1b re-runs, on the main thread with no fan-out, each row whose
    /// phase-1 run was cut off at the operator's diagnostic budget or was
    /// starved by the box. It is single-shot and adopts the serial verdict
    /// unconditionally, including a worse one — it is NOT `--flake-retries`.
    #[arg(
        long,
        default_value_t = 900,
        env = "CARRICK_CONFORMANCE_SERIAL_CONFIRM_BUDGET_S"
    )]
    carrick_serial_confirm_budget_s: u64,
    /// Parser profile for `--oracle-fill`: `closure` (the assertion-exact
    /// profile the closure gate keys on), `regression`, or `suiteboard`.
    /// Legacy fills write both legacy profiles and require the named one to
    /// be cacheable. A suiteboard fill writes only the suiteboard profile.
    /// A slice selection chooses the suiteboard profile automatically.
    #[arg(long, default_value = "closure")]
    oracle_fill_profile: String,
}

struct OracleContext {
    backend: lane::OracleBackend,
    roots: std::collections::BTreeMap<String, native::NativeRootfs>,
    kernel: Option<String>,
}

impl OracleContext {
    fn prepare(args: &Args, selected: &[Suite]) -> anyhow::Result<Self> {
        let mut context = Self {
            backend: args.oracle,
            roots: Default::default(),
            kernel: None,
        };
        if args.oracle == lane::OracleBackend::Native {
            context.kernel = Some(native::kernel_major_minor(&native::kernel_release()?)?);
            // Native execution cannot remove an inherited seccomp filter.
            let status = std::fs::read_to_string("/proc/self/status")?;
            anyhow::ensure!(
                status.lines().any(|line| line == "Seccomp:\t0"),
                "native oracle requires a seccomp-unconfined host process"
            );
            for suite in selected {
                let rootfs = if args.dry_run {
                    native::NativeRootfs {
                        root: format!("<rootfs:{}>", suite.image).into(),
                        ..Default::default()
                    }
                } else if let Some(rootfs) = context.roots.get(&suite.image) {
                    rootfs.clone()
                } else {
                    native::export_image(&args.carrick_bin, &suite.image)?
                };
                argv::native_argv(suite, &rootfs)?;
                context.roots.insert(suite.image.clone(), rootfs);
            }
        }
        Ok(context)
    }
    fn cache(&self, path: &Path) -> anyhow::Result<oracle::OracleCache> {
        match self.backend {
            lane::OracleBackend::Docker => Ok(oracle::OracleCache::load(path)),
            lane::OracleBackend::Native => oracle::OracleCache::load_native(
                path,
                self.kernel
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing kernel identity"))?,
                self.roots
                    .iter()
                    .map(|(image, root)| (image.clone(), root.image_digest.clone()))
                    .collect(),
            ),
        }
    }
    fn root(&self, suite: &Suite) -> anyhow::Result<&native::NativeRootfs> {
        self.roots
            .get(&suite.image)
            .ok_or_else(|| anyhow::anyhow!("missing native rootfs {}", suite.image))
    }
    fn argv(
        &self,
        suite: &Suite,
        run_id: &str,
        platform: lane::DockerPlatform,
    ) -> anyhow::Result<Vec<String>> {
        match self.backend {
            lane::OracleBackend::Docker => Ok(engine::docker_dry_run(suite, run_id, platform)),
            lane::OracleBackend::Native => argv::native_argv(suite, self.root(suite)?),
        }
    }
    fn run(
        &self,
        suite: &Suite,
        run_id: &str,
        platform: lane::DockerPlatform,
    ) -> anyhow::Result<engine::RunOutput> {
        match self.backend {
            lane::OracleBackend::Docker => engine::run_docker(suite, run_id, platform),
            lane::OracleBackend::Native => engine::run_native(suite, run_id, self.root(suite)?),
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("carrick-conformance: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let mut args = Args::parse();
    let suiteboard = args.is_suiteboard();
    if suiteboard {
        anyhow::ensure!(
            !args.closure
                && !args.bless
                && args.bless_from.is_none()
                && !args.refresh_oracle
                && args.flake_retries == 0
                && args.merge_shards.is_empty()
                && !args.generate_suites
                && args.seed_oracle.is_none()
                && !args.check_matrix
                && !args.render_matrix
                && args.oracle == lane::OracleBackend::Docker
                && matches!(
                    args.lane.as_str(),
                    "hvf" | "kvm-local" | "soft-a64" | "soft-aarch64" | "soft-x86" | "soft-x86_64"
                ),
            "suiteboard requires a local HVF/KVM/soft-a64/soft-x86 lane and conflicts with gate, retry and artifact maintenance modes"
        );
        anyhow::ensure!(
            args.shard.is_none() || (!args.oracle_fill && args.runs.map_or(1, |r| r.get()) == 1),
            "sharded suiteboard runs require --runs 1 and cannot combine with --oracle-fill"
        );
        anyhow::ensure!(
            !args.oracle_fill || (args.runs.is_none() && !args.require_cached_oracle),
            "suiteboard oracle fill conflicts with --runs and --require-cached-oracle"
        );
    }
    anyhow::ensure!(
        !args.require_cached_oracle || (!args.oracle_fill && !args.refresh_oracle),
        "--require-cached-oracle conflicts with --oracle-fill and --refresh-oracle"
    );
    if args.oracle == lane::OracleBackend::Native {
        if args.oracle_cache == Path::new(lane::OracleBackend::Docker.cache_path()) {
            args.oracle_cache = args.oracle.cache_path().into();
        }
        anyhow::ensure!(
            args.oracle_cache
                .file_name()
                .is_some_and(|name| name == "oracle-cache.native-amd64.jsonl"),
            "native oracle requires its separate native-amd64 cache file"
        );
        anyhow::ensure!(
            !args.generate_suites
                && args.seed_oracle.is_none()
                && !args.bless
                && args.bless_from.is_none()
                && !args.closure,
            "native oracle cannot generate Docker suites, seed Docker reports, bless the shared baseline, or claim HVF closure"
        );
    }
    if args.allow_partial_shards && args.merge_shards.is_empty() {
        anyhow::bail!("--allow-partial-shards requires --merge-shards");
    }
    if !args.cancelled_shards.is_empty() {
        anyhow::ensure!(
            !args.merge_shards.is_empty() && args.allow_partial_shards,
            "--cancelled-shard requires --merge-shards --allow-partial-shards"
        );
        for &idx in &args.cancelled_shards {
            anyhow::ensure!(idx >= 1, "--cancelled-shard expects 1-based index (got 0)");
        }
    }
    if !args.merge_shards.is_empty() {
        anyhow::ensure!(
            args.shard.is_none(),
            "--merge-shards conflicts with --shard"
        );
        let mut reports: Vec<SuiteReport> = if args.allow_partial_shards {
            let cancelled: std::collections::BTreeSet<usize> =
                args.cancelled_shards.iter().copied().collect();
            let partial = shard::merge_partial(&args.merge_shards, &cancelled)?;
            let mut completed: Vec<SuiteReport> = partial
                .rows
                .into_iter()
                .map(serde_json::from_value)
                .collect::<Result<_, _>>()?;
            let ecosystem = completed
                .first()
                .map(|r| r.ecosystem.clone())
                .unwrap_or_default();
            let tier = completed
                .first()
                .map(|r| r.tier.clone())
                .unwrap_or_default();
            for name in partial.not_run {
                completed.push(SuiteReport {
                    name,
                    ecosystem: ecosystem.clone(),
                    tier: tier.clone(),
                    verdict: Verdict::NotRun,
                    gating: true,
                    carrick: SideSummary {
                        result: parsers::SuiteOutcome::None,
                        totals: parsers::Totals::default(),
                    },
                    docker: SideSummary {
                        result: parsers::SuiteOutcome::None,
                        totals: parsers::Totals::default(),
                    },
                    perf: None,
                    timeout_kind: None,
                    deadline: None,
                    confirmation: None,
                    new_diffs: vec!["not run (job limit)".to_string()],
                    known_diffs: Vec::new(),
                    carrick_run_id: String::new(),
                    docker_run_id: String::new(),
                    carrick_argv: Vec::new(),
                    docker_argv: Vec::new(),
                    pairs: std::collections::BTreeMap::new(),
                    refusals: Vec::new(),
                    diagnostics: None,
                });
            }
            for missing in partial.shard_crashes {
                completed.push(SuiteReport {
                    name: missing.name,
                    ecosystem: ecosystem.clone(),
                    tier: tier.clone(),
                    verdict: Verdict::ShardCrash,
                    gating: true,
                    carrick: SideSummary {
                        result: parsers::SuiteOutcome::None,
                        totals: parsers::Totals::default(),
                    },
                    docker: SideSummary {
                        result: parsers::SuiteOutcome::None,
                        totals: parsers::Totals::default(),
                    },
                    perf: None,
                    timeout_kind: None,
                    deadline: None,
                    confirmation: None,
                    new_diffs: vec![format!(
                        "shard crash (shard {}/{})",
                        missing.shard_index, missing.shard_count
                    )],
                    known_diffs: Vec::new(),
                    carrick_run_id: String::new(),
                    docker_run_id: String::new(),
                    carrick_argv: Vec::new(),
                    docker_argv: Vec::new(),
                    pairs: std::collections::BTreeMap::new(),
                    refusals: Vec::new(),
                    diagnostics: None,
                });
            }
            completed.sort_by(|a, b| a.name.cmp(&b.name));
            completed
        } else {
            let merged = shard::merge(&args.merge_shards)?;
            merged
                .into_iter()
                .map(serde_json::from_value)
                .collect::<Result<_, _>>()?
        };
        reports.sort_by(|a, b| a.name.cmp(&b.name));
        let merged_path = args.results_path();
        write_reports(&merged_path, &reports)?;
        let failures_path = args.failures_md.clone().unwrap_or_else(|| {
            merged_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join("failures.md")
        });
        let md = diagnostics::render_failures_markdown(&reports);
        shard::write_bytes_atomic(&failures_path, md.as_bytes())?;
        print_summary(&reports);
        return Ok(if reports.iter().any(|report| report.gating) {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }

    if let Err(errors) = ClosurePolicy::validate_args(&args) {
        for error in errors {
            eprintln!("closure invocation error: {error}");
        }
        return Ok(ExitCode::from(2));
    }

    // A scale < 1.0 (or NaN/inf) silently shrinks every carrick deadline to ~0
    // via the f64->u64 cast — refuse it up front instead.
    if !args.lima_timeout_scale.is_finite() || args.lima_timeout_scale < 1.0 {
        anyhow::bail!(
            "--lima-timeout-scale must be finite and >= 1.0 (got {})",
            args.lima_timeout_scale
        );
    }
    let runs_carrick = !args.oracle_fill
        && !args.dry_run
        && !args.render_matrix
        && !args.check_matrix
        && !args.generate_suites
        && args.seed_oracle.is_none()
        && args.bless_from.is_none();
    let local_timeout_scale = resolve_local_timeout_scale(
        &args.lane,
        args.local_timeout_scale,
        args.allow_unscaled_soft_timeout,
        runs_carrick,
    )?;

    // WHERE the carrick side runs, built from the CLI args. `hvf` (the default)
    // runs the local signed binary with its own default backend and nothing
    // added; `kvm` wraps carrick in the lima guest.
    let lane = lane::lane_from_args(
        &args.lane,
        &args.lima_vm,
        &args.lima_gateway,
        args.lima_timeout_scale,
        local_timeout_scale,
    )
    .map_err(|error| anyhow::anyhow!(error))?;
    args.oracle
        .validate_host(&lane, std::env::consts::OS, std::env::consts::ARCH)
        .map_err(anyhow::Error::msg)?;

    if args.render_matrix {
        let reports = read_reports(&args.results_path())?;
        let md = matrix::render(&reports);
        write_matrix(&md)?;
        eprintln!(
            "rendered docs/support-matrix.md from {}",
            args.results_path().display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    if args.check_matrix {
        // Render from the CHECKED-IN baseline (the blessed ground truth), never a
        // transient results.jsonl, so the check is deterministic and needs no
        // conformance run. A mismatch means the committed matrix was hand-edited,
        // or the baseline / render logic changed without re-rendering.
        let reports = read_reports(&args.baseline)?;
        let expected = matrix::render(&reports);
        let committed = std::fs::read_to_string("docs/support-matrix.md") // nosemgrep
            .map_err(|e| anyhow::anyhow!("cannot read docs/support-matrix.md ({e})"))?;
        if committed == expected {
            eprintln!(
                "docs/support-matrix.md is in sync with {}",
                args.baseline.display()
            );
            return Ok(ExitCode::SUCCESS);
        }
        eprintln!(
            "docs/support-matrix.md is STALE vs {} — regenerate it with:\n  \
             cargo run -p carrick-conformance -- --render-matrix --jsonl {}",
            args.baseline.display(),
            args.baseline.display()
        );
        return Ok(ExitCode::FAILURE);
    }

    if args.generate_suites {
        generate::generate_suites(&args.manifest, args.dry_run)?;
        return Ok(ExitCode::SUCCESS);
    }

    let docker_platform = lane.docker_platform();

    if let Some(results) = &args.seed_oracle {
        seed_oracle(&args.manifest, results, &args.oracle_cache, docker_platform)?;
        return Ok(ExitCode::SUCCESS);
    }

    let manifest = Manifest::from_toml(&std::fs::read_to_string(&args.manifest)?)?;
    let errs = manifest.validate();
    if !errs.is_empty() {
        for e in &errs {
            eprintln!("manifest error: {e}");
        }
        anyhow::bail!("{} manifest validation error(s)", errs.len());
    }

    let tier = parse_tier(&args.tier)?;
    let suites = manifest.suite;
    let skip_key = amd64_bringup_key(docker_platform, &args.lane);
    let mut selected = select(
        &suites,
        tier,
        &args.ecosystem,
        &args.suite,
        if args.slice.is_empty() {
            skip_key
        } else {
            None
        },
    );
    if !args.slice.is_empty() {
        for slice in &args.slice {
            anyhow::ensure!(
                selected.iter().any(|suite| slice.contains(suite)),
                "no suites match slice {slice:?} and the requested filters"
            );
        }
        selected.retain(|suite| args.slice.iter().any(|slice| slice.contains(suite)));
    }
    if suiteboard {
        anyhow::ensure!(!selected.is_empty(), "suiteboard selected no suites");
        suiteboard::pin_images(&mut selected, args.suiteboard_images.as_deref())?;
    } else {
        anyhow::ensure!(
            args.suiteboard_images.is_none(),
            "--suiteboard-images requires suiteboard mode"
        );
    }
    if args.closure {
        validate_closure_selection(&selected)?;
    }
    let shard_spec = args.shard.as_deref().map(shard::Shard::parse).transpose()?;
    let mut shard_header = None;
    let mut shard_oracle_selection = None;
    if let Some(spec) = shard_spec {
        anyhow::ensure!(
            !args.closure
                && !args.bless
                && args.bless_from.is_none()
                && args.seed_oracle.is_none()
                && !args.oracle_fill,
            "sharded runs cannot bless or claim HVF closure"
        );
        let timing_path = Path::new("scripts/conformance/oracle-cache.timings.jsonl");
        let timing_bytes = Command::new("git")
            .args([
                "show",
                "HEAD:scripts/conformance/oracle-cache.timings.jsonl",
            ])
            .output()?;
        anyhow::ensure!(
            timing_bytes.status.success(),
            "committed oracle timings unavailable"
        );
        let current_timings = ::std::fs::read(timing_path)?;
        anyhow::ensure!(
            current_timings == timing_bytes.stdout,
            "sharding requires committed unchanged oracle timings"
        );
        let timings = shard::timings(timing_path)?;
        let names = selected
            .iter()
            .map(|suite| suite.name.clone())
            .collect::<Vec<_>>();
        let assignments = shard::partition(&names, &timings, spec.count)?;
        let head = Command::new("git").args(["rev-parse", "HEAD"]).output()?;
        anyhow::ensure!(head.status.success(), "cannot determine HEAD");
        let kernel = Command::new("uname").arg("-r").output()?;
        anyhow::ensure!(kernel.status.success(), "cannot determine kernel");
        let identity = shard::RunIdentity {
            head: String::from_utf8(head.stdout)?.trim().into(),
            carrick_sha256: if args.dry_run {
                "dry-run".into()
            } else {
                binary_identity(&args.carrick_bin)?
            },
            kernel: String::from_utf8(kernel.stdout)?.trim().into(),
            manifest_hash: shard::hash(&::std::fs::read(&args.manifest)?),
            selection_hash: shard::hash(&serde_json::to_vec(&selected)?),
            oracle_backend: format!("{:?}", args.oracle),
            lane: args.lane.clone(),
            timings_hash: shard::hash(&timing_bytes.stdout),
            native_images_hash: None,
        };
        let members: std::collections::BTreeSet<_> =
            assignments[spec.index - 1].iter().cloned().collect();
        if args.oracle == lane::OracleBackend::Native {
            shard_oracle_selection = Some(selected.clone());
        }
        selected.retain(|suite| members.contains(&suite.name));
        let positions: std::collections::BTreeMap<_, _> = assignments[spec.index - 1]
            .iter()
            .enumerate()
            .map(|(index, name)| (name.clone(), index))
            .collect();
        selected.sort_by_key(|suite| positions.get(&suite.name).copied().unwrap_or(usize::MAX));
        shard_header = Some(shard::ShardHeader {
            identity,
            shard_index: spec.index,
            assignments,
        });
    }
    if args.oracle == lane::OracleBackend::Native {
        for suite in &mut selected {
            suite
                .carrick_flags
                .extend(["--security-opt".into(), "seccomp=unconfined".into()]);
        }
    }
    let oracle_selection = shard_oracle_selection.as_deref().unwrap_or(&selected);
    if args.oracle == lane::OracleBackend::Native && !args.dry_run && !args.no_image_refresh {
        let images: Vec<String> = oracle_selection
            .iter()
            .map(|suite| suite.image.clone())
            .collect();
        images::refresh_stale_images(&images, &args.carrick_bin.to_string_lossy(), &lane);
    }
    let oracle_context = OracleContext::prepare(&args, oracle_selection)?;
    if args.oracle == lane::OracleBackend::Native
        && let Some(header) = &mut shard_header
    {
        // Include the whole selection, not only this worker's shard, so a
        // moved image tag cannot splice different Linux authorities together.
        let images: std::collections::BTreeMap<_, _> = oracle_context
            .roots
            .iter()
            .map(|(image, root)| (image, &root.image_digest))
            .collect();
        header.identity.native_images_hash = Some(shard::hash(&serde_json::to_vec(&images)?));
    }
    if args.oracle_fill && (!suiteboard || !args.dry_run) {
        if suiteboard {
            anyhow::ensure!(
                matches!(
                    (docker_platform, std::env::consts::ARCH),
                    (lane::DockerPlatform::LinuxAmd64, "x86_64")
                        | (lane::DockerPlatform::LinuxArm64, "aarch64")
                ),
                "suiteboard oracle fill requires a native {docker_platform:?} Docker host"
            );
        }
        return oracle_fill(&args, &selected, docker_platform, &oracle_context);
    }
    // Transparency: a bring-up lane silently dropping not-yet-applicable
    // ecosystems could be misread as full coverage, so name what was scoped out.
    // Only on an unfiltered run — an explicit --ecosystem/--suite already ran it.
    if let Some(key) = skip_key
        && args.ecosystem.is_empty()
        && args.suite.is_empty()
        && args.slice.is_empty()
    {
        let skipped: Vec<&Suite> = suites
            .iter()
            .filter(|s| {
                (tier == Tier::Full || s.tier == Tier::Smoke) && !applies_to_lane(s, Some(key))
            })
            .collect();
        if !skipped.is_empty() {
            let mut ecos: Vec<&str> = skipped.iter().map(|s| s.ecosystem.as_str()).collect();
            ecos.sort_unstable();
            ecos.dedup();
            eprintln!(
                "lane {}: scoped out {} not-yet-applicable suite(s) ({}) — not brought up on \
                 this amd64 lane yet; override with --ecosystem/--suite",
                args.lane,
                skipped.len(),
                ecos.join(", ")
            );
        }
    }
    if selected.is_empty() {
        if let Some(header) = &shard_header {
            shard::write_header(&args.results_path(), header)?;
            write_reports(&args.results_path(), &[])?;
        }
        eprintln!("no suites match the selection");
        return Ok(ExitCode::SUCCESS);
    }

    if args.dry_run {
        let (dry_fast_timeout_s, dry_timeout_cap_s) = effective_timeout_args(
            suiteboard,
            args.carrick_fast_timeout_s,
            args.carrick_timeout_cap_s,
        );
        for s in &selected {
            let c = engine::carrick_dry_run(
                s,
                &args.carrick_bin.to_string_lossy(),
                &format!("conf-{}-cN", std::process::id()),
                &lane,
                dry_fast_timeout_s,
                dry_timeout_cap_s,
            );
            let d = oracle_context.argv(
                s,
                &format!("conf-{}-dN", std::process::id()),
                docker_platform,
            )?;
            println!("# {} [{}, {:?}]", s.name, s.ecosystem.as_str(), s.tier);
            println!("  carrick: {}", c.join(" "));
            println!("  oracle ({:?}): {}", args.oracle, d.join(" "));
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Load the shared baseline, then UNION the lane's overlay onto it (a no-op
    // when the overlay is absent/empty). A divergence is "expected" iff it
    // matches the shared baseline OR the overlay. The overlay path is LANE-
    // DERIVED by default (`baseline.<lane>.jsonl` beside `--baseline`): each
    // bring-up lane (kvm/bhyve/nvmm) carries its OWN initially-empty overlay so
    // every lane-only divergence is a gap until proven environmental, while the
    // mature hvf lane carries none. An explicit `--baseline-overlay` overrides.
    let overlay_path = args
        .baseline_overlay
        .clone()
        .or_else(|| lane_overlay_path(&args.baseline, &args.lane));
    let baseline = if args.closure || suiteboard {
        None
    } else {
        Some(match &overlay_path {
            Some(p) => load_baseline(&args.baseline).with_overlay(load_baseline(p)),
            None => load_baseline(&args.baseline),
        })
    };
    let classification = if suiteboard {
        ClassificationPolicy::Suiteboard
    } else if args.closure {
        ClassificationPolicy::Closure
    } else {
        ClassificationPolicy::Baseline(
            baseline
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("regular run requires a baseline"))?,
        )
    };
    let (parser_mode, oracle_profile) = if suiteboard {
        (
            parsers::ParseMode::Closure,
            oracle::ParserProfile::SuiteboardV1,
        )
    } else if args.closure {
        (
            parsers::ParseMode::Closure,
            oracle::ParserProfile::ClosureV3,
        )
    } else {
        (
            parsers::ParseMode::Regression,
            oracle::ParserProfile::Regression,
        )
    };

    let pid = std::process::id();
    let carrick_bin = args.carrick_bin.to_string_lossy().into_owned();
    // A gate result belongs to exactly ONE binary. Record its identity now and
    // re-verify before Phase 1b: `just build` replaces
    // `target/release/carrick` underneath a running gate. Absent for the lima
    // KVM lane, whose binary lives in the guest.
    let carrick_binary_sha256 = binary_identity(&args.carrick_bin).ok();

    // Bless a FINISHED run without repeating it: the bless is a pure function of
    // a full run's reports. Guarded by a completeness check so a truncated or
    // filtered results file cannot silently bless a subset of the tier.
    if let Some(path) = args.bless_from.clone() {
        if !args.bless {
            eprintln!("--bless-from requires --bless");
            return Ok(ExitCode::from(2));
        }
        let text = std::fs::read_to_string(&path)?; // nosemgrep
        let reports: Vec<SuiteReport> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow::anyhow!("{}: malformed report line: {e}", path.display()))?;
        let have: std::collections::BTreeSet<&str> =
            reports.iter().map(|r| r.name.as_str()).collect();
        let missing: Vec<&str> = selected
            .iter()
            .map(|s| s.name.as_str())
            .filter(|name| !have.contains(name))
            .collect();
        if !missing.is_empty() {
            eprintln!(
                "--bless-from refused: {} of {} selected suite(s) are absent from {} — blessing a \
                 partial run would drop them from the artifact. Finish the run first.",
                missing.len(),
                selected.len(),
                path.display()
            );
            for name in missing.iter().take(20) {
                eprintln!("  missing: {name}");
            }
            if missing.len() > 20 {
                eprintln!("  ... and {} more", missing.len() - 20);
            }
            return Ok(ExitCode::from(2));
        }
        eprintln!(
            "bless-from: {} report(s) loaded from {}",
            reports.len(),
            path.display()
        );
        bless(&args, &selected, tier, &reports)?;
        return Ok(ExitCode::SUCCESS);
    }

    let suites_per_run = selected.len();
    let runs = args.runs.map_or(1, std::num::NonZeroUsize::get);
    if runs > 1 {
        let n = suites_per_run
            .checked_mul(runs)
            .ok_or_else(|| anyhow::anyhow!("suiteboard population overflow"))?;
        selected = selected.into_iter().cycle().take(n).collect();
    }
    let n = selected.len();
    let (effective_fast_timeout_s, timeout_cap_s) = effective_timeout_args(
        suiteboard,
        args.carrick_fast_timeout_s,
        args.carrick_timeout_cap_s,
    );
    let workers = worker_count(args.workers);
    let cpython_workers = cpython_worker_count(args.cpython_workers, workers);
    let lanes = SchedulerLanes::new(cpython_workers);
    let fail_fast = FailFast::new(args.force || suiteboard, args.max_gating);
    if !fail_fast.force {
        eprintln!(
            "fail-fast: abort after more than {} gating verdict(s) (use --force for exhaustive)",
            fail_fast.max_gating
        );
    }

    // The oracle is cached for routine runs, so a suite's verdict is fully known
    // the moment its carrick run finishes — no docker needed. Load the cache +
    // per-suite cached oracle side UP FRONT so Phase 1 can STREAM a report line
    // per suite as it completes: the jsonl then grows during the long carrick
    // phase (live progress instead of a 0-byte file), and a crashed/killed run
    // leaves partial results behind. The authoritative file is still rewritten
    // in full at the end (after flake-retries), so this is purely additive.
    let mut cache = oracle_context.cache(&args.oracle_cache)?;
    // Keep prior elapsed evidence even during `--refresh-oracle`: refreshing
    // invalidates verdict bytes, not the fact that an intentionally sleeping
    // Linux test needs longer than the ordinary five-second Carrick budget.
    let timeout_elapsed = selected
        .iter()
        .map(|s| cache.get_timeout_elapsed_ms(s, docker_platform))
        .collect::<Vec<_>>();
    let (cached, cached_verdict_elapsed): (Vec<Option<parsers::SuiteResult>>, Vec<Option<u64>>) =
        if args.refresh_oracle {
            let invalidated = selected
                .iter()
                .filter(|suite| match oracle_profile {
                    oracle::ParserProfile::Regression => cache.invalidate(suite, docker_platform),
                    _ => cache.invalidate_for_profile(suite, docker_platform, oracle_profile),
                })
                .count();
            if invalidated > 0 {
                eprintln!("oracle cache: invalidated {invalidated} selected record(s) for refresh");
            }
            (vec![None; n], vec![None; n])
        } else {
            selected
                .iter()
                .map(|s| match oracle_profile {
                    oracle::ParserProfile::Regression => (
                        cache.get(s, docker_platform),
                        cache.get_elapsed_ms(s, docker_platform),
                    ),
                    _ => (
                        cache.get_for_profile(s, docker_platform, oracle_profile),
                        cache.get_elapsed_ms_for_profile(s, docker_platform, oracle_profile),
                    ),
                })
                .unzip()
        };

    // Docker-less lanes: refuse to start rather than fall back to docker
    // mid-run. Naming every miss at once makes a determinant-field change
    // (which invalidates the whole cache) obvious instead of looking like a
    // broken runner.
    if args.require_cached_oracle || suiteboard {
        let missing: std::collections::BTreeSet<_> = selected
            .iter()
            .zip(&cached)
            .filter(|(_, hit)| hit.is_none())
            .map(|(suite, _)| suite.name.as_str())
            .collect();
        if !missing.is_empty() {
            for id in &missing {
                eprintln!("  uncached: {id}");
            }
            anyhow::bail!(
                "--require-cached-oracle: {} selected suite(s) have no cached oracle for {}; fill on the oracle host with --oracle-fill",
                missing.len(),
                docker_platform.as_str()
            );
        }
        eprintln!("oracle: all {suites_per_run} selected suite(s) cached; running carrick-only");
    }

    // Binary preflight (abort on unsigned/missing; warn on stale). The local-binary
    // checks (codesign, exists) are HVF-only — the KVM binary lives in the guest and
    // is validated by the lima preflight instead.
    if lane.is_lima_kvm() {
        preflight_kvm(&lane, &args.carrick_bin)?;
    } else if matches!(lane, lane::Lane::KvmLocal(_)) {
        preflight_kvm_local(&args.carrick_bin)?;
    } else if matches!(lane, lane::Lane::BhyveLocal(_)) {
        preflight_bhyve_local(&args.carrick_bin)?;
    } else if matches!(lane, lane::Lane::NvmmLocal(_)) {
        preflight_nvmm_local(&args.carrick_bin)?;
    } else if matches!(lane, lane::Lane::SoftA64(_) | lane::Lane::SoftX86(_)) {
        preflight_soft_lane(&lane, &args.carrick_bin, args.el1_elf.as_deref())?;
    } else {
        preflight(&args.carrick_bin)?;
    }

    let soft_roots: std::collections::BTreeMap<String, native::NativeRootfs> =
        if matches!(lane, lane::Lane::SoftA64(_)) {
            if let Some(map_path) = args.soft_rootfs_map.as_deref() {
                let map = native::load_rootfs_map(map_path)?;
                for suite in &selected {
                    anyhow::ensure!(
                        map.contains_key(&suite.image),
                        "--soft-rootfs-map {} has no entry for {} (image {:?})",
                        map_path.display(),
                        suite.name,
                        suite.image
                    );
                }
                map
            } else {
                let mut map = std::collections::BTreeMap::new();
                for suite in &selected {
                    if !map.contains_key(&suite.image) {
                        let rootfs = native::export_image_for_platform(
                            &args.carrick_bin,
                            &suite.image,
                            lane.docker_platform(),
                            suite.registry_host(),
                        )?;
                        map.insert(suite.image.clone(), rootfs);
                    }
                }
                map
            }
        } else {
            std::collections::BTreeMap::new()
        };
    let soft_el1_elf = args.el1_elf.as_deref();
    let soft_ctx_for = |suite: &Suite| -> Option<engine::SoftRunContext<'_>> {
        if matches!(lane, lane::Lane::SoftA64(_)) {
            Some(engine::SoftRunContext {
                rootfs: soft_roots.get(&suite.image)?,
                el1_elf: soft_el1_elf?,
            })
        } else {
            None
        }
    };

    let board_identity = suiteboard
        .then(|| suiteboard::Identity::capture(&args.carrick_bin, &lane))
        .transpose()?;
    let board_path = args.results_path().with_extension("suiteboard.json");
    let run_prefix = if suiteboard {
        format!(
            "sb-{pid}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis()
        )
    } else {
        format!("conf-{pid}")
    };
    if suiteboard && board_path.exists() {
        std::fs::remove_file(&board_path)?;
    }
    // Image-freshness guard: re-pull carrick's copy of any selected image whose
    // registry digest moved, SERIALLY before the parallel carrick phase, so
    // carrick and docker run identical bytes (see images.rs). Skipped on request
    // or when `--soft-rootfs-map` already supplies digest-pinned rootfs exports.
    if !args.no_image_refresh
        && args.oracle == lane::OracleBackend::Docker
        && args.soft_rootfs_map.is_none()
    {
        let imgs: Vec<String> = selected.iter().map(|s| s.image.clone()).collect();
        let refreshed = images::refresh_stale_images(&imgs, &carrick_bin, &lane);
        if refreshed > 0 {
            eprintln!("image-guard: re-pulled {refreshed} stale image(s)");
        }
    }

    if let Some(header) = &shard_header {
        shard::write_header(&args.results_path(), header)?;
    }
    let results_path = args.results_path();
    let transcript_dir: Option<PathBuf> = args.transcript_dir.clone().or_else(|| {
        args.shard.as_ref().map(|_| {
            results_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join("transcripts")
        })
    });
    if let Some(parent) = results_path.parent() {
        std::fs::create_dir_all(parent)?; // nosemgrep
    }
    let stream = Mutex::new(Some(std::fs::File::create(&results_path)?));
    let streamed_reports = Mutex::new(Vec::new());
    let fail_fast_stop = AtomicBool::new(false);
    let phase1_gating = AtomicUsize::new(0);

    let coordinator =
        carrick_coordinator::Coordinator::new(carrick_coordinator::Coordinator::default_dir()).ok();
    let host_name = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_string());
    let phase1_lease = coordinator.as_ref().and_then(|c| {
        let owner = carrick_coordinator::LeaseOwner {
            host: host_name.clone(),
            pid: std::process::id(),
            run_id: format!("conf-{pid}"),
            investigation_id: None,
        };
        match c.try_acquire(carrick_coordinator::ResourceClass::SignedGuestRun, owner) {
            Ok(lease) => lease,
            Err(e) => {
                eprintln!("coordinator: note: failed to acquire SignedGuestRun lease: {e}");
                None
            }
        }
    });

    // ---- Phase 1: ALL carrick (weight-aware; never overlapping docker). ----
    eprintln!(
        "phase 1/4: {n} carrick runs (workers={workers}, cpython-workers={cpython_workers}, fast-timeout={}s; cached slow rows get 2x oracle + 2s; hard-cap={:?})",
        effective_fast_timeout_s, timeout_cap_s
    );
    let panic_after_rows: Option<usize> =
        std::env::var("CARRICK_CONFORMANCE_DEBUG_PANIC_AFTER_ROWS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&k| k > 0);
    let streamed_count = AtomicUsize::new(0);
    let all_indices: Vec<usize> = (0..n).collect();
    let run_suite = |i: usize| {
        let s = &selected[i];
        // Zero-pad the index so no run-id is a prefix of another (c01 vs c10);
        // kill.sh anchors on the proctitle "carrick:<id>:" delimiter too, but a
        // collision-free id is defense in depth against any unanchored grep.
        let run_id = format!("{run_prefix}-c{i:02}");
        let out = engine::run_carrick(
            s,
            &carrick_bin,
            &run_id,
            &lane,
            engine::CarrickTimeoutPolicy {
                fast_timeout_s: effective_fast_timeout_s,
                timeout_cap_s,
                oracle_elapsed_ms: timeout_elapsed[i],
            },
            soft_ctx_for(s),
        );
        eprintln!("  [carrick] {}", s.name);
        // Stream this suite's report NOW if its oracle is cached (the common
        // case). Un-cached suites still need docker (Phase 2) and are emitted
        // only by the final authoritative write.
        if let Some(res) = cached.get(i).and_then(|c| c.as_ref()) {
            let docker = DockerSide {
                served_ordinals: cache.served_ordinals(s, docker_platform, oracle_profile),
                result: res.clone(),
                run_id: "<cached>".to_string(),
                argv: oracle_context.argv(s, "<cached>", docker_platform)?,
                elapsed_ms: cached_verdict_elapsed[i],
                timed_out: false,
            };
            let cout = out.as_ref().ok();
            let mut rep = build_report(
                s,
                cout,
                &docker,
                classification,
                lane.emits_syscall_census(),
            );
            save_transcript_for_report(
                transcript_dir.as_deref(),
                &results_path,
                &mut rep,
                cout,
                runs > 1,
            );
            if rep.gating {
                let gating = phase1_gating.fetch_add(1, Ordering::SeqCst) + 1;
                if fail_fast.should_abort(gating) && !fail_fast_stop.swap(true, Ordering::SeqCst) {
                    eprintln!(
                        "fail-fast: stopping phase 1 after {gating} gating verdict(s) \
                 (max {}, use --force for exhaustive)",
                        fail_fast.max_gating
                    );
                }
            }
            if let Ok(mut line) = serde_json::to_string(&rep)
                && let Ok(mut guard) = stream.lock()
                && let Some(f) = guard.as_mut()
            {
                use std::io::Write as _;
                line.push('\n');
                let _ = f.write_all(line.as_bytes());
                let _ = f.flush();
            }
            streamed_reports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(rep);
            let done = streamed_count.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(limit) = panic_after_rows
                && done >= limit
            {
                // Explicit opt-in diagnostic fault-injection hook for
                // known-answer `shard_crash` testing (#3602 / #3607).
                #[allow(clippy::panic)]
                {
                    panic!(
                        "CARRICK_CONFORMANCE_DEBUG_PANIC_AFTER_ROWS={limit} triggered after streaming {done} row(s)"
                    );
                }
            }
        }
        out
    };
    let mut carrick_outs = Vec::with_capacity(n);
    for indices in all_indices.chunks(suites_per_run) {
        if let Some(identity) = &board_identity {
            identity.verify(&args.carrick_bin)?;
        }
        carrick_outs.extend(fan_out_scheduled_with_stop(
            indices,
            &selected,
            workers,
            &lanes,
            || fail_fast_stop.load(Ordering::SeqCst),
            run_suite,
        ));
    }
    drop(stream);
    if fail_fast_stop.load(Ordering::SeqCst) {
        let reports = streamed_reports
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        write_reports(&args.results_path(), &reports)?;
        if let Some(failures_path) = &args.failures_md {
            let md = diagnostics::render_failures_markdown(&reports);
            shard::write_bytes_atomic(failures_path, md.as_bytes())?;
        }
        if let Some(spec) = shard_spec {
            shard::write_sentinel(
                &args.results_path(),
                &shard::ShardSentinel {
                    shard_index: spec.index,
                    rows_assigned: n,
                    rows_completed: reports.len(),
                    rows_complete: reports.len() == n,
                    exit_status: 1,
                },
            )?;
        }
        print_summary(&reports);
        eprintln!(
            "\nFAIL-FAST: {} cached-oracle gating verdict(s) exceeded max {} \
             before all suites were scheduled; use --force for an exhaustive run",
            phase1_gating.load(Ordering::SeqCst),
            fail_fast.max_gating
        );
        return Ok(ExitCode::from(1));
    }

    // ---- Phase 1b: bounded serial confirmation. Strictly between the carrick
    // phase and the docker phase, on the main thread with no fan-out, so it is
    // carrick-only and never overlaps docker. Single-shot: the serial verdict
    // is adopted unconditionally, including a worse one. ----
    let mut carrick_outs = carrick_outs;
    let mut confirmations: std::collections::BTreeMap<usize, SerialConfirmation> =
        std::collections::BTreeMap::new();
    // Closure preserves the first observation at the declared concurrency.
    // Serial recovery is diagnostic evidence, never proof of parity.
    if !args.closure && !suiteboard {
        let mut load_facts: std::collections::BTreeMap<
            usize,
            (ConfirmReason, u64, u64, Option<engine::TimeoutKind>),
        > = std::collections::BTreeMap::new();
        for (i, slot) in carrick_outs.iter().enumerate() {
            let Some(Ok(out)) = slot.as_ref().map(|r| r.as_ref()) else {
                continue;
            };
            let kind = out.timeout_evidence.map(|e| {
                engine::classify_timeout_with_progress(
                    &e,
                    out.elapsed_ms,
                    engine::PROGRESS_WINDOW_MS,
                )
            });
            if let Some(reason) = needs_serial_confirmation(out, kind) {
                load_facts.insert(
                    i,
                    (
                        reason,
                        out.elapsed_ms,
                        out.deadline.effective_s.saturating_mul(1_000),
                        kind,
                    ),
                );
            }
        }
        if !load_facts.is_empty() {
            let pool_s = args.carrick_serial_confirm_budget_s;
            let plan: Vec<(usize, u64)> = load_facts
                .keys()
                .map(|i| (*i, selected[*i].timeout_s))
                .collect();
            let (confirm, unconfirmed) = plan_serial_confirmation(&plan, pool_s);
            eprintln!(
                "phase 1b/4: serial confirmation — {} row(s), pool {pool_s}s \
                 (workers=1, declared budgets)",
                load_facts.len()
            );
            if !confirm.is_empty()
                && let Some(recorded) = carrick_binary_sha256.as_deref()
            {
                let now = binary_identity(&args.carrick_bin)?;
                if now != recorded {
                    anyhow::bail!(
                        "{} changed under the running gate (preflight sha256 {recorded}, \
                         now {now}); a gate result belongs to exactly one binary",
                        args.carrick_bin.display()
                    );
                }
            }
            for i in confirm {
                let (reason, load_ms, load_budget_ms, load_timeout_kind) = load_facts[&i];
                let s = &selected[i];
                let run_id = format!("conf-{pid}-s{i:02}");
                // `timeout_cap_s = Some(0)` restores the suite's DECLARED budget:
                // the operator's diagnostic deadline is exactly what is being
                // re-measured.
                let out = engine::run_carrick(
                    s,
                    &carrick_bin,
                    &run_id,
                    &lane,
                    engine::CarrickTimeoutPolicy {
                        fast_timeout_s: args.carrick_fast_timeout_s,
                        timeout_cap_s: Some(0),
                        oracle_elapsed_ms: None,
                    },
                    soft_ctx_for(s),
                );
                let (serial_ms, serial_timed_out) = match out.as_ref() {
                    Ok(o) => (Some(o.elapsed_ms), o.timed_out),
                    Err(_) => (None, false),
                };
                eprintln!(
                    "  [confirm] {} ({:?}: {load_ms}ms on a {load_budget_ms}ms budget) -> {}",
                    s.name,
                    reason,
                    match (serial_ms, serial_timed_out) {
                        (Some(ms), false) => format!("completed in {ms}ms"),
                        (Some(ms), true) =>
                            format!("TIMED OUT after {ms}ms at its declared budget"),
                        (None, _) => "carrick failed to spawn".to_string(),
                    }
                );
                confirmations.insert(
                    i,
                    SerialConfirmation {
                        reason,
                        load_ms,
                        load_budget_ms,
                        load_timeout_kind,
                        serial_ms,
                        serial_timed_out,
                        skipped: None,
                    },
                );
                carrick_outs[i] = Some(out);
            }
            // Silent truncation is forbidden: every row the pool could not
            // afford is named, keeps its phase-1 verdict, and still blocks bless.
            let why = if pool_s == 0 {
                "disabled"
            } else {
                "budget pool exhausted"
            };
            for i in unconfirmed {
                let (reason, load_ms, load_budget_ms, load_timeout_kind) = load_facts[&i];
                eprintln!("  [unconfirmed] {} ({why})", selected[i].name);
                confirmations.insert(
                    i,
                    SerialConfirmation {
                        reason,
                        load_ms,
                        load_budget_ms,
                        load_timeout_kind,
                        serial_ms: None,
                        serial_timed_out: false,
                        skipped: Some(why.to_string()),
                    },
                );
            }
        }
    }

    drop(phase1_lease);

    // ---- Phase 2: docker — but ONLY for suites whose oracle is not already
    // cached. The docker oracle for a deterministic suite is stable, so it needs
    // to run once, ever; a cached suite contributes its committed result and
    // runs no container. Strictly after phase 1 (carrick ‖ docker never overlap).
    // (`cache`/`cached` were loaded before Phase 1 for the live-stream above.)
    let need_docker: Vec<usize> = (0..n).filter(|&i| cached[i].is_none()).collect();
    eprintln!(
        "phase 2/4: {} {:?} run(s), {} cached oracle(s){} (workers={workers}, cpython-workers={cpython_workers})",
        need_docker.len(),
        args.oracle,
        n - need_docker.len(),
        if args.refresh_oracle {
            " [--refresh-oracle]"
        } else {
            ""
        },
    );
    let phase2_lease = if !need_docker.is_empty() {
        coordinator.as_ref().and_then(|c| {
            let owner = carrick_coordinator::LeaseOwner {
                host: host_name.clone(),
                pid: std::process::id(),
                run_id: format!("conf-{pid}-docker"),
                investigation_id: None,
            };
            match c.try_acquire(carrick_coordinator::ResourceClass::DockerPhase, owner) {
                Ok(lease) => lease,
                Err(e) => {
                    eprintln!("coordinator: note: failed to acquire DockerPhase lease: {e}");
                    None
                }
            }
        })
    } else {
        None
    };
    let fresh_outs = fan_out_scheduled(&need_docker, &selected, workers, &lanes, |i| {
        let s = &selected[i];
        let run_id = format!("conf-{pid}-d{i:02}");
        let out = oracle_context.run(s, &run_id, docker_platform);
        eprintln!("  [oracle {:?}] {}", args.oracle, s.name);
        out
    });

    // Parse fresh docker runs, fold comparable ones into the cache, key them back
    // by suite index for phase 3.
    let mut fresh: std::collections::BTreeMap<usize, DockerSide> =
        std::collections::BTreeMap::new();
    for (j, out) in fresh_outs.into_iter().enumerate() {
        let i = need_docker[j];
        let s = &selected[i];
        let side = match out.and_then(|r| r.ok()) {
            Some(o) => {
                let timed_out = o.timed_out;
                // One container's bytes answer BOTH parsers, so fill both rows
                // from this run. `--closure` and a regression gate key on
                // different determinants, and a closure-only cache left a
                // filtered regression run refusing with 438 uncached rows.
                let raw = o.raw();
                let res = parsers::parse_for_mode(verdict_kind(s), &raw, parser_mode);
                let other = parsers::parse_for_mode(
                    verdict_kind(s),
                    &raw,
                    match parser_mode {
                        parsers::ParseMode::Regression => parsers::ParseMode::Closure,
                        parsers::ParseMode::Closure => parsers::ParseMode::Regression,
                    },
                );
                let (regression, closure) = match oracle_profile {
                    oracle::ParserProfile::Regression => (res.clone(), other),
                    _ => (other, res.clone()),
                };
                cache.insert_fresh_both_profiles(
                    s,
                    docker_platform,
                    regression,
                    closure,
                    Some(o.elapsed_ms),
                    timed_out,
                );
                let served_ordinals = if oracle_context.backend == lane::OracleBackend::Docker {
                    match carrick_conformance::oracle_shape::capture(s, &o.run_id, docker_platform)
                    {
                        Ok(served) => {
                            cache.set_served_ordinals(s, docker_platform, served.clone());
                            Some(served)
                        }
                        Err(error) => {
                            eprintln!("oracle syscall shape {}: {error}", s.name);
                            None
                        }
                    }
                } else {
                    None
                };
                DockerSide {
                    served_ordinals,
                    result: res,
                    run_id: o.run_id,
                    argv: o.argv,
                    elapsed_ms: Some(o.elapsed_ms),
                    timed_out,
                }
            }
            None => DockerSide {
                served_ordinals: None,
                result: parsers::SuiteResult::empty(),
                run_id: String::new(),
                argv: oracle_context.argv(s, "spawn-failed", docker_platform)?,
                elapsed_ms: None,
                timed_out: false,
            },
        };
        fresh.insert(i, side);
    }
    // Instrumented syscall-shape passes are Docker work too. Retain the
    // same phase custody until every observer/workload pair has finished.
    drop(phase2_lease);
    if cache.dirty() {
        cache.save()?;
        eprintln!(
            "oracle cache: updated {} ({} new)",
            args.oracle_cache.display(),
            need_docker.len()
        );
    }

    // ---- Phase 3: classify (runs neither engine). ----
    // Assemble each suite's docker side (cached or fresh) into an index-keyed vec
    // first, so the retry pass can re-classify against it without re-running docker.
    eprintln!("phase 3/4: classify");
    let mut docker_sides: Vec<DockerSide> = Vec::with_capacity(n);
    for (i, s) in selected.iter().enumerate() {
        let docker = match &cached[i] {
            Some(res) => DockerSide {
                served_ordinals: cache.served_ordinals(s, docker_platform, oracle_profile),
                result: res.clone(),
                run_id: "<cached>".to_string(),
                argv: oracle_context.argv(s, "<cached>", docker_platform)?,
                elapsed_ms: cached_verdict_elapsed[i],
                timed_out: false,
            },
            None => fresh.remove(&i).ok_or_else(|| {
                anyhow::anyhow!("every non-cached suite has a fresh docker side (suite {i})")
            })?,
        };
        docker_sides.push(docker);
    }
    let missing_shapes = docker_sides
        .iter()
        .filter(|side| side.served_ordinals.is_none())
        .count();
    eprintln!(
        "syscall shapes: {} observed, {missing_shapes} missing (coverage debt; non-allowlisted refusals require an observed shape)",
        n - missing_shapes
    );
    let mut reports: Vec<SuiteReport> = selected
        .iter()
        .zip(&carrick_outs)
        .enumerate()
        .map(|(i, (s, cout))| {
            let cout = cout.as_ref().and_then(|r| r.as_ref().ok());
            let report = build_report(
                s,
                cout,
                &docker_sides[i],
                classification,
                lane.emits_syscall_census(),
            );
            let mut report = match confirmations.get(&i) {
                Some(confirmation) => adopt_serial_confirmation(report, confirmation.clone()),
                None => report,
            };
            save_transcript_for_report(
                transcript_dir.as_deref(),
                &results_path,
                &mut report,
                cout,
                runs > 1,
            );
            report
        })
        .collect();

    // ---- Phase 4: retry-on-flake. Re-run carrick (only) for any gating suite;
    // adopt the first non-gating attempt. The oracle side is reused from phase 3
    // (no docker re-run), so this never overlaps docker. ----
    let retries = args.flake_retries;
    let gating_before = reports.iter().filter(|r| r.gating).count();
    if fail_fast.should_abort(gating_before) {
        write_reports(&args.results_path(), &reports)?;
        if let Some(failures_path) = &args.failures_md {
            let md = diagnostics::render_failures_markdown(&reports);
            shard::write_bytes_atomic(failures_path, md.as_bytes())?;
        }
        print_summary(&reports);
        eprintln!(
            "\nFAIL-FAST: {gating_before} gating verdict(s) exceeded max {}; \
             use --force for retries/bless/exhaustive classification",
            fail_fast.max_gating
        );
        return Ok(ExitCode::from(1));
    }
    if retries > 0 && gating_before > 0 {
        eprintln!(
            "phase 4/4: retry-on-flake — {gating_before} gating suite(s), up to {retries} retr{} each",
            if retries == 1 { "y" } else { "ies" }
        );
        let recovered = apply_flake_retries(
            &mut reports,
            retries,
            |r| r.gating,
            |i, attempt| {
                let s = &selected[i];
                let run_id = format!("conf-{pid}-r{i:02}-a{attempt}");
                let cout = engine::run_carrick(
                    s,
                    &carrick_bin,
                    &run_id,
                    &lane,
                    engine::CarrickTimeoutPolicy {
                        fast_timeout_s: args.carrick_fast_timeout_s,
                        timeout_cap_s: args.carrick_timeout_cap_s,
                        oracle_elapsed_ms: docker_sides[i].elapsed_ms,
                    },
                    soft_ctx_for(s),
                )
                .ok();
                let mut rep = build_report(
                    s,
                    cout.as_ref(),
                    &docker_sides[i],
                    classification,
                    lane.emits_syscall_census(),
                );
                save_transcript_for_report(
                    transcript_dir.as_deref(),
                    &results_path,
                    &mut rep,
                    cout.as_ref(),
                    runs > 1,
                );
                eprintln!(
                    "  [retry] {} attempt {attempt}/{retries} -> {}{}",
                    s.name,
                    rep.verdict.as_str(),
                    if rep.gating { "" } else { " (recovered)" }
                );
                rep
            },
        );
        let still = reports.iter().filter(|r| r.gating).count();
        eprintln!("retry-on-flake: {recovered} flake(s) recovered, {still} still gating");
    }

    write_reports(&args.results_path(), &reports)?;
    if let Some(failures_path) = &args.failures_md {
        let md = diagnostics::render_failures_markdown(&reports);
        shard::write_bytes_atomic(failures_path, md.as_bytes())?;
    }
    print_summary(&reports);

    let write_shard_sentinel = |exit_status: i32| -> anyhow::Result<()> {
        if let Some(spec) = shard_spec {
            shard::write_sentinel(
                &args.results_path(),
                &shard::ShardSentinel {
                    shard_index: spec.index,
                    rows_assigned: n,
                    rows_completed: reports.len(),
                    rows_complete: reports.len() == n,
                    exit_status,
                },
            )?;
        }
        Ok(())
    };

    if let Some(identity) = board_identity {
        identity.verify(&args.carrick_bin)?;
        let unstable = suiteboard::write_receipt(
            &board_path,
            &args.lane,
            docker_platform,
            runs,
            identity,
            &reports,
        )?;
        let failed = unstable || reports.iter().any(|report| report.gating);
        write_shard_sentinel(if failed { 1 } else { 0 })?;
        return Ok(if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }

    if args.closure {
        match validate_closure_reports(&selected, &reports) {
            Ok(()) => {
                eprintln!("\nOK: closure has complete MATCH coverage");
                write_shard_sentinel(0)?;
                return Ok(ExitCode::SUCCESS);
            }
            Err(error) => {
                eprintln!("\nFAIL: closure is incomplete: {error:#}");
                write_shard_sentinel(1)?;
                return Ok(ExitCode::from(1));
            }
        }
    }

    let gating = reports.iter().filter(|r| r.gating).count();

    if args.bless {
        bless(&args, &selected, tier, &reports)?;
    }

    if gating > 0 {
        eprintln!("\nFAIL: {gating} gating verdict(s) (REGRESSION / unexcused CRASH or TIMEOUT)");
        write_shard_sentinel(1)?;
        Ok(ExitCode::from(1))
    } else {
        eprintln!("\nOK: no regressions");
        write_shard_sentinel(0)?;
        Ok(ExitCode::SUCCESS)
    }
}

/// Whether a phase-1 carrick run's verdict is an artefact of HOW it was
/// measured rather than of what carrick did.
///
/// Two shapes qualify. A kill at the operator's diagnostic budget measured the
/// deadline, not the suite. A `Starved` timeout measured the box. Everything
/// else — a completed run, or a hang at the suite's own declared budget — is
/// already authoritative and is never re-run: Phase 1b is a confirmation pass,
/// not a retry loop.
fn needs_serial_confirmation(
    out: &engine::RunOutput,
    kind: Option<engine::TimeoutKind>,
) -> Option<ConfirmReason> {
    if !out.timed_out {
        return None;
    }
    if out.deadline.is_diagnostic() {
        return Some(ConfirmReason::BudgetKill);
    }
    kind.filter(|k| k.is_measurement_failure())
        .map(|_| ConfirmReason::Starved)
}

/// Split the confirmation candidates into the rows the wall-clock pool can
/// afford and the remainder, in suite-index order.
///
/// Each row reserves its DECLARED budget — the worst case it is allowed to
/// take — so the pass can never overrun the pool, and the split is a pure
/// function of the selection rather than of how the day went. The pass STOPS at
/// the first row that does not fit; it never reorders to squeeze small rows in,
/// because a reproducible prefix is worth more than a fuller one.
fn plan_serial_confirmation(candidates: &[(usize, u64)], pool_s: u64) -> (Vec<usize>, Vec<usize>) {
    let mut ran = Vec::new();
    let mut skipped = Vec::new();
    let mut spent_s = 0u64;
    for (index, declared_s) in candidates {
        if !skipped.is_empty() || spent_s.saturating_add(*declared_s) > pool_s {
            skipped.push(*index);
            continue;
        }
        spent_s += *declared_s;
        ran.push(*index);
    }
    (ran, skipped)
}

/// Adopt a confirmation run's report over the phase-1 one, retaining the load
/// run's kill observation as evidence.
///
/// Unconditional by design: the serial verdict wins even when it is worse. The
/// flake-retry path adopts the first NON-GATING attempt, which is
/// retry-until-green; this is the opposite.
fn adopt_serial_confirmation(
    mut serial: SuiteReport,
    confirmation: SerialConfirmation,
) -> SuiteReport {
    serial.confirmation = Some(confirmation);
    serial
}

/// SHA-256 of the binary under test, recorded at preflight and re-verified
/// before Phase 1b. `just build` replaces `target/release/carrick` underneath a
/// running gate, and a gate result belongs to exactly one binary.
fn binary_identity(path: &Path) -> anyhow::Result<String> {
    use sha2::Digest as _;
    // Operator-controlled CLI path in a local dev tool; same trust model as the
    // other IO helpers here.
    let bytes =
        ::std::fs::read(path) // nosemgrep
            .map_err(|error| {
                anyhow::anyhow!("cannot read {} for identity: {error}", path.display())
            })?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

/// The docker (oracle) side of one suite, already parsed — sourced either from a
/// fresh `docker run` or the committed oracle cache (so phase 3 is agnostic to
/// which).
struct DockerSide {
    served_ordinals: Option<Vec<u64>>,
    result: parsers::SuiteResult,
    run_id: String,
    argv: Vec<String>,
    elapsed_ms: Option<u64>,
    /// A fresh Docker deadline is an oracle failure even if buffered output
    /// happened to parse as all-pass; cached oracle results are never timed out.
    timed_out: bool,
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
enum ClassificationPolicy<'a> {
    Suiteboard,
    Closure,
    Baseline(&'a Baseline),
}

fn build_report(
    s: &Suite,
    cout: Option<&engine::RunOutput>,
    docker: &DockerSide,
    policy: ClassificationPolicy<'_>,
    census_required: bool,
) -> SuiteReport {
    let (mut c_raw, mut c_timed, c_runid, c_argv, c_elapsed_ms) = match cout {
        Some(o) => (
            o.raw(),
            o.timed_out,
            o.run_id.clone(),
            o.argv.clone(),
            Some(o.elapsed_ms),
        ),
        None => (
            parsers::Raw {
                stdout: String::new(),
                stderr: "carrick run failed to spawn".into(),
                exit_code: -1,
                timed_out: false,
            },
            false,
            String::new(),
            vec![],
            None,
        ),
    };
    let deadline = cout.map(|o| o.deadline);
    // Only meaningful on a TIMEOUT, and only when the host answered. A
    // transcript still growing at the kill outranks the duty/load ladder:
    // `[blocked]` must never be printed for a run that was demonstrably making
    // progress.
    let timeout_kind = cout.and_then(|o| {
        o.timeout_evidence.map(|e| {
            engine::classify_timeout_with_progress(&e, o.elapsed_ms, engine::PROGRESS_WINDOW_MS)
        })
    });

    if matches!(policy, ClassificationPolicy::Suiteboard) && suiteboard::inner_deadline(s, &c_raw) {
        c_timed = true;
        c_raw.timed_out = true;
    }
    let c_res = match policy {
        ClassificationPolicy::Suiteboard => suiteboard::parse(s, &c_raw),
        ClassificationPolicy::Closure => {
            parsers::parse_for_mode(verdict_kind(s), &c_raw, parsers::ParseMode::Closure)
        }
        ClassificationPolicy::Baseline(_) => parsers::parse(verdict_kind(s), &c_raw),
    };
    let d_res = &docker.result;
    let facts = || CarrickRunFacts {
        timed_out: c_timed,
        deadline,
        result: &c_res,
    };
    let mut cl = match policy {
        ClassificationPolicy::Suiteboard => classify_suiteboard(facts(), d_res),
        ClassificationPolicy::Closure => classify_closure(s, facts(), d_res, docker.timed_out),
        ClassificationPolicy::Baseline(baseline) => classify(s, facts(), d_res, baseline),
    };

    let has_census = c_raw
        .stderr
        .lines()
        .any(|line| line.starts_with(carrick_spec::syscall_census::MARKER));
    // Missing teardown after a kill retains the workload's original verdict.
    // Any evidence that did arrive is still checked, even on a killed row or
    // a lane with no required transport. Completed supported runs fail closed.
    let expects_teardown = census_required && cout.is_some() && !c_timed && c_raw.exit_code >= 0;
    if (has_census || expects_teardown)
        && let Err(error) = carrick_spec::syscall_census::check_log(
            &c_raw.stderr,
            docker.served_ordinals.as_deref(),
        )
    {
        cl.gating = true;
        if !matches!(cl.verdict, Verdict::Hung | Verdict::Capped) {
            cl.verdict = Verdict::Incomplete;
        }
        cl.new_diffs.push(format!("syscall census: {error}"));
    }

    let refusals = diagnostics::extract_refusals(&c_raw.stderr);
    let diagnostics = if cl.verdict != Verdict::Match {
        let (stdout_bytes, stderr_bytes, exit_code, exit_signal) = match cout {
            Some(o) => {
                let stdout_bytes = std::fs::read(&o.stdout_path).unwrap_or_default();
                let stderr_bytes = std::fs::read(&o.stderr_path).unwrap_or_default();
                let code = if o.timed_out || o.exit_signal.is_some() || o.exit_code < 0 {
                    None
                } else {
                    Some(o.exit_code)
                };
                let sig = if o.timed_out { None } else { o.exit_signal };
                (stdout_bytes, stderr_bytes, code, sig)
            }
            None => (Vec::new(), c_raw.stderr.as_bytes().to_vec(), None, None),
        };
        let (diag, _, _) = diagnostics::build_row_diagnostics(
            exit_code,
            exit_signal,
            c_timed,
            &stdout_bytes,
            &stderr_bytes,
            &cl.new_diffs,
        );
        Some(diag)
    } else {
        None
    };

    SuiteReport {
        name: s.name.clone(),
        ecosystem: s.ecosystem.as_str().to_string(),
        tier: tier_str(s.tier).to_string(),
        verdict: cl.verdict,
        gating: cl.gating,
        carrick: SideSummary {
            result: c_res.result,
            totals: c_res.totals,
        },
        docker: SideSummary {
            result: d_res.result,
            totals: d_res.totals.clone(),
        },
        perf: c_elapsed_ms.map(|elapsed_ms| perf_summary(elapsed_ms, docker.elapsed_ms)),
        timeout_kind,
        deadline,
        confirmation: None,
        new_diffs: cl.new_diffs,
        known_diffs: cl.known_diffs,
        carrick_run_id: c_runid,
        docker_run_id: docker.run_id.clone(),
        carrick_argv: c_argv,
        docker_argv: docker.argv.clone(),
        pairs: cl.pairs,
        refusals,
        diagnostics,
    }
}

fn save_transcript_for_report(
    transcript_dir: Option<&Path>,
    results_path: &Path,
    report: &mut SuiteReport,
    cout: Option<&engine::RunOutput>,
    disambiguate_samples: bool,
) {
    let Some(dir) = transcript_dir else {
        return;
    };
    let sample_suffix = disambiguate_samples.then_some(report.carrick_run_id.as_str());
    if report.verdict == Verdict::Match {
        let stale = dir.join(diagnostics::transcript_filename(
            &report.name,
            sample_suffix,
        ));
        let _ = std::fs::remove_file(stale);
        return;
    }
    let (stdout_bytes, stderr_bytes) = match cout {
        Some(o) => (
            std::fs::read(&o.stdout_path).unwrap_or_default(),
            std::fs::read(&o.stderr_path).unwrap_or_default(),
        ),
        None => (Vec::new(), b"carrick run failed to spawn".to_vec()),
    };
    match diagnostics::write_transcript_artifact(
        dir,
        report,
        &stdout_bytes,
        &stderr_bytes,
        sample_suffix,
    ) {
        Ok(Some(file_name)) => {
            let results_dir = results_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let rel = dir
                .strip_prefix(results_dir)
                .map(|prefix| prefix.join(&file_name))
                .unwrap_or_else(|_| dir.join(&file_name));
            if let Some(diag) = report.diagnostics.as_mut() {
                diag.transcript_path = Some(rel.to_string_lossy().into_owned());
            }
        }
        Ok(None) => {}
        Err(error) => {
            eprintln!(
                "warning: failed to write transcript for {}: {error}",
                report.name
            );
        }
    }
}

fn perf_summary(carrick_ms: u64, oracle_ms: Option<u64>) -> PerfSummary {
    PerfSummary {
        carrick_ms,
        oracle_ms,
        carrick_to_oracle_ratio: oracle_ms.and_then(|ms| {
            if ms == 0 {
                return None;
            }
            let ratio = carrick_ms as f64 / ms as f64;
            if ratio.is_finite() {
                Some((ratio * 100.0).round() / 100.0)
            } else {
                None
            }
        }),
    }
}

fn verdict_kind(s: &Suite) -> manifest::VerdictKind {
    s.verdict
}

/// Parse `--oracle-fill-profile` into the cache-key determinant it names.
fn parse_oracle_fill_profile(name: &str) -> anyhow::Result<oracle::ParserProfile> {
    match name {
        "closure" => Ok(oracle::ParserProfile::ClosureV3),
        "regression" => Ok(oracle::ParserProfile::Regression),
        "suiteboard" => Ok(oracle::ParserProfile::SuiteboardV1),
        other => anyhow::bail!(
            "unknown --oracle-fill-profile {other:?} (expected `closure`, `regression`, or `suiteboard`)"
        ),
    }
}

/// `--oracle-fill`: re-run the selected Linux oracle only for an explicitly named selection and
/// rewrite just those oracle-cache rows under one parser profile.
///
/// Repairing a suite DECLARATION mints a new determinant key, so the gate's row
/// for the repaired declaration does not exist. The closure gate rejects suite
/// filters (it is the gate), and `--refresh-oracle` on a closure run would
/// re-run all 2,127 oracles to capture one. This is the narrow docker-side
/// repair path.
///
/// Fails closed: an empty selection, a docker spawn failure, a timeout, or a
/// result the cache refuses to accept is an error, and the invalidated row is
/// left MISSING rather than silently reverting to the superseded oracle.
fn oracle_fill(
    args: &Args,
    selected: &[Suite],
    docker_platform: crate::lane::DockerPlatform,
    oracle_context: &OracleContext,
) -> anyhow::Result<ExitCode> {
    if args.closure {
        anyhow::bail!(
            "--oracle-fill is a docker-side repair tool, not a gate; it rejects --closure"
        );
    }
    // Filling the whole surface must be a deliberate `--refresh-oracle` run,
    // never a side effect of this flag.
    if args.ecosystem.is_empty() && args.suite.is_empty() && args.slice.is_empty() {
        anyhow::bail!("--oracle-fill requires an explicit --suite/--ecosystem/--slice selection");
    }
    if selected.is_empty() {
        anyhow::bail!("--oracle-fill selected no suites");
    }
    let profile = if args.is_suiteboard() {
        oracle::ParserProfile::SuiteboardV1
    } else {
        parse_oracle_fill_profile(&args.oracle_fill_profile)?
    };
    let parser_mode = match profile {
        oracle::ParserProfile::Regression => parsers::ParseMode::Regression,
        _ => parsers::ParseMode::Closure,
    };

    let pid = std::process::id();
    let mut cache = oracle_context.cache(&args.oracle_cache)?;
    eprintln!(
        "oracle-fill: {} suite(s), profile={}, platform={docker_platform:?} ({:?} only; \
         no carrick, no classification)",
        selected.len(),
        args.oracle_fill_profile,
        args.oracle,
    );

    let mut failures: Vec<String> = Vec::new();
    for (i, suite) in selected.iter().enumerate() {
        // Drop the existing row FIRST: a failed refresh must leave a miss, never
        // let a later gate fall back to the superseded oracle.
        cache.invalidate_for_profile(suite, docker_platform, profile);
        let run_id = format!("fill-{pid}-d{i:02}");
        let out = oracle_context.run(suite, &run_id, docker_platform);
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                failures.push(format!("{}: oracle spawn failed: {e:#}", suite.name));
                continue;
            }
        };
        if out.timed_out {
            failures.push(format!(
                "{}: oracle timed out after {} s — no oracle recorded",
                suite.name, suite.timeout_s
            ));
            continue;
        }
        let raw = out.raw();
        if profile == oracle::ParserProfile::SuiteboardV1 {
            let hung = suiteboard::inner_deadline(suite, &raw);
            let res = suiteboard::parse(suite, &raw);
            let stored = cache.insert_fresh_for_profile(
                suite,
                docker_platform,
                profile,
                res,
                Some(out.elapsed_ms),
                hung,
            );
            if stored {
                eprintln!(
                    "  [oracle {:?}] {}: {} ms ({})",
                    args.oracle, suite.name, out.elapsed_ms, out.run_id
                );
            } else {
                failures.push(format!(
                    "{}: {}",
                    suite.name,
                    if hung {
                        "oracle hung"
                    } else {
                        "cache refused the fresh oracle"
                    }
                ));
            }
            continue;
        }
        let res = parsers::parse_for_mode(verdict_kind(suite), &raw, parser_mode);
        let other = parsers::parse_for_mode(
            verdict_kind(suite),
            &raw,
            match parser_mode {
                parsers::ParseMode::Regression => parsers::ParseMode::Closure,
                parsers::ParseMode::Closure => parsers::ParseMode::Regression,
            },
        );
        eprintln!(
            "  [oracle {:?}] {} -> {:?} n={} pass={} fail={} broken={} skip={} ({} ms)\n\
                        raw: {} / {}",
            args.oracle,
            suite.name,
            res.result,
            res.totals.n,
            res.totals.passed,
            res.totals.failed,
            res.totals.broken,
            res.totals.skipped,
            out.elapsed_ms,
            out.stdout_path.display(),
            out.stderr_path.display(),
        );
        let (regression, closure) = match profile {
            oracle::ParserProfile::Regression => (res, other),
            _ => (other, res),
        };
        let (stored_regression, stored_closure) = cache.insert_fresh_both_profiles(
            suite,
            docker_platform,
            regression,
            closure,
            Some(out.elapsed_ms),
            out.timed_out,
        );
        // Only the NAMED profile is the repair being asked for; the other row
        // is a bonus that its own cacheability rule may legitimately refuse.
        let stored_named = match profile {
            oracle::ParserProfile::Regression => stored_regression,
            _ => stored_closure,
        };
        if !stored_named {
            failures.push(format!(
                "{}: cache refused the fresh oracle — row left missing",
                suite.name
            ));
        }
    }

    if cache.dirty() {
        cache.save()?;
        eprintln!("oracle-fill: wrote {}", args.oracle_cache.display());
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("oracle-fill error: {f}");
        }
        anyhow::bail!("{} suite(s) produced no oracle row", failures.len());
    }
    Ok(ExitCode::SUCCESS)
}

/// Import a completed gate's docker side into the oracle cache, reconstructing
/// each suite's docker `SuiteResult` from the per-id pairs recorded in
/// `results.jsonl` — so the (expensive) docker work of a finished run is captured
/// without re-running a single container. Suites whose report has no comparable
/// docker data (crash/timeout/oracle-fail) are skipped: they must be re-run.
fn seed_oracle(
    manifest_path: &Path,
    results: &Path,
    cache_path: &Path,
    docker_platform: lane::DockerPlatform,
) -> anyhow::Result<()> {
    // Operator-controlled CLI paths in a local dev tool — same trust model as the
    // other IO helpers below; not untrusted/network input.
    let manifest = Manifest::from_toml(&std::fs::read_to_string(manifest_path)?)?; // nosemgrep
    let by_name: std::collections::HashMap<&str, &Suite> = manifest
        .suite
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();
    let reports = read_reports(results)?;
    let mut cache = oracle::OracleCache::load(cache_path);
    let (mut seeded, mut skipped, mut unknown) = (0usize, 0usize, 0usize);
    for r in &reports {
        let Some(s) = by_name.get(r.name.as_str()) else {
            unknown += 1;
            continue;
        };
        match oracle::docker_result_from_report(r) {
            Some(res) => {
                let oracle_ms = r.perf.as_ref().and_then(|p| p.oracle_ms);
                if cache.insert(s, docker_platform, res, oracle_ms) {
                    seeded += 1;
                } else {
                    skipped += 1;
                }
            }
            None => skipped += 1,
        }
    }
    cache.save()?;
    eprintln!(
        "seeded {seeded} oracle(s) into {} from {} ({skipped} non-comparable skipped, {unknown} not in manifest)",
        cache_path.display(),
        results.display(),
    );
    Ok(())
}

/// What a `--bless` on a given lane is permitted to rewrite. The mature `hvf`
/// lane rewrites the SHARED baseline + `support-matrix.md` (the ground truth); a
/// kvm/bhyve/nvmm bring-up lane rewrites ONLY its own overlay
/// (`baseline.<key>.jsonl`) — never the shared baseline, never the matrix — so a
/// lane's observations can never overwrite the hvf ground truth. An unrecognized
/// lane is refused outright.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
enum BlessTarget {
    /// hvf: rewrite the shared `baseline.jsonl` + `docs/support-matrix.md`.
    SharedBaseline,
    /// kvm/bhyve/nvmm: rewrite ONLY `baseline.<key>.jsonl` (the overlay).
    LaneOverlay(&'static str),
}

/// Pure bless-guard decision (no IO): which artifact `--bless` may rewrite on
/// `lane`. Unit-tested directly — the side-effecting `bless` dispatches on this.
fn bless_target(lane: &str) -> Result<BlessTarget, String> {
    if lane == "hvf" {
        return Ok(BlessTarget::SharedBaseline);
    }
    match lane_overlay_key(lane) {
        Some(key) => Ok(BlessTarget::LaneOverlay(key)),
        None => Err(format!(
            "--bless: unrecognized lane {lane:?} — bless is the hvf lane (shared \
             baseline + matrix) or a kvm/bhyve/nvmm lane (its overlay only)"
        )),
    }
}

/// Whether `verdict` must block a `--bless` on `target`. TIMEOUT/CARRICK_CRASH are
/// genuine carrick failures and block on EVERY lane. ORACLE_FAIL (Docker produced
/// nothing comparable for this arch) blocks ONLY the mature hvf shared-baseline
/// bless: hvf runs the native arm64 oracle, which should always exist, so a missing
/// one is a broken oracle to fix before re-blessing. A kvm/bhyve/nvmm lane
/// blesses only its OWN overlay and runs an amd64 oracle that legitimately cannot
/// cover every suite yet, so ORACLE_FAIL there is an expected coverage gap, not a
/// bless blocker. Pure (no IO) so the guard is unit-tested directly.
impl Args {
    fn is_suiteboard(&self) -> bool {
        !self.slice.is_empty()
            || self.runs.is_some()
            || (self.oracle_fill && self.oracle_fill_profile == "suiteboard")
    }

    /// This run's results path: `--jsonl` when given, else a default keyed on
    /// lane/tier/filtering so runs cannot clobber each other.
    fn results_path(&self) -> PathBuf {
        self.jsonl.clone().unwrap_or_else(|| {
            if self.is_suiteboard() {
                return engine::raw_dir().join(format!(
                    "suiteboard-{}-{}.jsonl",
                    self.lane,
                    std::process::id()
                ));
            }
            let tier = parse_tier(&self.tier).unwrap_or(Tier::Full);
            let filtered = !self.ecosystem.is_empty() || !self.suite.is_empty();
            let mut path = default_results_path(&self.lane, tier, filtered);
            if self.oracle == lane::OracleBackend::Native || self.shard.is_some() {
                let backend = if self.oracle == lane::OracleBackend::Native {
                    "native"
                } else {
                    "docker"
                };
                let suffix = self.shard.as_deref().unwrap_or("all").replace('/', "-of-");
                path.set_file_name(format!(
                    "results.{}.{}.{}.jsonl",
                    self.lane, backend, suffix
                ));
            }
            path
        })
    }
}

/// Where a run's results land when `--jsonl` is not given.
///
/// This used to be a single fixed `results.jsonl`, which meant ANY later run
/// destroyed the previous one's data — and the cheap runs are exactly the ones
/// you fire while investigating an expensive one. A 2-suite reproduction
/// silently wiped the per-suite records of a 1175-suite full-tier run mid-triage
/// here, and only the 23 outlier lines that had already been echoed to a log
/// survived.
///
/// Keying the default on lane + tier + whether the run was filtered keeps runs
/// from overwriting each other in the ways that actually happen: a filtered
/// reproduction against an unfiltered gate, a smoke gate against a full one, and
/// one lane against another. `--jsonl` still points anywhere explicitly.
fn default_results_path(lane: &str, tier: Tier, filtered: bool) -> PathBuf {
    let lane = lane
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let suffix = if filtered { ".filtered" } else { "" };
    PathBuf::from(format!(
        "target/conformance/results.{lane}.{}{suffix}.jsonl",
        tier_str(tier)
    ))
}

/// A STARVED timeout measured the BOX, not carrick: the suite got little CPU
/// while the machine was oversubscribed, so the run proves nothing either way.
/// It must not block a bless (that would let an unrelated noisy neighbour veto
/// a baseline), and it must not be silently swallowed either — the summary
/// prints starved suites explicitly so a run whose measurements were invalid
/// is visible rather than quietly "fine".
fn timeout_blocks_bless(kind: Option<crate::engine::TimeoutKind>) -> bool {
    !kind.is_some_and(crate::engine::TimeoutKind::is_measurement_failure)
}

fn bless_blocks(target: BlessTarget, verdict: Verdict) -> bool {
    match verdict {
        // A BUDGET_KILL has no measured result at all, so there is nothing to
        // bless — and unlike a starved timeout it is not a measurement waiver:
        // the operator's deadline cut it off, not a busy box.
        Verdict::Incomplete
        | Verdict::Hung
        | Verdict::Timeout
        | Verdict::BudgetKill
        | Verdict::Capped
        | Verdict::NotRun
        | Verdict::ShardCrash
        | Verdict::CarrickCrash => true,
        Verdict::OracleFail => matches!(target, BlessTarget::SharedBaseline),
        Verdict::Match | Verdict::Diff | Verdict::Regression | Verdict::New => false,
    }
}

/// How a run's reports partition against the bless gate. Pure (no IO) so the
/// policy is unit-tested directly; the side-effecting [`bless`] only prints and
/// writes what this decides.
#[derive(::core::fmt::Debug, ::core::default::Default, ::core::cmp::PartialEq, ::core::cmp::Eq)]
struct BlessGate<'a> {
    /// Suites that must be resolved before this target can be blessed.
    blocking: Vec<&'a str>,
    /// Suites whose hang is deliberately carried via `--allow-hang`. Waived from
    /// `blocking` AND withheld from the written artifact.
    carried: Vec<&'a str>,
    /// `--allow-hang` names that did not actually block — a stale allowlist.
    stale: Vec<&'a str>,
    /// Timeouts that measured an oversubscribed box rather than carrick.
    starved: Vec<&'a str>,
}

fn bless_gate<'a>(
    target: BlessTarget,
    reports: &'a [SuiteReport],
    allow_hang: &'a [String],
) -> BlessGate<'a> {
    let allowed: std::collections::BTreeSet<&str> = allow_hang.iter().map(String::as_str).collect();
    let carried: Vec<&str> = reports
        .iter()
        .filter(|r| bless_blocks(target, r.verdict) && allowed.contains(r.name.as_str()))
        .map(|r| r.name.as_str())
        .collect();
    BlessGate {
        blocking: reports
            .iter()
            .filter(|r| bless_blocks(target, r.verdict) && timeout_blocks_bless(r.timeout_kind))
            .map(|r| r.name.as_str())
            .filter(|name| !allowed.contains(name))
            .collect(),
        // A name that no longer blocks is stale: report it so the list gets
        // pruned once the hang is fixed, instead of waiving a suite forever.
        stale: allowed
            .iter()
            .copied()
            .filter(|name| !carried.contains(name))
            .collect(),
        carried,
        starved: reports
            .iter()
            .filter(|r| !timeout_blocks_bless(r.timeout_kind))
            .map(|r| r.name.as_str())
            .collect(),
    }
}

fn bless(
    args: &Args,
    selected: &[Suite],
    tier: Tier,
    reports: &[SuiteReport],
) -> anyhow::Result<()> {
    if tier != Tier::Full || !args.ecosystem.is_empty() || !args.suite.is_empty() {
        anyhow::bail!(
            "--bless requires a full-tier, unfiltered run (no --tier smoke / --ecosystem / --suite)"
        );
    }
    // The shared baseline.jsonl + support-matrix.md are the hvf-lane ground
    // truth; a bring-up-lane bless writes ONLY that lane's overlay instead, so it
    // can never overwrite them with lane-specific observations.
    let target = bless_target(&args.lane).map_err(|e| anyhow::anyhow!(e))?;
    // Deliberately-carried hangs (--allow-hang). Named, warned, and left OUT of
    // the written artifact so the hang keeps gating until it is really fixed.
    let BlessGate {
        blocking: bad,
        carried,
        stale,
        starved,
    } = bless_gate(target, reports, &args.allow_hang);
    if !stale.is_empty() {
        eprintln!(
            "warning: --allow-hang named {} suite(s) that did NOT time out or crash; drop them \
             from the invocation: {}",
            stale.len(),
            stale.join(", ")
        );
    }
    if !carried.is_empty() {
        eprintln!(
            "warning: --allow-hang: blessing WITHOUT {} unresolved hang(s): {}. They are left \
             UNBLESSED (absent from the written artifact), so they keep failing against the \
             shared baseline and every future bless must name them again.",
            carried.len(),
            carried.join(", ")
        );
    }

    // Starved suites do not block, but they are NOT a clean bill of health:
    // their measurements were invalid, so say so loudly rather than let a
    // degraded box pass for a green one.
    if !starved.is_empty() {
        eprintln!(
            "warning: {} suite(s) TIMED OUT while the box was oversubscribed (STARVED) — their \
             results measured the machine, not carrick, and are being blessed as-is. Re-run on a \
             quiet box to get a real verdict for: {}",
            starved.len(),
            starved.join(", ")
        );
    }
    if !bad.is_empty() {
        // A shared-baseline (hvf) bless additionally blocks on ORACLE_FAIL; a
        // bring-up-lane overlay bless does not, so name only the verdicts that
        // actually block on this target.
        let blockers = match target {
            BlessTarget::SharedBaseline => "ORACLE_FAIL/TIMEOUT/CARRICK_CRASH",
            BlessTarget::LaneOverlay(_) => "TIMEOUT/CARRICK_CRASH",
        };
        anyhow::bail!(
            "--bless refused: resolve these {blockers} suites first: {}",
            bad.join(", ")
        );
    }
    let _ = selected; // (kept for symmetry / future per-suite bless)
    // Drop the carried hangs: a timeout has no measured result, so writing one
    // would bless "it hangs" as the expectation and retire the signal.
    let written: Vec<SuiteReport> = if carried.is_empty() {
        reports.to_vec()
    } else {
        reports
            .iter()
            .filter(|r| !carried.contains(&r.name.as_str()))
            .cloned()
            .collect()
    };
    let reports: &[SuiteReport] = &written;
    match target {
        BlessTarget::SharedBaseline => {
            write_baseline_reports(&args.baseline, reports)?;
            let md = matrix::render(reports);
            write_matrix(&md)?;
            eprintln!(
                "blessed: wrote {} and docs/support-matrix.md",
                args.baseline.display()
            );
        }
        BlessTarget::LaneOverlay(key) => {
            // ONLY the lane overlay — the shared baseline + matrix stay untouched.
            let overlay = overlay_path_for_key(&args.baseline, key);
            write_baseline_reports(&overlay, reports)?;
            eprintln!(
                "blessed {key} lane overlay: wrote {} (shared baseline + matrix left untouched)",
                overlay.display()
            );
        }
    }
    Ok(())
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
struct FailFast {
    force: bool,
    max_gating: usize,
}

impl FailFast {
    fn new(force: bool, max_gating: usize) -> Self {
        Self { force, max_gating }
    }

    fn should_abort(self, gating: usize) -> bool {
        !self.force && gating > self.max_gating
    }
}

/// Hand-rolled work-stealing pool (std only; mirrors conformance.rs::fan_out_indexed
/// but returns `Option<T>` to stay clear of the no-panic gate). Lane permits are
/// acquired before dispatch so blocked heavy suites do not monopolize workers
/// while other suites are runnable.
fn fan_out_scheduled<T: Send>(
    indices: &[usize],
    suites: &[Suite],
    workers: usize,
    lanes: &SchedulerLanes,
    f: impl Fn(usize) -> T + Sync,
) -> Vec<Option<T>> {
    fan_out_scheduled_with_stop(indices, suites, workers, lanes, || false, f)
}

fn fan_out_scheduled_with_stop<T: Send>(
    indices: &[usize],
    suites: &[Suite],
    workers: usize,
    lanes: &SchedulerLanes,
    should_stop: impl Fn() -> bool + Sync,
    f: impl Fn(usize) -> T + Sync,
) -> Vec<Option<T>> {
    let slots: Vec<Mutex<Option<T>>> = (0..indices.len()).map(|_| Mutex::new(None)).collect();
    let state = Mutex::new(ScheduleState {
        claimed: vec![false; indices.len()],
        completed: 0,
    });
    let changed = Condvar::new();
    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| {
                loop {
                    let job = {
                        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if state.completed == indices.len() || should_stop() {
                                break None;
                            }

                            let mut selected = None;
                            for (slot, suite_index) in indices.iter().copied().enumerate() {
                                if state.claimed[slot] {
                                    continue;
                                }
                                let suite = &suites[suite_index];
                                let Some(permit) = lanes.try_acquire(suite) else {
                                    if suite_requires_exclusive_lane(suite) {
                                        break;
                                    }
                                    continue;
                                };
                                state.claimed[slot] = true;
                                selected = Some((slot, suite_index, permit));
                                break;
                            }
                            if selected.is_some() {
                                break selected;
                            }

                            state = changed.wait(state).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let Some((slot, suite_index, permit)) = job else {
                        break;
                    };

                    let v = f(suite_index);
                    *slots[slot].lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
                    drop(permit);

                    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                    state.completed += 1;
                    changed.notify_all();
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
        .collect()
}

struct ScheduleState {
    claimed: Vec<bool>,
    completed: usize,
}

/// Retry-on-flake. A gating verdict on a suite that flips between identical-binary
/// runs (the Go-runtime-under-HVF races) is a flake, not a real regression —
/// empirically NOT fixable by serializing (see the flakiness note in memory). So
/// re-run each currently-gating item up to `retries` times; the FIRST attempt that
/// is non-gating is adopted (the representative good observation) and the item is
/// counted as recovered. If every attempt still gates, the original report is kept
/// (a consistent gate = a real regression). Generic over the item type so the
/// decision logic is unit-testable without the carrick binary; `rerun(i, attempt)`
/// produces a fresh report for item `i`. Returns the count recovered.
fn apply_flake_retries<T>(
    items: &mut [T],
    retries: usize,
    is_gating: impl Fn(&T) -> bool,
    mut rerun: impl FnMut(usize, usize) -> T,
) -> usize {
    let mut recovered = 0;
    for (i, item) in items.iter_mut().enumerate() {
        if !is_gating(item) {
            continue;
        }
        for attempt in 1..=retries {
            let fresh = rerun(i, attempt);
            if !is_gating(&fresh) {
                *item = fresh;
                recovered += 1;
                break;
            }
        }
    }
    recovered
}

fn worker_count(configured: Option<usize>) -> usize {
    configured.unwrap_or_else(default_worker_count).max(1)
}

fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|c| c.get().saturating_sub(2).clamp(1, 8))
        .unwrap_or(4)
}

fn cpython_worker_count(configured: Option<usize>, workers: usize) -> usize {
    configured
        .unwrap_or_else(|| workers.clamp(1, 4))
        .min(workers.max(1))
}

struct SchedulerLanes {
    state: Mutex<SchedulerLaneState>,
    cpython_heavy_limit: usize,
    generic_heavy_limit: usize,
}

#[derive(::core::default::Default)]
struct SchedulerLaneState {
    active_total: usize,
    active_cpython_heavy: usize,
    active_generic_heavy: usize,
    exclusive_active: bool,
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
enum SchedulerLaneKind {
    Light,
    CpythonHeavy,
    GenericHeavy,
    Exclusive,
}

impl SchedulerLanes {
    fn new(cpython_workers: usize) -> Self {
        Self {
            state: Mutex::new(SchedulerLaneState::default()),
            cpython_heavy_limit: cpython_workers.max(1),
            generic_heavy_limit: 1,
        }
    }

    fn try_acquire(&self, suite: &Suite) -> Option<Option<SchedulerPermit<'_>>> {
        let kind = if suite_requires_exclusive_lane(suite) {
            SchedulerLaneKind::Exclusive
        } else if suite.weight != Weight::Heavy {
            SchedulerLaneKind::Light
        } else if suite.ecosystem == Ecosystem::Cpython {
            SchedulerLaneKind::CpythonHeavy
        } else {
            SchedulerLaneKind::GenericHeavy
        };

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.exclusive_active {
            return None;
        }
        match kind {
            SchedulerLaneKind::Exclusive => {
                if state.active_total > 0 {
                    return None;
                }
                state.exclusive_active = true;
                state.active_total += 1;
            }
            SchedulerLaneKind::Light => {
                state.active_total += 1;
            }
            SchedulerLaneKind::CpythonHeavy => {
                if state.active_cpython_heavy >= self.cpython_heavy_limit {
                    return None;
                }
                state.active_cpython_heavy += 1;
                state.active_total += 1;
            }
            SchedulerLaneKind::GenericHeavy => {
                if state.active_generic_heavy >= self.generic_heavy_limit {
                    return None;
                }
                state.active_generic_heavy += 1;
                state.active_total += 1;
            }
        }
        Some(Some(SchedulerPermit { lanes: self, kind }))
    }

    fn release(&self, kind: SchedulerLaneKind) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active_total = state.active_total.saturating_sub(1);
        match kind {
            SchedulerLaneKind::Exclusive => {
                state.exclusive_active = false;
            }
            SchedulerLaneKind::Light => {}
            SchedulerLaneKind::CpythonHeavy => {
                state.active_cpython_heavy = state.active_cpython_heavy.saturating_sub(1);
            }
            SchedulerLaneKind::GenericHeavy => {
                state.active_generic_heavy = state.active_generic_heavy.saturating_sub(1);
            }
        }
    }
}

struct SchedulerPermit<'a> {
    lanes: &'a SchedulerLanes,
    kind: SchedulerLaneKind,
}

impl Drop for SchedulerPermit<'_> {
    fn drop(&mut self) {
        self.lanes.release(self.kind);
    }
}

fn suite_requires_exclusive_lane(suite: &Suite) -> bool {
    // These suites are reliable when run alone but can make little progress
    // when co-scheduled under HVF. Keep this as scheduling isolation, not a
    // timeout escape hatch: the underlying performance outliers still show up
    // in the per-suite timing ratios.
    const EXCLUSIVE_SUITES: &[&str] = &[
        "go-net_http",
        "ltp-execve05",
        "ltp-inotify09",
        "ltp-openat03",
        "ltp-select02",
    ];
    EXCLUSIVE_SUITES.contains(&suite.name.as_str())
}

/// Whether `suite` is applicable on the lane identified by `overlay_key` — the
/// amd64 bring-up lane's key from [`amd64_bringup_key`], or `None` for any arm64
/// lane (hvf, the lima `kvm` lane), where everything applies. The x86 bring-up
/// lanes (kvm/bhyve/nvmm) replay the arm64 manifest under `--platform
/// linux/amd64`; ecosystems carrick cannot yet run on x86 only yield ORACLE_FAIL
/// (no amd64 oracle) or CARRICK_CRASH (die at guest init), so an unfiltered run
/// skips them rather than waste a full fresh Docker pass and clutter the lane
/// overlay. This is a scope boundary (which ecosystems are brought up on x86),
/// not a per-testcase excuse — grep here to widen coverage as bring-up lands:
///   - CPython: no native x86 run exists yet (arm64/HVF-only) -> skip on EVERY
///     bring-up lane.
///   - Go / Node: run on kvm for discovery, but die at guest init on bhyve/nvmm
///     (Go's large pageAlloc PROT_NONE reservation) -> skip there until it lands.
///
/// LTP is the mature x86 ecosystem and ALWAYS applies; a missing amd64 LTP oracle
/// surfaces as a non-blocking ORACLE_FAIL (see `bless_blocks`), never a skip.
fn applies_to_lane(suite: &Suite, overlay_key: Option<&str>) -> bool {
    let Some(key) = overlay_key else {
        return true; // hvf: byte-for-byte the pre-filter behavior
    };
    match suite.ecosystem {
        Ecosystem::Ltp => true,
        Ecosystem::Cpython => false,
        Ecosystem::Go | Ecosystem::Node => key == "kvm",
    }
}

/// The lane-applicability skip key `select` should use: the bring-up lane's
/// overlay key (kvm/bhyve/nvmm) ONLY when the lane runs an amd64 guest — the x86
/// bring-up lanes that replay the arm64 manifest under `--platform linux/amd64`.
/// Every arm64 lane returns `None` (skip nothing). This is keyed on the guest
/// ARCH, not the overlay key, precisely because the arm64 lima `kvm` lane and the
/// amd64 `kvm-local` lane SHARE the "kvm" overlay key but must scope differently:
/// cpython/go/node run fine on the arm64 lima lane and must not be skipped there.
fn amd64_bringup_key(
    docker_platform: lane::DockerPlatform,
    lane_str: &str,
) -> Option<&'static str> {
    match docker_platform {
        lane::DockerPlatform::LinuxAmd64 => lane_overlay_key(lane_str),
        lane::DockerPlatform::LinuxArm64 => None,
    }
}

fn select(
    suites: &[Suite],
    tier: Tier,
    ecos: &[String],
    names: &[String],
    overlay_key: Option<&str>,
) -> Vec<Suite> {
    // An explicit --ecosystem/--suite is a deliberate opt-in (e.g. manual x86
    // discovery of a not-yet-applicable ecosystem), so it OVERRIDES the lane
    // applicability skip. An unfiltered run — every gate, including --bless —
    // gets the skip.
    let explicit = !ecos.is_empty() || !names.is_empty();
    let mut out: Vec<Suite> = suites
        .iter()
        .filter(|s| tier == Tier::Full || s.tier == Tier::Smoke)
        .filter(|s| ecos.is_empty() || ecos.iter().any(|e| e == s.ecosystem.as_str()))
        .filter(|s| names.is_empty() || names.iter().any(|nm| nm == &s.name))
        .filter(|s| explicit || applies_to_lane(s, overlay_key))
        .cloned()
        .collect();
    // Dispatch order = list order (fan_out hands out ascending indices), so sort
    // by ecosystem run-priority to control which suites START first. LTP (light,
    // ~40s, the syscall oracle we want feedback on first) leads; CPython (heavy,
    // ~300s, noisy) trails. A STABLE sort preserves the manifest's within-
    // ecosystem order so matrix rows / oracle-cache keys never churn. The
    // generated suites.toml stays untouched — this is the single authority on run
    // order, so it survives `--generate-suites` regeneration.
    out.sort_by_key(|s| eco_run_priority(s.ecosystem));
    out
}

/// Run-order rank for an ecosystem: lower dispatches first. LTP first, CPython
/// last (the user-requested ordering); go/node fill the middle.
fn eco_run_priority(eco: Ecosystem) -> u8 {
    match eco {
        Ecosystem::Ltp => 0,
        Ecosystem::Go => 1,
        Ecosystem::Node => 2,
        Ecosystem::Cpython => 3,
    }
}

fn parse_tier(s: &str) -> anyhow::Result<Tier> {
    match s {
        "smoke" => Ok(Tier::Smoke),
        "full" => Ok(Tier::Full),
        other => anyhow::bail!("--tier must be smoke|full, got {other:?}"),
    }
}

fn tier_str(t: Tier) -> &'static str {
    match t {
        Tier::Smoke => "smoke",
        Tier::Full => "full",
    }
}

fn print_summary(reports: &[SuiteReport]) {
    eprintln!("\n=== summary ===");
    for r in reports {
        let mark = if r.gating { "FAIL" } else { "ok  " };
        // Spec §error-handling: an image-pull/extract/disk failure must surface
        // as an INFRA problem, not read as a parity divergence. Still gating
        // (parity is unproven) — the annotation tells the operator where to look.
        let infra = if r.gating {
            infra_signature(&r.carrick_run_id)
                .map(|sig| format!("  [infra: {sig}]"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let perf = perf_annotation(r);
        // A bare TIMEOUT is not a diagnosis. Say WHY the deadline was missed so
        // the reader can tell "carrick hung" (blocked/spinning) from "this box
        // was too busy to measure anything" (starved) without re-running it.
        let why = r
            .timeout_kind
            .map(|k| format!(" [{}]", k.as_str()))
            .unwrap_or_default();
        eprintln!(
            "  {mark} {:14} {:40} carrick[{}] oracle[{}]{infra}{why}{perf}",
            r.verdict.as_str(),
            r.name,
            side(&r.carrick),
            side(&r.docker),
        );
    }
    print_perf_outliers(reports);
}

fn perf_annotation(r: &SuiteReport) -> String {
    let Some(perf) = &r.perf else {
        return String::new();
    };
    let Some(ratio) = perf.carrick_to_oracle_ratio else {
        return String::new();
    };
    if ratio < PERF_WARN_RATIO {
        return String::new();
    }
    let class = if ratio >= PERF_CRITICAL_RATIO {
        "critical"
    } else {
        "slow"
    };
    match perf.oracle_ms {
        Some(oracle_ms) => format!(
            "  [perf:{class} {:.2}x {}ms/{}ms]",
            ratio, perf.carrick_ms, oracle_ms
        ),
        None => format!("  [perf:{class} {:.2}x {}ms/?]", ratio, perf.carrick_ms),
    }
}

fn print_perf_outliers(reports: &[SuiteReport]) {
    let mut outliers: Vec<(&str, &PerfSummary)> = reports
        .iter()
        .filter_map(|r| {
            let perf = r.perf.as_ref()?;
            let ratio = perf.carrick_to_oracle_ratio?;
            if ratio >= PERF_WARN_RATIO {
                Some((r.name.as_str(), perf))
            } else {
                None
            }
        })
        .collect();
    outliers.sort_by(|a, b| {
        let ar = a.1.carrick_to_oracle_ratio.unwrap_or_default();
        let br = b.1.carrick_to_oracle_ratio.unwrap_or_default();
        br.total_cmp(&ar).then_with(|| a.0.cmp(b.0))
    });
    if outliers.is_empty() {
        return;
    }
    eprintln!("\n=== performance outliers (carrick/oracle >= {PERF_WARN_RATIO:.0}x) ===");
    for (name, perf) in outliers.into_iter().take(10) {
        let ratio = perf.carrick_to_oracle_ratio.unwrap_or_default();
        let oracle_ms = perf
            .oracle_ms
            .map(|ms| ms.to_string())
            .unwrap_or_else(|| "?".to_string());
        eprintln!(
            "  {:40} {:.2}x carrick={}ms oracle={}ms",
            name, ratio, perf.carrick_ms, oracle_ms
        );
    }
}

/// Scan a gating carrick run's captured stderr for known ENVIRONMENT failure
/// signatures (registry pull, layer extraction, disk). Returns the matching
/// line (trimmed) so the summary can label the failure as infra rather than a
/// behavioral divergence.
fn infra_signature(carrick_run_id: &str) -> Option<String> {
    const PATTERNS: &[&str] = &[
        "extract OCI layers",
        "No space left on device",
        "failed to resolve image",
        "failed to pull",
        "Connection refused",
        "connection refused",
    ];
    let path = engine::raw_dir().join(format!("{carrick_run_id}.err"));
    let text = std::fs::read_to_string(path).ok()?; // nosemgrep
    text.lines()
        .rev()
        .find(|l| PATTERNS.iter().any(|p| l.contains(p)))
        .map(|l| {
            let l = l.trim();
            // Keep the summary line readable (char-safe truncation).
            if l.chars().count() > 100 {
                format!("{}…", l.chars().take(100).collect::<String>())
            } else {
                l.to_string()
            }
        })
}

fn side(s: &SideSummary) -> String {
    if s.totals.n > 0 {
        format!("{}/{}", s.totals.passed, s.totals.n)
    } else {
        format!("{:?}", s.result)
    }
}

// ---- IO helpers ----
//
// Every path here comes from a CLI flag (operator-controlled, in a local dev
// tool) — not untrusted/network input — and reading/writing result files at
// operator-chosen locations IS the harness's job. The `// nosemgrep` markers
// acknowledge the path-traversal rule as a false positive in this context.

fn read_reports(path: &Path) -> anyhow::Result<Vec<SuiteReport>> {
    let text =
        std::fs::read_to_string(path) // nosemgrep
            .map_err(|e| {
                anyhow::anyhow!("cannot read {} ({e}) — run a pass first", path.display())
            })?;
    let mut v = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.is_empty() {
            v.push(serde_json::from_str::<SuiteReport>(line)?);
        }
    }
    Ok(v)
}

/// Resolve `--local-timeout-scale` for the selected lane.
///
/// Native hardware lanes (`kvm-local`, `bhyve-local`, `nvmm-local`) default to
/// `1.0`. Soft-CPU interpreter lanes (`soft-a64`, `soft-x86`) refuse to run
/// Carrick at scale `1.0` unless `--allow-unscaled-soft-timeout` is passed
/// explicitly, so CI workflows cannot silently run soft-CPU lanes with unscaled
/// native budgets.
fn resolve_local_timeout_scale(
    lane_name: &str,
    scale_arg: Option<f64>,
    allow_unscaled_soft: bool,
    runs_carrick: bool,
) -> anyhow::Result<f64> {
    let is_soft = matches!(
        lane_name,
        "soft-a64" | "soft-aarch64" | "soft-x86" | "soft-x86_64"
    );
    if is_soft && runs_carrick {
        match scale_arg {
            None => {
                if allow_unscaled_soft {
                    return Ok(1.0);
                }
                anyhow::bail!(
                    "--lane {lane_name} refuses default timeout scale 1.0: pass --local-timeout-scale <N> (> 1.0) \
                     or CARRICK_CONFORMANCE_LOCAL_TIMEOUT_SCALE, or pass --allow-unscaled-soft-timeout to explicitly run at 1.0"
                );
            }
            Some(scale) => {
                if !scale.is_finite() || scale < 1.0 {
                    anyhow::bail!("--local-timeout-scale must be finite and >= 1.0 (got {scale})");
                }
                if scale <= 1.0 && !allow_unscaled_soft {
                    anyhow::bail!(
                        "--lane {lane_name} refuses timeout scale 1.0 without --allow-unscaled-soft-timeout \
                         (pass --local-timeout-scale > 1.0)"
                    );
                }
                return Ok(scale);
            }
        }
    }
    let scale = scale_arg.unwrap_or(1.0);
    if !scale.is_finite() || scale < 1.0 {
        anyhow::bail!("--local-timeout-scale must be finite and >= 1.0 (got {scale})");
    }
    Ok(scale)
}

fn write_reports(path: &Path, reports: &[SuiteReport]) -> anyhow::Result<()> {
    let mut s = String::new();
    for r in reports {
        s.push_str(&serde_json::to_string(r)?);
        s.push('\n');
    }
    shard::write_bytes_atomic(path, s.as_bytes())
}

fn write_baseline_reports(path: &Path, reports: &[SuiteReport]) -> anyhow::Result<()> {
    let mut sanitized = reports.to_vec();
    for report in &mut sanitized {
        report.perf = None;
        report.refusals.clear();
        report.diagnostics = None;
    }
    write_reports(path, &sanitized)
}

fn write_matrix(md: &str) -> anyhow::Result<()> {
    std::fs::write("docs/support-matrix.md", md)?; // nosemgrep
    Ok(())
}

fn load_baseline(path: &Path) -> Baseline {
    match std::fs::read_to_string(path) {
        // nosemgrep
        Ok(t) => Baseline::from_jsonl(&t),
        Err(_) => Baseline::default(), // absent -> first run, everything NEW
    }
}

// ---- lane-derived baseline overlays (§4.4) ----
//
// Each carrick VMM bring-up lane carries its OWN baseline overlay so a
// lane-only divergence is a tracked gap in that lane, not a regression smuggled
// into the shared (hvf) ground truth. The overlay file is named
// `baseline.<key>.jsonl` and lives beside the shared `baseline.jsonl`.

/// The overlay KEY for a lane string (the `<key>` in `baseline.<key>.jsonl`).
/// kvm/bhyve/nvmm each map to their own overlay; the mature `hvf` lane (and any
/// unknown string) has NONE, because hvf IS the shared baseline ground truth.
///
/// The KVM backend runs under two guest arches whose results DIVERGE, so they
/// must get SEPARATE overlay files — sharing one would let an amd64 bless clobber
/// the arm64 lane's blessed entries (and cross-excuse arm64 regressions against
/// amd64 pairs, and vice versa). The amd64 native lane (`kvm-local`/`linux-kvm`)
/// keeps `baseline.kvm.jsonl` (the x86 bring-up excuse home, per AGENTS.md); the
/// arm64 lima lane (`kvm`) gets its own `baseline.kvm-arm64.jsonl`. bhyve/nvmm are
/// amd64-only (no arm64 sibling), so they need no arch suffix.
fn lane_overlay_key(lane: &str) -> Option<&'static str> {
    match lane {
        "kvm-local" | "linux-kvm" => Some("kvm"),
        "kvm" => Some("kvm-arm64"),
        "bhyve-local" | "freebsd-bhyve" => Some("bhyve"),
        "nvmm-local" | "netbsd-nvmm" => Some("nvmm"),
        _ => None,
    }
}

/// Build the overlay path for a key beside the shared baseline:
/// `<baseline-dir>/baseline.<key>.jsonl`.
fn overlay_path_for_key(baseline: &Path, key: &str) -> PathBuf {
    let dir = baseline.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!("baseline.{key}.jsonl"))
}

/// The lane-derived overlay path for a lane, or `None` for hvf/unknown (no
/// overlay). Derived from the shared baseline's directory so it tracks
/// `--baseline` if the operator relocates it.
fn lane_overlay_path(baseline: &Path, lane: &str) -> Option<PathBuf> {
    lane_overlay_key(lane).map(|key| overlay_path_for_key(baseline, key))
}

// ---- binary preflight (§4.5) ----

fn preflight(bin: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::metadata(bin) {
        Ok(m) => m,
        Err(_) => anyhow::bail!(
            "{} is missing — run `just build` (./scripts/build-signed.sh) first",
            bin.display()
        ),
    };
    // Signed-binary check: an unsigned binary makes every guest run HV_DENIED.
    let signed = Command::new("codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(bin)
        .output()
        .map(|o| {
            let s = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            s.contains("com.apple.security.hypervisor")
        })
        .unwrap_or(false);
    if !signed {
        anyhow::bail!(
            "{} is not signed with com.apple.security.hypervisor — run `just build` \
             (cargo build strips the entitlement; every guest run would be HV_DENIED)",
            bin.display()
        );
    }
    // Soft freshness backstop: WARN (never abort) if the binary looks older than
    // the newest runtime-crate source. Incremental cargo legitimately leaves an
    // unchanged artifact's mtime, so a strict abort would false-fire; warn only.
    if let (Ok(bin_t), Some(src_t)) = (meta.modified(), newest_runtime_src_mtime())
        && bin_t < src_t
    {
        eprintln!(
            "WARNING: {} looks STALE (older than a runtime-crate source) — \
             run `just build` to be sure you are testing HEAD. Continuing.",
            bin.display()
        );
    }
    Ok(())
}

/// Local Linux/KVM preflight: the binary is built for platform-linux and runs
/// on this host, so macOS codesign is irrelevant. Validate only the local
/// executable and `/dev/kvm` before the suite fan-out starts.
fn preflight_kvm_local(bin: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::metadata(bin) {
        Ok(m) => m,
        Err(_) => anyhow::bail!(
            "{} is missing — build carrick-cli with `--no-default-features --features platform-linux` first",
            bin.display()
        ),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        anyhow::ensure!(
            meta.permissions().mode() & 0o111 != 0,
            "{} exists but is not executable",
            bin.display()
        );
    }
    anyhow::ensure!(
        std::path::Path::new("/dev/kvm").exists(),
        "/dev/kvm is missing — `--lane kvm-local` must run on a Linux host with KVM"
    );
    if let (Ok(bin_t), Some(src_t)) = (meta.modified(), newest_runtime_src_mtime())
        && bin_t < src_t
    {
        eprintln!(
            "WARNING: {} looks STALE (older than a runtime-crate source) — \
             rebuild the platform-linux carrick binary to be sure you are testing HEAD. Continuing.",
            bin.display()
        );
    }
    Ok(())
}

/// Local soft-CPU preflight: validates the local `platform-linux` carrick
/// executable, any lane-specific guest kernel image, and the host OS/arch
/// without requiring a hardware VMM device.
fn preflight_soft_lane(
    lane: &lane::Lane,
    bin: &Path,
    el1_elf: Option<&Path>,
) -> anyhow::Result<()> {
    let meta = match std::fs::metadata(bin) {
        Ok(m) => m,
        Err(_) => anyhow::bail!(
            "{} is missing — build carrick-cli with `--no-default-features --features platform-linux` first",
            bin.display()
        ),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        anyhow::ensure!(
            meta.permissions().mode() & 0o111 != 0,
            "{} exists but is not executable",
            bin.display()
        );
    }
    if matches!(lane, lane::Lane::SoftA64(_)) {
        let elf_path = el1_elf.ok_or_else(|| {
            anyhow::anyhow!("--lane soft-a64 requires the linked production EL1 ELF via --el1-elf")
        })?;
        let magic = std::fs::read(elf_path)
            .map_err(|e| anyhow::anyhow!("read EL1 ELF {}: {e}", elf_path.display()))?;
        anyhow::ensure!(
            magic.starts_with(b"\x7fELF"),
            "{} is not an ELF (soft-run loads the linked EL1 ELF, not the flat image)",
            elf_path.display()
        );
    }
    check_soft_lane_host(lane, std::env::consts::OS, std::env::consts::ARCH)
}

fn check_soft_lane_host(lane: &lane::Lane, host_os: &str, host_arch: &str) -> anyhow::Result<()> {
    match lane {
        lane::Lane::SoftA64(_) => {
            anyhow::ensure!(
                host_os == "linux" && host_arch == "aarch64",
                "--lane soft-a64 requires a Linux arm64 host (HostBlockRunner)"
            );
            Ok(())
        }
        lane::Lane::SoftX86(_) => {
            anyhow::ensure!(
                host_os == "linux" && host_arch == "x86_64",
                "--lane soft-x86 requires a Linux x86_64 host"
            );
            Ok(())
        }
        other => anyhow::bail!("preflight_soft_lane called for non-soft lane {other:?}"),
    }
}

/// Local FreeBSD/bhyve preflight: the binary is built for platform-freebsd and
/// runs on this host, so macOS codesign is irrelevant. Validate only the local
/// executable and bhyve device before the suite fan-out starts.
fn preflight_bhyve_local(bin: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::metadata(bin) {
        Ok(m) => m,
        Err(_) => anyhow::bail!(
            "{} is missing — build carrick-cli with `--no-default-features --features platform-freebsd` first",
            bin.display()
        ),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        anyhow::ensure!(
            meta.permissions().mode() & 0o111 != 0,
            "{} exists but is not executable",
            bin.display()
        );
    }
    anyhow::ensure!(
        bhyve_device_available(Path::new("/dev/vmm"), Path::new("/dev/vmmctl")),
        "/dev/vmm or /dev/vmmctl is missing — `--lane bhyve-local` must run on a FreeBSD host with bhyve"
    );
    if let (Ok(bin_t), Some(src_t)) = (meta.modified(), newest_runtime_src_mtime())
        && bin_t < src_t
    {
        eprintln!(
            "WARNING: {} looks STALE (older than a runtime-crate source) — \
             rebuild the platform-freebsd carrick binary to be sure you are testing HEAD. Continuing.",
            bin.display()
        );
    }
    Ok(())
}

fn bhyve_device_available(vmm_dir: &Path, vmmctl: &Path) -> bool {
    vmm_dir.exists() || vmmctl.exists()
}

/// Local NetBSD/NVMM preflight: the binary is built for platform-netbsd and runs
/// on this host, so macOS codesign is irrelevant. Validate only the local
/// executable and NVMM device before the suite fan-out starts.
fn preflight_nvmm_local(bin: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::metadata(bin) {
        Ok(m) => m,
        Err(_) => anyhow::bail!(
            "{} is missing — build carrick-cli with `--no-default-features --features platform-netbsd` first",
            bin.display()
        ),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        anyhow::ensure!(
            meta.permissions().mode() & 0o111 != 0,
            "{} exists but is not executable",
            bin.display()
        );
    }
    anyhow::ensure!(
        std::path::Path::new("/dev/nvmm").exists(),
        "/dev/nvmm is missing — `--lane nvmm-local` must run on a NetBSD host with NVMM"
    );
    if let (Ok(bin_t), Some(src_t)) = (meta.modified(), newest_runtime_src_mtime())
        && bin_t < src_t
    {
        eprintln!(
            "WARNING: {} looks STALE (older than a runtime-crate source) — \
             rebuild the platform-netbsd carrick binary to be sure you are testing HEAD. Continuing.",
            bin.display()
        );
    }
    Ok(())
}

/// KVM-lane preflight: the local-binary checks do not apply (carrick lives in the
/// guest), so this validates the lima wiring instead — the VM is reachable, the
/// in-guest carrick binary exists, and the conformance registry is reachable from
/// the guest. The first two are FATAL (with actionable fixes); registry
/// unreachability is a WARNING (the pull may still resolve, or be a transient).
fn preflight_kvm(lane: &lane::Lane, carrick_in_guest: &Path) -> anyhow::Result<()> {
    let lane::Lane::Kvm(cfg) = lane else {
        return Ok(());
    };
    // 1. VM reachable.
    let ok = Command::new("limactl")
        .args(["shell", &cfg.vm, "--", "true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    anyhow::ensure!(
        ok,
        "lima VM '{}' not reachable — run `just lima-up` (or set --lima-vm).",
        cfg.vm
    );
    // 2. carrick-in-guest present (build it with scripts/conformance/build-carrick-in-lima.sh).
    let present = Command::new("limactl")
        .args(["shell", &cfg.vm, "--", "test", "-x"])
        .arg(carrick_in_guest)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    anyhow::ensure!(
        present,
        "carrick not built in guest at {} — run scripts/conformance/build-carrick-in-lima.sh and pass its output as --carrick-bin.",
        carrick_in_guest.display()
    );
    // 3. registry reachable from the guest (best-effort: curl the v2 API).
    let reg = format!("{}:5005", cfg.gateway);
    let reachable = Command::new("limactl")
        .args([
            "shell",
            &cfg.vm,
            "--",
            "bash",
            "-lc",
            &format!("curl -fsS http://{reg}/v2/ >/dev/null 2>&1"),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !reachable {
        eprintln!(
            "WARNING: conformance registry {reg} not reachable from the guest; \
             image pulls may fail. Ensure the mac registry is published (-p 5005:5000) \
             and {} resolves to the mac.",
            cfg.gateway
        );
    }
    Ok(())
}

fn newest_runtime_src_mtime() -> Option<std::time::SystemTime> {
    let mut newest: Option<std::time::SystemTime> = None;
    for c in RUNTIME_CRATES {
        walk_newest(&PathBuf::from("crates").join(c).join("src"), &mut newest);
    }
    newest
}

fn walk_newest(dir: &Path, newest: &mut Option<std::time::SystemTime>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk_newest(&p, newest);
        } else if p.extension().is_some_and(|x| x == "rs")
            && let Ok(t) = e.metadata().and_then(|m| m.modified())
            && newest.is_none_or(|n| t > n)
        {
            *newest = Some(t);
        }
    }
}

/// Resolve `(fast_timeout_s, timeout_cap_s)` for Phase 1 and `--dry-run`.
///
/// Suiteboard runs default to each suite's declared budget (`Some(0)`), scaled
/// by the lane's `timeout_scale`, on every lane including `soft-a64` (#3602).
/// An explicit `--carrick-timeout-cap-s <N>` (`N > 0`) is opt-in only and caps
/// long rows without loosening shorter ones; rows cut off at that cap are
/// classified as [`Verdict::Capped`] rather than hangs or failures.
fn effective_timeout_args(
    suiteboard: bool,
    fast_timeout_s: u64,
    timeout_cap_s: Option<u64>,
) -> (u64, Option<u64>) {
    if !suiteboard {
        return (fast_timeout_s, timeout_cap_s);
    }
    match timeout_cap_s {
        Some(cap) if cap > 0 => (cap, Some(cap)),
        _ => (fast_timeout_s, Some(0)),
    }
}

#[cfg(test)]
mod tests {
    /// `--oracle-fill` defaults to the CLOSURE profile, and names only the two
    /// real profiles.
    ///
    /// The two profiles are distinct cache keys. Filling `regression` when the
    /// closure gate is the consumer writes a row the gate never reads and leaves
    /// its own row missing — which is exactly how a repaired `node-libuv`
    /// declaration was recorded as "oracle refreshed" while the closure gate
    /// still had no oracle for it. Defaulting to `closure` makes the campaign's
    /// profile the one you get without asking.
    #[test]
    fn oracle_fill_profile_defaults_to_closure_and_rejects_unknown() {
        use super::{Args, oracle, parse_oracle_fill_profile};
        use clap::Parser as _;

        let args = Args::parse_from(["carrick-conformance", "--oracle-fill", "--suite", "x"]);
        assert_eq!(args.oracle_fill_profile, "closure");
        assert_eq!(
            parse_oracle_fill_profile(&args.oracle_fill_profile).unwrap(),
            oracle::ParserProfile::ClosureV3
        );
        assert_eq!(
            parse_oracle_fill_profile("regression").unwrap(),
            oracle::ParserProfile::Regression
        );
        assert!(parse_oracle_fill_profile("closure-v3").is_err());
        assert!(parse_oracle_fill_profile("").is_err());
    }

    /// A cheap run must never destroy an expensive one's data. This is not
    /// hypothetical: a 2-suite reproduction wiped the per-suite records of a
    /// 1175-suite full-tier run mid-triage, and only the handful of lines
    /// already echoed to a log survived.
    #[test]
    fn results_paths_do_not_collide_across_runs() {
        use super::default_results_path;
        let full = default_results_path("kvm-local", Tier::Full, false);
        let filtered = default_results_path("kvm-local", Tier::Full, true);
        let smoke = default_results_path("kvm-local", Tier::Smoke, false);
        let other_lane = default_results_path("hvf", Tier::Full, false);

        // The three ways runs actually clobbered each other, all now distinct.
        assert_ne!(
            full, filtered,
            "a filtered reproduction must not overwrite a gate"
        );
        assert_ne!(full, smoke, "a smoke gate must not overwrite a full one");
        assert_ne!(full, other_lane, "lanes must not overwrite each other");
        assert_ne!(filtered, smoke);

        assert!(full.to_string_lossy().contains("kvm-local"));
        assert!(full.to_string_lossy().contains("full"));
        assert!(filtered.to_string_lossy().contains("filtered"));
        assert!(!full.to_string_lossy().contains("filtered"));
    }

    #[test]
    fn results_path_sanitizes_lane_into_a_filename() {
        use super::default_results_path;
        // A lane string reaches the filesystem; anything path-ish in it must not
        // escape target/conformance/.
        let p = default_results_path("../../etc/passwd", Tier::Full, false);
        let s = p.to_string_lossy();
        assert!(!s.contains(".."), "lane must not traverse: {s}");
        assert!(s.starts_with("target/conformance/"), "{s}");
    }

    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn closure_build_report_uses_assertion_exact_parser() {
        let mut suite = suite("node-exact", Ecosystem::Node, Weight::Light);
        suite.verdict = crate::manifest::VerdictKind::Tap;
        let output = "TAP version 13\n1..1\nok 1 - alpha\n";
        let temp = std::env::temp_dir().join(format!(
            "carrick-conformance-closure-parser-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp).expect("create parser test directory");
        let stdout_path = temp.join("stdout");
        let stderr_path = temp.join("stderr");
        std::fs::write(&stdout_path, output).expect("write stdout fixture");
        std::fs::write(
            &stderr_path,
            concat!(
                "CARRICK_SYSCALL_CENSUS ",
                r#"{"refusal_evidence":{"schema":1,"isa":"aarch64","complete":true,"rows":[]}}"#,
                "\n",
            ),
        )
        .expect("write stderr fixture");
        let run = engine::RunOutput {
            stdout_path,
            stderr_path,
            exit_code: 0,
            exit_signal: None,
            timed_out: false,
            elapsed_ms: 1,
            run_id: "closure-parser-test".into(),
            argv: Vec::new(),
            deadline: engine::CarrickDeadline {
                declared_s: 30,
                effective_s: 30,
                origin: engine::DeadlineOrigin::Declared,
            },
            timeout_evidence: None,
        };
        let raw = parsers::Raw {
            stdout: output.into(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        };
        let docker = DockerSide {
            served_ordinals: None,
            result: parsers::parse_for_mode(
                crate::manifest::VerdictKind::Tap,
                &raw,
                parsers::ParseMode::Closure,
            ),
            run_id: "docker-test".into(),
            argv: Vec::new(),
            elapsed_ms: Some(1),
            timed_out: false,
        };

        let report = build_report(
            &suite,
            Some(&run),
            &docker,
            ClassificationPolicy::Closure,
            true,
        );
        assert_eq!(report.verdict, Verdict::Match);
        assert!(!report.gating);

        // A successful guest and identical assertion output must still be
        // rejected when a native child refused allowlisted mkdirat.
        std::fs::write(&run.stderr_path, concat!(
            "CARRICK_SYSCALL_CENSUS ",
            r#"{"refusal_evidence":{"schema":1,"isa":"aarch64","complete":true,"rows":[{"nr":34,"caller":"native_child","refused":1,"venue_refused":0,"allowlisted":true}]}}"#,
            "\n",
        )).expect("write refused-child evidence");
        let report = build_report(
            &suite,
            Some(&run),
            &docker,
            ClassificationPolicy::Closure,
            true,
        );
        assert!(report.gating);
        assert!(
            report
                .new_diffs
                .iter()
                .any(|diff| diff.contains("allowlisted syscall refused"))
        );

        let unsupported_refusal = build_report(
            &suite,
            Some(&run),
            &docker,
            ClassificationPolicy::Closure,
            false,
        );
        assert!(unsupported_refusal.gating);
        let refused_evidence = std::fs::read_to_string(&run.stderr_path).expect("retain evidence");

        // A killed row cannot publish teardown evidence. Preserve its
        // existing classification instead of manufacturing a census regression.
        std::fs::write(&run.stderr_path, "").expect("remove teardown evidence");
        let unsupported = build_report(
            &suite,
            Some(&run),
            &docker,
            ClassificationPolicy::Closure,
            false,
        );
        assert_eq!(unsupported.verdict, Verdict::Match);
        assert!(!unsupported.gating);
        let missing = build_report(
            &suite,
            Some(&run),
            &docker,
            ClassificationPolicy::Closure,
            true,
        );
        assert!(missing.gating);
        assert!(
            missing
                .new_diffs
                .iter()
                .any(|diff| diff.contains("missing syscall refusal census"))
        );
        let mut killed = run;
        killed.timed_out = true;
        killed.exit_code = -1;
        let report = build_report(
            &suite,
            Some(&killed),
            &docker,
            ClassificationPolicy::Closure,
            true,
        );
        assert!(
            !report
                .new_diffs
                .iter()
                .any(|diff| diff.contains("syscall census"))
        );

        std::fs::write(&killed.stderr_path, refused_evidence).expect("retain killed-row evidence");
        let refused_kill = build_report(
            &suite,
            Some(&killed),
            &docker,
            ClassificationPolicy::Closure,
            true,
        );
        assert!(
            refused_kill
                .new_diffs
                .iter()
                .any(|diff| diff.contains("allowlisted syscall refused"))
        );

        std::fs::remove_dir_all(temp).expect("remove parser test directory");
    }

    #[test]
    fn select_dispatches_ltp_first_cpython_last() {
        use Ecosystem::*;
        // Deliberately interleaved input — the manifest's natural order is
        // go-build/node/cpython/go/ltp, which we must NOT inherit.
        let suites = vec![
            suite("cpython-a", Cpython, Weight::Heavy),
            suite("go-a", Go, Weight::Heavy),
            suite("ltp-a", Ltp, Weight::Light),
            suite("node-a", Node, Weight::Heavy),
            suite("cpython-b", Cpython, Weight::Heavy),
            suite("ltp-b", Ltp, Weight::Light),
            suite("go-b", Go, Weight::Heavy),
        ];
        let out = select(&suites, Tier::Full, &[], &[], None);

        // LTP dispatched first, CPython last; ecosystem blocks are contiguous
        // and in run-priority order (ltp < go < node < cpython).
        let order: Vec<&str> = out.iter().map(|s| s.ecosystem.as_str()).collect();
        assert_eq!(
            order,
            ["ltp", "ltp", "go", "go", "node", "cpython", "cpython"]
        );

        // The sort is STABLE: within an ecosystem the manifest order survives
        // (so the matrix rows and oracle-cache keys do not churn).
        let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "ltp-a",
                "ltp-b",
                "go-a",
                "go-b",
                "node-a",
                "cpython-a",
                "cpython-b"
            ]
        );
    }

    #[test]
    fn applies_to_lane_scopes_ecosystems_per_bringup_lane() {
        use Ecosystem::*;
        let ltp = suite("ltp-x", Ltp, Weight::Light);
        let go = suite("go-x", Go, Weight::Heavy);
        let node = suite("node-x", Node, Weight::Heavy);
        let cpy = suite("cpython-x", Cpython, Weight::Heavy);

        // hvf (None): everything applies — the mature lane is unchanged.
        for s in [&ltp, &go, &node, &cpy] {
            assert!(applies_to_lane(s, None), "{} on hvf", s.name);
        }

        // kvm: CPython is not brought up on x86 yet -> skipped; Go/Node run for
        // discovery; LTP (the mature x86 ecosystem) always applies.
        assert!(applies_to_lane(&ltp, Some("kvm")));
        assert!(applies_to_lane(&go, Some("kvm")));
        assert!(applies_to_lane(&node, Some("kvm")));
        assert!(!applies_to_lane(&cpy, Some("kvm")));

        // bhyve / nvmm: only LTP — Go/Node die at guest init, CPython unbuilt.
        for key in ["bhyve", "nvmm"] {
            assert!(applies_to_lane(&ltp, Some(key)), "ltp on {key}");
            assert!(!applies_to_lane(&go, Some(key)), "go on {key}");
            assert!(!applies_to_lane(&node, Some(key)), "node on {key}");
            assert!(!applies_to_lane(&cpy, Some(key)), "cpython on {key}");
        }
    }

    #[test]
    fn amd64_bringup_key_guards_on_guest_arch() {
        use lane::DockerPlatform::*;
        // amd64 bring-up lanes (and their aliases) resolve to their overlay key,
        // which drives the skip. Note `linux-kvm` is an alias of the amd64
        // `kvm-local` lane, NOT the arm64 lima lane.
        assert_eq!(amd64_bringup_key(LinuxAmd64, "kvm-local"), Some("kvm"));
        assert_eq!(amd64_bringup_key(LinuxAmd64, "linux-kvm"), Some("kvm"));
        assert_eq!(amd64_bringup_key(LinuxAmd64, "bhyve-local"), Some("bhyve"));
        assert_eq!(amd64_bringup_key(LinuxAmd64, "nvmm-local"), Some("nvmm"));
        // arm64 lanes skip NOTHING. The lima `kvm` lane is the collision case: it
        // is arm64 yet SHARES the "kvm" overlay key with the amd64 `kvm-local`
        // lane, so keying on arch (not the key) is what stops cpython/go/node being
        // wrongly skipped on it.
        assert_eq!(amd64_bringup_key(LinuxArm64, "kvm"), None);
        assert_eq!(amd64_bringup_key(LinuxArm64, "hvf"), None);
    }

    #[test]
    fn select_drops_nonapplicable_ecosystems_on_bringup_lanes() {
        use Ecosystem::*;
        let suites = vec![
            suite("ltp-a", Ltp, Weight::Light),
            suite("go-a", Go, Weight::Heavy),
            suite("node-a", Node, Weight::Heavy),
            suite("cpython-a", Cpython, Weight::Heavy),
        ];

        // hvf runs everything (byte-for-byte the pre-filter behavior).
        let hvf: Vec<&str> = select(&suites, Tier::Full, &[], &[], None)
            .iter()
            .map(|s| s.ecosystem.as_str())
            .collect();
        assert_eq!(hvf, ["ltp", "go", "node", "cpython"]);

        // kvm drops CPython only.
        let kvm: Vec<&str> = select(&suites, Tier::Full, &[], &[], Some("kvm"))
            .iter()
            .map(|s| s.ecosystem.as_str())
            .collect();
        assert_eq!(kvm, ["ltp", "go", "node"]);

        // bhyve / nvmm keep LTP only.
        for key in ["bhyve", "nvmm"] {
            let got: Vec<&str> = select(&suites, Tier::Full, &[], &[], Some(key))
                .iter()
                .map(|s| s.ecosystem.as_str())
                .collect();
            assert_eq!(got, ["ltp"], "lane {key}");
        }

        // An explicit --ecosystem OVERRIDES the skip (manual x86 discovery): asking
        // for cpython on bhyve still selects it, despite it being non-applicable.
        let forced: Vec<&str> = select(
            &suites,
            Tier::Full,
            &["cpython".to_string()],
            &[],
            Some("bhyve"),
        )
        .iter()
        .map(|s| s.ecosystem.as_str())
        .collect();
        assert_eq!(forced, ["cpython"]);
    }

    #[test]
    fn lane_overlay_path_is_lane_derived() {
        let baseline = Path::new("scripts/conformance/baseline.jsonl");
        // Each bring-up lane (and its aliases) derives its OWN overlay file
        // beside the shared baseline. The KVM backend's two guest arches get
        // SEPARATE files: amd64 native (`kvm-local`/`linux-kvm`) -> baseline.kvm,
        // arm64 lima (`kvm`) -> baseline.kvm-arm64, so neither clobbers the other.
        for (lane, want) in [
            ("kvm", "scripts/conformance/baseline.kvm-arm64.jsonl"),
            ("kvm-local", "scripts/conformance/baseline.kvm.jsonl"),
            ("linux-kvm", "scripts/conformance/baseline.kvm.jsonl"),
            ("bhyve-local", "scripts/conformance/baseline.bhyve.jsonl"),
            ("freebsd-bhyve", "scripts/conformance/baseline.bhyve.jsonl"),
            ("nvmm-local", "scripts/conformance/baseline.nvmm.jsonl"),
            ("netbsd-nvmm", "scripts/conformance/baseline.nvmm.jsonl"),
        ] {
            assert_eq!(
                lane_overlay_path(baseline, lane).as_deref(),
                Some(Path::new(want)),
                "lane {lane} overlay path"
            );
        }
        // hvf (the shared ground truth) and any unknown lane have NO overlay —
        // including the retired local spellings, which are no longer lanes.
        for lane in ["hvf", "bogus", "hvpatch", "macos-hvpatch"] {
            assert_eq!(lane_overlay_path(baseline, lane), None, "lane {lane}");
        }
    }

    #[test]
    fn lane_overlay_path_tracks_baseline_directory() {
        // The overlay lives beside whatever `--baseline` points at, not a
        // hard-coded scripts/conformance prefix.
        assert_eq!(
            lane_overlay_path(Path::new("/tmp/custom/baseline.jsonl"), "bhyve-local").as_deref(),
            Some(Path::new("/tmp/custom/baseline.bhyve.jsonl"))
        );
    }

    #[test]
    fn bless_target_guards_per_lane() {
        // hvf rewrites the shared baseline + matrix.
        assert_eq!(bless_target("hvf"), Ok(BlessTarget::SharedBaseline));
        // Each bring-up lane writes ONLY its own overlay key, never the shared
        // baseline. The two KVM guest arches write SEPARATE overlays: arm64 lima
        // `kvm` -> "kvm-arm64", amd64 native `kvm-local` -> "kvm".
        assert_eq!(
            bless_target("kvm"),
            Ok(BlessTarget::LaneOverlay("kvm-arm64"))
        );
        assert_eq!(
            bless_target("kvm-local"),
            Ok(BlessTarget::LaneOverlay("kvm"))
        );
        assert_eq!(
            bless_target("bhyve-local"),
            Ok(BlessTarget::LaneOverlay("bhyve"))
        );
        assert_eq!(
            bless_target("nvmm-local"),
            Ok(BlessTarget::LaneOverlay("nvmm"))
        );
        // An unrecognized lane is refused outright (no silent shared-baseline
        // write) — including the retired local lane spellings. `hvf` is the ONE
        // local macOS lane, so blessing the shared baseline has to be spelled
        // that way and cannot be reached under an old name.
        for lane in ["rosetta", "hvpatch", "macos-hvpatch"] {
            assert!(bless_target(lane).is_err(), "lane {lane}");
        }
    }

    #[test]
    fn bless_blocks_scopes_oracle_fail_to_shared_baseline() {
        use Verdict::*;
        let overlay = BlessTarget::LaneOverlay("kvm");
        let shared = BlessTarget::SharedBaseline;

        // TIMEOUT / CARRICK_CRASH are genuine carrick failures: they block on
        // EVERY lane, mature or bring-up.
        for target in [shared, overlay] {
            assert!(
                bless_blocks(target, Timeout),
                "TIMEOUT must block {target:?}"
            );
            assert!(
                bless_blocks(target, CarrickCrash),
                "CARRICK_CRASH must block {target:?}"
            );
        }

        // ORACLE_FAIL blocks the mature hvf shared-baseline bless (the arm64
        // oracle should always exist)...
        assert!(bless_blocks(shared, OracleFail));
        // ...but NOT a bring-up lane's overlay bless, where the amd64 oracle
        // legitimately can't cover every suite yet.
        assert!(!bless_blocks(overlay, OracleFail));

        // Comparison verdicts never block a bless on any target.
        for target in [shared, overlay] {
            for v in [Match, Diff, Regression, New] {
                assert!(!bless_blocks(target, v), "{v:?} must not block {target:?}");
            }
        }
    }

    #[test]
    fn flake_retry_adopts_first_nongating_attempt() {
        // (name, gating): i0 clean, i1 flaky (recovers on 2nd attempt), i2 hard.
        let mut items = vec![("clean", false), ("flaky", true), ("hard", true)];
        let mut calls: Vec<(usize, usize)> = Vec::new();
        let recovered = apply_flake_retries(
            &mut items,
            2,
            |x| x.1,
            |i, attempt| {
                calls.push((i, attempt));
                if i == 1 && attempt >= 2 {
                    ("flaky", false) // recovers on the 2nd attempt
                } else if i == 1 {
                    ("flaky", true) // 1st attempt still gating
                } else {
                    ("hard", true) // i2 never recovers
                }
            },
        );

        // Clean (non-gating) item is never retried.
        assert!(!calls.iter().any(|(i, _)| *i == 0));
        // Flaky item: retried twice, adopted the recovered (non-gating) attempt.
        assert_eq!(items[1], ("flaky", false));
        assert_eq!(calls.iter().filter(|(i, _)| *i == 1).count(), 2);
        // Hard item: retried up to the cap, never recovered, original kept gating.
        assert_eq!(items[2], ("hard", true));
        assert_eq!(calls.iter().filter(|(i, _)| *i == 2).count(), 2);
        assert_eq!(recovered, 1);
    }

    #[test]
    fn flake_retry_zero_retries_is_a_noop() {
        let mut items = vec![("a", true), ("b", false)];
        let mut called = false;
        let recovered = apply_flake_retries(
            &mut items,
            0,
            |x| x.1,
            |_, _| {
                called = true;
                ("x", false)
            },
        );
        assert!(!called, "retries=0 must run nothing");
        assert_eq!(recovered, 0);
        assert_eq!(items, vec![("a", true), ("b", false)]);
    }

    #[test]
    fn perf_summary_rounds_and_omits_zero_oracle_ratios() {
        let with_oracle = perf_summary(12_345, Some(1_000));
        assert_eq!(with_oracle.carrick_ms, 12_345);
        assert_eq!(with_oracle.oracle_ms, Some(1_000));
        assert_eq!(with_oracle.carrick_to_oracle_ratio, Some(12.35));

        let zero_oracle = perf_summary(12_345, Some(0));
        assert_eq!(zero_oracle.carrick_to_oracle_ratio, None);

        let cached_without_timing = perf_summary(12_345, None);
        assert_eq!(cached_without_timing.oracle_ms, None);
        assert_eq!(cached_without_timing.carrick_to_oracle_ratio, None);
    }

    fn gate_report(
        name: &str,
        verdict: Verdict,
        timeout_kind: Option<crate::engine::TimeoutKind>,
    ) -> SuiteReport {
        SuiteReport {
            name: name.to_string(),
            ecosystem: "ltp".to_string(),
            tier: "full".to_string(),
            verdict,
            gating: false,
            carrick: SideSummary {
                result: parsers::SuiteOutcome::Success,
                totals: parsers::Totals::default(),
            },
            docker: SideSummary {
                result: parsers::SuiteOutcome::Success,
                totals: parsers::Totals::default(),
            },
            perf: None,
            timeout_kind,
            deadline: None,
            confirmation: None,
            new_diffs: Vec::new(),
            known_diffs: Vec::new(),
            carrick_run_id: "conf-test-c00".to_string(),
            docker_run_id: "<cached>".to_string(),
            carrick_argv: vec!["carrick".to_string()],
            docker_argv: vec!["docker".to_string()],
            pairs: Default::default(),
            refusals: Vec::new(),
            diagnostics: None,
        }
    }

    /// `--allow-hang` waives a named hang from the bless gate WITHOUT turning it
    /// into a blessed expectation: the suite lands in `carried` (withheld from the
    /// written artifact by `bless`) rather than merely dropping out of `blocking`.
    /// Blessing "it times out" would make the next identical hang compare MATCH.
    #[test]
    fn allow_hang_carries_named_hangs_and_still_blocks_the_rest() {
        use crate::engine::TimeoutKind;
        let target = BlessTarget::LaneOverlay("kvm");
        let reports = [
            gate_report(
                "ltp-epoll-ltp",
                Verdict::Timeout,
                Some(TimeoutKind::Blocked),
            ),
            gate_report("ltp-select04", Verdict::Timeout, Some(TimeoutKind::Blocked)),
            gate_report("ltp-other", Verdict::Timeout, Some(TimeoutKind::Blocked)),
            gate_report("ltp-fine", Verdict::Match, None),
        ];

        let allow = vec!["ltp-epoll-ltp".to_string(), "ltp-select04".to_string()];
        let gate = bless_gate(target, &reports, &allow);
        assert_eq!(gate.carried, vec!["ltp-epoll-ltp", "ltp-select04"]);
        // An un-named hang still blocks: the waiver is per-suite, not a blanket
        // "ignore timeouts" switch.
        assert_eq!(gate.blocking, vec!["ltp-other"]);
        assert!(gate.stale.is_empty());

        // With no allowlist every hang blocks and nothing is carried.
        let gate = bless_gate(target, &reports, &[]);
        assert_eq!(
            gate.blocking,
            vec!["ltp-epoll-ltp", "ltp-select04", "ltp-other"]
        );
        assert!(gate.carried.is_empty());
    }

    fn run_output(timed_out: bool, deadline: engine::CarrickDeadline) -> engine::RunOutput {
        engine::RunOutput {
            stdout_path: PathBuf::from("/dev/null"),
            stderr_path: PathBuf::from("/dev/null"),
            exit_code: if timed_out { -1 } else { 0 },
            exit_signal: None,
            timed_out,
            elapsed_ms: 14_181,
            run_id: "conf-test-c00".to_string(),
            argv: Vec::new(),
            deadline,
            timeout_evidence: None,
        }
    }

    fn diagnostic() -> engine::CarrickDeadline {
        engine::CarrickDeadline {
            declared_s: 300,
            effective_s: 14,
            origin: engine::DeadlineOrigin::AdaptiveOracle,
        }
    }

    fn declared() -> engine::CarrickDeadline {
        engine::CarrickDeadline {
            declared_s: 300,
            effective_s: 300,
            origin: engine::DeadlineOrigin::Declared,
        }
    }

    /// Phase 1b costs real wall-clock time, so it re-runs EXACTLY the rows whose
    /// phase-1 verdict is an artefact of how the row was measured: cut off at the
    /// operator's diagnostic budget, or starved by a busy box. A timeout at the
    /// suite's own declared budget is a real hang and is not re-measured, and a
    /// completed run — MATCH or CRASH — is already authoritative.
    #[test]
    fn needs_serial_confirmation_selects_only_budget_kills_and_starvation() {
        use crate::engine::TimeoutKind;
        assert_eq!(
            needs_serial_confirmation(&run_output(true, diagnostic()), Some(TimeoutKind::Blocked)),
            Some(ConfirmReason::BudgetKill)
        );
        assert_eq!(
            needs_serial_confirmation(
                &run_output(true, diagnostic()),
                Some(TimeoutKind::Progressing)
            ),
            Some(ConfirmReason::BudgetKill)
        );
        assert_eq!(
            needs_serial_confirmation(&run_output(true, declared()), Some(TimeoutKind::Starved)),
            Some(ConfirmReason::Starved),
            "a starved measurement measured the box, so re-measure it quiet"
        );
        assert_eq!(
            needs_serial_confirmation(&run_output(true, declared()), Some(TimeoutKind::Blocked)),
            None,
            "a hang at the DECLARED budget is a real hang, not a measurement artefact"
        );
        // A completed run (MATCH, or a CRASH that produced output) is already
        // authoritative whichever budget it ran under.
        assert_eq!(
            needs_serial_confirmation(&run_output(false, diagnostic()), None),
            None
        );
        assert_eq!(
            needs_serial_confirmation(&run_output(false, declared()), None),
            None
        );
    }

    /// The confirmation pass is bounded by a wall-clock pool and MUST NOT
    /// truncate silently: the rows it could not afford are named individually and
    /// keep their `BudgetKill`, which blocks bless. Planning reserves each row's
    /// DECLARED budget (the worst case it is allowed to take), in suite-index
    /// order, so the split is reproducible.
    #[test]
    fn serial_confirmation_pool_stops_and_names_the_remainder() {
        let candidates = [(0usize, 300u64), (3, 300), (7, 300), (9, 30)];
        let (ran, skipped) = plan_serial_confirmation(&candidates, 900);
        assert_eq!(ran, vec![0, 3, 7]);
        assert_eq!(skipped, vec![9], "the remainder is named, never dropped");

        // An exact `0` disables the pass entirely (the bisection hatch).
        let (ran, skipped) = plan_serial_confirmation(&candidates, 0);
        assert!(ran.is_empty());
        assert_eq!(skipped, vec![0, 3, 7, 9]);

        // A single row larger than the whole pool is skipped, not run
        // unbounded.
        let (ran, skipped) = plan_serial_confirmation(&[(4usize, 1_800u64)], 900);
        assert!(ran.is_empty());
        assert_eq!(skipped, vec![4]);
    }

    /// Confirmation is single-shot and adopts the serial verdict UNCONDITIONALLY,
    /// including a worse one. It is not `--flake-retries`, which adopts the first
    /// non-gating attempt; retry-until-green is forbidden.
    #[test]
    fn serial_confirmation_adopts_the_serial_verdict_even_when_worse() {
        let mut load = gate_report("go-net", Verdict::BudgetKill, None);
        load.perf = Some(perf_summary(8_229, Some(2_500)));
        let mut serial = gate_report("go-net", Verdict::Regression, None);
        serial.gating = true;
        serial.perf = Some(perf_summary(21_400, Some(2_500)));

        let adopted = adopt_serial_confirmation(
            serial,
            SerialConfirmation {
                reason: ConfirmReason::BudgetKill,
                load_ms: 8_229,
                load_budget_ms: 7_000,
                load_timeout_kind: Some(crate::engine::TimeoutKind::Progressing),
                serial_ms: Some(21_400),
                serial_timed_out: false,
                skipped: None,
            },
        );

        assert_eq!(adopted.verdict, Verdict::Regression);
        assert!(
            adopted.gating,
            "a worse serial verdict is adopted, not retried"
        );
        let confirmation = adopted.confirmation.expect("confirmation is retained");
        assert_eq!(confirmation.load_ms, 8_229);
        assert_eq!(confirmation.load_budget_ms, 7_000);
        assert_eq!(confirmation.serial_ms, Some(21_400));
        assert!(confirmation.skipped.is_none());
        // The citable measurement is the SERIAL one; the load run's timing
        // survives only inside `confirmation`, labelled as a kill observation.
        assert_eq!(adopted.perf.expect("perf").carrick_ms, 21_400);
        let _ = load;
    }

    /// A BUDGET_KILL has no measured result, so it can never enter the blessed
    /// baseline — and it is NOT a measurement waiver like `Starved`: the box was
    /// not at fault, the operator's diagnostic deadline was. It blocks until
    /// Phase 1b confirms it serially, or until `--allow-hang` names it.
    #[test]
    fn budget_kill_blocks_bless_and_is_not_a_measurement_waiver() {
        use crate::engine::TimeoutKind;
        let target = BlessTarget::SharedBaseline;
        let reports = [
            gate_report(
                "go-go_types",
                Verdict::BudgetKill,
                Some(TimeoutKind::Progressing),
            ),
            gate_report("ltp-fine", Verdict::Match, None),
        ];

        let gate = bless_gate(target, &reports, &[]);
        assert_eq!(gate.blocking, vec!["go-go_types"]);
        assert!(
            gate.starved.is_empty(),
            "a budget kill measured the operator's deadline, not a busy box"
        );
        assert!(gate.carried.is_empty());
        assert!(bless_blocks(target, Verdict::BudgetKill));

        // `--allow-hang` still carries it by name, withheld from the artifact.
        let allow = vec!["go-go_types".to_string()];
        let gate = bless_gate(target, &reports, &allow);
        assert!(gate.blocking.is_empty());
        assert_eq!(gate.carried, vec!["go-go_types"]);
    }

    /// An allowlist entry that no longer hangs is reported as stale, so a fixed
    /// suite's waiver gets pruned instead of silently exempting it forever.
    #[test]
    fn allow_hang_reports_stale_entries_and_leaves_starved_unblocking() {
        use crate::engine::TimeoutKind;
        let target = BlessTarget::LaneOverlay("kvm");
        let reports = [
            gate_report("ltp-fixed", Verdict::Match, None),
            gate_report("ltp-noisy", Verdict::Timeout, Some(TimeoutKind::Starved)),
        ];

        let allow = vec!["ltp-fixed".to_string(), "ltp-never-ran".to_string()];
        let gate = bless_gate(target, &reports, &allow);
        // Neither name is carried: one passed, the other is not in the run at all.
        assert!(gate.carried.is_empty());
        assert_eq!(gate.stale, vec!["ltp-fixed", "ltp-never-ran"]);
        // A STARVED timeout measured the box, so it neither blocks nor is carried
        // — it is surfaced separately.
        assert!(gate.blocking.is_empty());
        assert_eq!(gate.starved, vec!["ltp-noisy"]);
    }

    #[test]
    fn baseline_writer_strips_non_deterministic_perf_observations() {
        let report = SuiteReport {
            name: "suite".to_string(),
            ecosystem: "ltp".to_string(),
            tier: "full".to_string(),
            verdict: Verdict::Match,
            gating: false,
            carrick: SideSummary {
                result: parsers::SuiteOutcome::Success,
                totals: parsers::Totals::default(),
            },
            docker: SideSummary {
                result: parsers::SuiteOutcome::Success,
                totals: parsers::Totals::default(),
            },
            perf: Some(perf_summary(10_000, Some(1_000))),
            timeout_kind: None,
            deadline: None,
            confirmation: None,
            new_diffs: Vec::new(),
            known_diffs: Vec::new(),
            carrick_run_id: "conf-test-c00".to_string(),
            docker_run_id: "<cached>".to_string(),
            carrick_argv: vec!["carrick".to_string()],
            docker_argv: vec!["docker".to_string()],
            pairs: Default::default(),
            refusals: vec![diagnostics::RefusalSummaryEntry {
                isa: carrick_spec::syscall_census::CensusIsa::X86_64,
                nr: 257,
                caller: carrick_spec::syscall_census::CallerClass::NativeChild,
                refused: 3,
                venue_refused: 0,
                total: 3,
                allowlisted: true,
            }],
            diagnostics: Some(diagnostics::RowDiagnostics {
                exit_code: Some(1),
                signal: None,
                signal_name: None,
                timed_out: false,
                fatal: None,
                first_error_line: Some("boom".to_string()),
                transcript_path: Some("transcripts/suite.json".to_string()),
                stdout_bytes: 10,
                stdout_truncated: false,
                stderr_bytes: 4,
                stderr_truncated: false,
            }),
        };
        let path = std::env::temp_dir().join(format!(
            "carrick-conformance-baseline-perf-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        write_baseline_reports(&path, &[report]).expect("write sanitized baseline");

        let text = std::fs::read_to_string(&path).expect("read sanitized baseline");
        let parsed: serde_json::Value = serde_json::from_str(text.trim()).expect("parse baseline");
        assert!(
            parsed.get("refusals").is_none(),
            "baseline must strip refusals: {text}"
        );
        assert!(
            parsed.get("diagnostics").is_none(),
            "baseline must strip diagnostics: {text}"
        );
        assert!(
            !text.contains("\"perf\""),
            "baseline must not carry wall-clock observations: {text}"
        );
        std::fs::remove_file(path).expect("remove temp baseline");
    }

    #[test]
    fn flake_retries_are_opt_in_by_default() {
        let default = Args::parse_from(["carrick-conformance"]);
        assert_eq!(default.flake_retries, 0);

        let explicit = Args::parse_from(["carrick-conformance", "--flake-retries", "2"]);
        assert_eq!(explicit.flake_retries, 2);
    }

    #[test]
    fn carrick_timeout_cap_is_tight_by_default_and_explicitly_disableable() {
        let default = Args::parse_from(["carrick-conformance"]);
        assert_eq!(default.carrick_fast_timeout_s, 5);
        assert_eq!(default.carrick_timeout_cap_s, None);

        let uncapped = Args::parse_from(["carrick-conformance", "--carrick-timeout-cap-s", "0"]);
        assert_eq!(uncapped.carrick_timeout_cap_s, Some(0));
    }

    #[test]
    fn suiteboard_honors_explicit_timeout_cap_and_defaults_to_declared() {
        assert_eq!(effective_timeout_args(false, 5, None), (5, None));
        assert_eq!(effective_timeout_args(false, 5, Some(15)), (5, Some(15)));
        // Suiteboard defaults to full declared budget (Some(0)) with no default cap.
        assert_eq!(effective_timeout_args(true, 5, None), (5, Some(0)));
        assert_eq!(effective_timeout_args(true, 5, Some(0)), (5, Some(0)));
        // Explicit `--carrick-timeout-cap-s <N>` is opt-in only.
        assert_eq!(effective_timeout_args(true, 5, Some(60)), (60, Some(60)));
        assert_eq!(effective_timeout_args(true, 5, Some(30)), (30, Some(30)));
    }

    #[test]
    fn fail_fast_trips_only_after_limit_unless_forced() {
        let normal = FailFast::new(false, 2);
        assert!(!normal.should_abort(0));
        assert!(!normal.should_abort(2));
        assert!(normal.should_abort(3));

        let forced = FailFast::new(true, 2);
        assert!(!forced.should_abort(3));
        assert!(!forced.should_abort(300));
    }

    #[test]
    fn scheduled_fanout_stops_claiming_new_jobs_after_stop() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let suites: Vec<Suite> = (0..12)
            .map(|i| suite(&format!("suite-{i}"), Ecosystem::Ltp, Weight::Light))
            .collect();
        let indices: Vec<usize> = (0..suites.len()).collect();
        let lanes = SchedulerLanes::new(4);
        let stop = AtomicBool::new(false);
        let ran = AtomicUsize::new(0);

        let out = fan_out_scheduled_with_stop(
            &indices,
            &suites,
            1,
            &lanes,
            || stop.load(Ordering::SeqCst),
            |i| {
                let n = ran.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 3 {
                    stop.store(true, Ordering::SeqCst);
                }
                i
            },
        );

        assert_eq!(ran.load(Ordering::SeqCst), 3);
        assert_eq!(out.iter().filter(|x| x.is_some()).count(), 3);
        assert!(out.iter().skip(3).all(Option::is_none));
    }

    #[test]
    fn args_accept_explicit_worker_controls() {
        let args = Args::try_parse_from([
            "carrick-conformance",
            "--workers",
            "6",
            "--cpython-workers",
            "3",
        ])
        .expect("worker controls should parse");

        assert_eq!(args.workers, Some(6));
        assert_eq!(args.cpython_workers, Some(3));
    }

    #[test]
    fn explicit_worker_count_is_not_auto_clamped() {
        assert_eq!(worker_count(Some(12)), 12);
    }

    #[test]
    fn cpython_workers_default_to_bounded_worker_subset() {
        assert_eq!(cpython_worker_count(None, 2), 2);
        assert_eq!(cpython_worker_count(None, 8), 4);
        assert_eq!(cpython_worker_count(Some(9), 4), 4);
    }

    #[test]
    fn bhyve_preflight_accepts_control_node_or_vm_directory() {
        let root =
            std::env::temp_dir().join(format!("carrick-bhyve-device-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        let vmm_dir = root.join("vmm");
        let vmmctl = root.join("vmmctl");

        assert!(!bhyve_device_available(&vmm_dir, &vmmctl));

        std::fs::write(&vmmctl, b"").expect("create vmmctl stand-in");
        assert!(bhyve_device_available(&vmm_dir, &vmmctl));

        std::fs::remove_file(&vmmctl).expect("remove vmmctl stand-in");
        std::fs::create_dir(&vmm_dir).expect("create vmm dir stand-in");
        assert!(bhyve_device_available(&vmm_dir, &vmmctl));

        std::fs::remove_dir_all(&root).expect("cleanup temp root");
    }

    #[test]
    fn cpython_heavy_suites_use_bounded_parallel_lanes() {
        let lanes = SchedulerLanes::new(2);
        let suites: Vec<Suite> = (0..4)
            .map(|i| suite(&format!("cpython-{i}"), Ecosystem::Cpython, Weight::Heavy))
            .collect();

        assert_eq!(max_observed_concurrency(&suites, &lanes, 4), 2);
    }

    #[test]
    fn non_cpython_heavy_suites_remain_serialized() {
        let lanes = SchedulerLanes::new(4);
        let suites: Vec<Suite> = (0..4)
            .map(|i| suite(&format!("go-{i}"), Ecosystem::Go, Weight::Heavy))
            .collect();

        assert_eq!(max_observed_concurrency(&suites, &lanes, 4), 1);
    }

    #[test]
    fn blocked_generic_heavy_suites_do_not_starve_cpython_lane() {
        let lanes = SchedulerLanes::new(2);
        let mut suites: Vec<Suite> = (0..4)
            .map(|i| suite(&format!("go-{i}"), Ecosystem::Go, Weight::Heavy))
            .collect();
        suites.extend(
            (0..2).map(|i| suite(&format!("cpython-{i}"), Ecosystem::Cpython, Weight::Heavy)),
        );

        let first_generic_done = AtomicBool::new(false);
        let cpython_started_before_generic_finished = AtomicBool::new(false);

        let indices: Vec<usize> = (0..suites.len()).collect();
        let _ = fan_out_scheduled(&indices, &suites, 4, &lanes, |i| {
            if suites[i].ecosystem == Ecosystem::Cpython {
                if !first_generic_done.load(Ordering::SeqCst) {
                    cpython_started_before_generic_finished.store(true, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(10));
            } else {
                std::thread::sleep(Duration::from_millis(150));
                first_generic_done.store(true, Ordering::SeqCst);
            }
        });

        assert!(
            cpython_started_before_generic_finished.load(Ordering::SeqCst),
            "blocked generic-heavy suites should not stop eligible CPython-heavy suites from starting"
        );
    }

    #[test]
    fn load_sensitive_suites_run_without_overlap() {
        let lanes = SchedulerLanes::new(2);
        let suites = vec![
            suite("go-net_http", Ecosystem::Go, Weight::Heavy),
            suite("ltp-execve05", Ecosystem::Ltp, Weight::Light),
            suite("ltp-openat03", Ecosystem::Ltp, Weight::Light),
            suite("ltp-inotify09", Ecosystem::Ltp, Weight::Light),
            suite("ltp-select02", Ecosystem::Ltp, Weight::Light),
            suite("cpython-tarfile", Ecosystem::Cpython, Weight::Heavy),
            suite("ltp-gettid01", Ecosystem::Ltp, Weight::Light),
        ];

        let active = AtomicUsize::new(0);
        let exclusive_active = AtomicBool::new(false);
        let overlapped = AtomicBool::new(false);
        let indices: Vec<usize> = (0..suites.len()).collect();
        let _ = fan_out_scheduled(&indices, &suites, 3, &lanes, |i| {
            let is_exclusive = suite_requires_exclusive_lane(&suites[i]);
            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
            if is_exclusive {
                exclusive_active.store(true, Ordering::SeqCst);
                if now != 1 {
                    overlapped.store(true, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(100));
                exclusive_active.store(false, Ordering::SeqCst);
            } else {
                if exclusive_active.load(Ordering::SeqCst) {
                    overlapped.store(true, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });

        assert!(
            !overlapped.load(Ordering::SeqCst),
            "load-sensitive suites must not overlap with other suites"
        );
    }

    fn max_observed_concurrency(suites: &[Suite], lanes: &SchedulerLanes, workers: usize) -> usize {
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);

        let indices: Vec<usize> = (0..suites.len()).collect();
        let _ = fan_out_scheduled(&indices, suites, workers, lanes, |_i| {
            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
            max_active.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            active.fetch_sub(1, Ordering::SeqCst);
        });

        max_active.load(Ordering::SeqCst)
    }

    fn suite(name: &str, ecosystem: Ecosystem, weight: Weight) -> Suite {
        Suite {
            name: name.to_string(),
            ecosystem,
            image: "localhost:5050/test:latest".to_string(),
            cmd: vec!["/bin/true".to_string()],
            verdict: crate::manifest::VerdictKind::Shell,
            tier: Tier::Full,
            weight,
            timeout_s: 1,
            known_gaps: Vec::new(),
            carrick_flags: Vec::new(),
            docker_flags: Vec::new(),
            bind_mounts: Vec::new(),
            env: Vec::new(),
            env_carrick: Vec::new(),
            env_docker: Vec::new(),
            workdir: None,
            entrypoint: None,
        }
    }

    #[test]
    fn soft_a64_refuses_timeout_scale_one_unless_explicitly_allowed() {
        // Default (None) on soft-a64 when running Carrick must be refused.
        let err = resolve_local_timeout_scale("soft-a64", None, false, true)
            .expect_err("soft-a64 without scale must fail");
        assert!(err.to_string().contains("refuses"));

        // Explicit 1.0 on soft-a64 without opt-in flag must also be refused.
        let err = resolve_local_timeout_scale("soft-a64", Some(1.0), false, true)
            .expect_err("soft-a64 at scale 1.0 must fail without opt-in");
        assert!(err.to_string().contains("refuses"));

        // Explicit opt-in allows 1.0 (both with None and with Some(1.0)).
        assert_eq!(
            resolve_local_timeout_scale("soft-a64", None, true, true).unwrap(),
            1.0
        );
        assert_eq!(
            resolve_local_timeout_scale("soft-a64", Some(1.0), true, true).unwrap(),
            1.0
        );

        // Scaled soft-a64 (> 1.0) succeeds without opt-in.
        assert_eq!(
            resolve_local_timeout_scale("soft-a64", Some(2.0), false, true).unwrap(),
            2.0
        );

        // Non-Carrick modes (e.g. --oracle-fill, --dry-run) do not refuse soft-a64.
        assert_eq!(
            resolve_local_timeout_scale("soft-a64", None, false, false).unwrap(),
            1.0
        );

        // Hardware lanes still default to 1.0.
        assert_eq!(
            resolve_local_timeout_scale("kvm-local", None, false, true).unwrap(),
            1.0
        );
    }

    #[test]
    fn soft_x86_refuses_timeout_scale_one_unless_explicitly_allowed() {
        for lane in ["soft-x86", "soft-x86_64"] {
            let err = resolve_local_timeout_scale(lane, None, false, true)
                .expect_err("soft-x86 without scale must fail");
            assert!(err.to_string().contains("refuses"));
            let err = resolve_local_timeout_scale(lane, Some(1.0), false, true)
                .expect_err("soft-x86 at scale 1.0 must fail without opt-in");
            assert!(err.to_string().contains("refuses"));
            assert_eq!(
                resolve_local_timeout_scale(lane, None, true, true).unwrap(),
                1.0
            );
            assert_eq!(
                resolve_local_timeout_scale(lane, Some(2.0), false, true).unwrap(),
                2.0
            );
            assert_eq!(
                resolve_local_timeout_scale(lane, None, false, false).unwrap(),
                1.0
            );
        }
    }

    #[test]
    fn soft_lane_host_preflight_routes_by_runtime_lane() {
        let soft_a64 = lane::Lane::SoftA64(lane::LocalSoftA64Config { timeout_scale: 2.0 });
        let soft_x86 = lane::Lane::SoftX86(lane::LocalLaneConfig { timeout_scale: 2.0 });

        check_soft_lane_host(&soft_a64, "linux", "aarch64")
            .expect("soft-a64 accepts linux/aarch64");
        let err = check_soft_lane_host(&soft_a64, "linux", "x86_64")
            .expect_err("soft-a64 refuses linux/x86_64");
        assert!(err.to_string().contains("Linux arm64 host"));

        check_soft_lane_host(&soft_x86, "linux", "x86_64").expect("soft-x86 accepts linux/x86_64");
        let err = check_soft_lane_host(&soft_x86, "linux", "aarch64")
            .expect_err("soft-x86 refuses linux/aarch64");
        assert!(err.to_string().contains("Linux x86_64 host"));
        let err = check_soft_lane_host(&soft_x86, "macos", "x86_64")
            .expect_err("soft-x86 refuses non-linux host");
        assert!(err.to_string().contains("Linux x86_64 host"));
    }

    #[test]
    fn write_reports_uses_atomic_rename_leaving_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shard-1.jsonl");
        let report = SuiteReport {
            name: "s1".into(),
            ecosystem: "cpython".into(),
            tier: "full".into(),
            verdict: Verdict::Match,
            gating: false,
            carrick: SideSummary {
                result: parsers::SuiteOutcome::Success,
                totals: parsers::Totals::default(),
            },
            docker: SideSummary {
                result: parsers::SuiteOutcome::Success,
                totals: parsers::Totals::default(),
            },
            perf: None,
            timeout_kind: None,
            deadline: None,
            confirmation: None,
            new_diffs: Vec::new(),
            known_diffs: Vec::new(),
            carrick_run_id: String::new(),
            docker_run_id: String::new(),
            carrick_argv: Vec::new(),
            docker_argv: Vec::new(),
            pairs: std::collections::BTreeMap::new(),
            refusals: Vec::new(),
            diagnostics: None,
        };
        write_reports(&path, std::slice::from_ref(&report)).unwrap();
        let read_back = read_reports(&path).unwrap();
        assert_eq!(read_back.len(), 1);
        assert_eq!(read_back[0].name, "s1");
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("shard-1.jsonl")]);
    }
}
