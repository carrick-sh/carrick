//! Symmetric subprocess execution: run one suite on one engine, capture to
//! files (never pipes — a wedged guest holding a pipe survives the parent's
//! timeout), enforce a per-run timeout, and clean up SCOPED to this run's id.
//!
//! Both engines are `std::process::Command` subprocesses launched with identical
//! trailing argv (`<image> <cmd...>`); the engines differ only in the envelope.
//!
//! Flag ordering: carrick's `run` declares `command` as `trailing_var_arg`, so
//! the FIRST positional (the image) terminates option parsing and everything
//! after it is handed to the guest. Therefore ALL envelope flags (`--fs`,
//! `-v`, `-w`, `-e`, `--entrypoint`) go BEFORE the image, and only `cmd`
//! follows it — identical to `docker run [opts] <image> <cmd>` (and to
//! `scripts/go-conformance-image.sh`).

use crate::manifest::Suite;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct RunOutput {
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    pub exit_code: i32,
    /// Terminating Unix signal when the subprocess died by signal (distinct
    /// from normal exit codes and harness-enforced timeouts).
    pub exit_signal: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: u64,
    pub run_id: String,
    pub argv: Vec<String>,
    /// The deadline this run was actually held to, and WHICH budget produced
    /// it. Recorded by construction so the classifier never has to infer the
    /// provenance from elapsed-vs-budget arithmetic.
    pub deadline: CarrickDeadline,
    /// Evidence captured at the moment of a TIMEOUT, so the verdict can say
    /// WHY the deadline was missed instead of just that it was. `None` when the
    /// run did not time out (or the host could not answer).
    pub timeout_evidence: Option<TimeoutEvidence>,
}

/// Which budget produced the deadline a run was actually held to.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DeadlineOrigin {
    /// The suite's own declared `timeout_s` — the only budget the suite itself
    /// promises to finish inside.
    Declared,
    /// The operator's routine fast budget (`--carrick-fast-timeout-s`).
    Fast,
    /// Twice the cached Docker duration plus two seconds of scheduling grace:
    /// the project's 2x-Docker bar expressed as a deadline.
    AdaptiveOracle,
    /// The operator's explicit hard cap (`--carrick-timeout-cap-s`).
    Cap,
}

/// The deadline a run was held to, alongside the declaration it came from.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct CarrickDeadline {
    pub declared_s: u64,
    pub effective_s: u64,
    pub origin: DeadlineOrigin,
}

impl CarrickDeadline {
    /// Whether the deadline that fired was the operator's diagnostic budget
    /// rather than the suite's own declaration. A kill here is a perf
    /// observation by construction and can never, on its own, be evidence of a
    /// hang — AGENTS.md: a row sitting exactly on its budget has a meaningless
    /// ratio.
    pub fn is_diagnostic(self) -> bool {
        self.effective_s < self.declared_s
    }

    /// Re-express both budgets in a lane's stretched seconds, so a nested-KVM
    /// run keeps the same declared-vs-diagnostic relation it has on HVF.
    fn scaled_by(self, scale: impl Fn(u64) -> u64) -> Self {
        CarrickDeadline {
            declared_s: scale(self.declared_s),
            effective_s: scale(self.effective_s),
            origin: self.origin,
        }
    }
}

/// How recently the transcript grew for growth to count as progress. Two
/// seconds is short enough to stay well inside even the five-second routine
/// fast budget, so a run that produced its last byte at spawn never reads as
/// progressing at the kill.
pub const PROGRESS_WINDOW_MS: u64 = 2_000;

/// What the box looked like when a suite hit its deadline.
#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy)]
pub struct TimeoutEvidence {
    /// CPU (user+sys) the carrick process had consumed, sampled just BEFORE the
    /// kill. Low CPU against a long wall time means it was not spinning.
    pub cpu_ms: Option<u64>,
    /// 1-minute load average at the deadline.
    pub loadavg_1m: Option<f64>,
    /// Cores, so load can be read as an oversubscription ratio.
    pub ncpu: usize,
    /// Bytes the run had written to each transcript at the kill.
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    /// Time between the last observed transcript growth and the kill. `None`
    /// when the poll loop never saw the transcripts grow at all — which is NOT
    /// evidence of a hang (an old-API LTP test block-buffers stdout and flushes
    /// only in `tst_exit()`), so it falls through to the duty/load ladder.
    pub ms_since_last_growth: Option<u64>,
}

/// Why a suite missed its deadline. A bare TIMEOUT conflates three very
/// different situations, and the project has already been burned by treating
/// them alike: a healthy `kill10` "timed out" at ~suite 1000 of a full-tier run
/// purely because leaked guests had degraded the box, and no amount of staring
/// at kill10 would ever have explained it.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutKind {
    /// Burned CPU the whole time: a real spin/livelock in carrick or the guest.
    Spinning,
    /// Got little CPU while the box was oversubscribed — the MEASUREMENT is
    /// invalid, not the suite. Re-run it on a quiet box before believing it.
    Starved,
    /// Got little CPU while the box was idle: nobody was competing, so the
    /// guest was waiting on something that never came. A real hang.
    Blocked,
    /// The transcript was still growing when the deadline fired: whatever the
    /// duty cycle looked like, the run was making observable progress and was
    /// cut off, not stuck.
    Progressing,
    /// The host would not tell us (no CPU sample / no load average).
    Unknown,
}

impl TimeoutKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TimeoutKind::Spinning => "spinning",
            TimeoutKind::Starved => "starved",
            TimeoutKind::Blocked => "blocked",
            TimeoutKind::Progressing => "progressing",
            TimeoutKind::Unknown => "unknown",
        }
    }

    /// A starved run measured the BOX, not carrick, so it must not be recorded
    /// as a carrick failure. Every other kind is a real signal.
    pub fn is_measurement_failure(self) -> bool {
        matches!(self, TimeoutKind::Starved)
    }
}

/// Classify a missed deadline. Pure, so the thresholds are unit-testable
/// without needing a wedged guest to hand.
///
/// The discriminator is CPU consumed vs wall elapsed, disambiguated by system
/// load — because low CPU alone cannot separate "descheduled" from "blocked
/// forever": both consume nothing. Load is what tells them apart. If the box
/// was oversubscribed the suite was competing for cores; if it was idle, the
/// guest had every chance to run and chose not to.
pub fn classify_timeout(
    cpu_ms: Option<u64>,
    wall_ms: u64,
    loadavg_1m: Option<f64>,
    ncpu: usize,
) -> TimeoutKind {
    let (Some(cpu_ms), Some(load)) = (cpu_ms, loadavg_1m) else {
        return TimeoutKind::Unknown;
    };
    if wall_ms == 0 || ncpu == 0 {
        return TimeoutKind::Unknown;
    }
    let duty = cpu_ms as f64 / wall_ms as f64;
    // A single-threaded spin sits near 1.0; a multi-threaded one exceeds it.
    // 0.5 keeps a busy-but-not-pegged guest on the spinning side.
    if duty >= 0.5 {
        return TimeoutKind::Spinning;
    }
    // Oversubscribed = more runnable work than cores. 1.5x is deliberately
    // conservative: below it, blaming the scheduler is not credible.
    if load >= 1.5 * ncpu as f64 {
        TimeoutKind::Starved
    } else {
        TimeoutKind::Blocked
    }
}

/// Classify a missed deadline with transcript-growth evidence in hand.
///
/// Growth is POSITIVE evidence only: a transcript that grew within
/// `progress_window_ms` of the kill proves the run was progressing, and wins
/// over the duty/load ladder — `classify_timeout` cannot separate an I/O-bound
/// or `sleep`-heavy suite that is passing tests from one waiting forever,
/// because both consume no CPU. The absence of growth proves nothing and
/// delegates to [`classify_timeout`] unchanged.
pub fn classify_timeout_with_progress(
    evidence: &TimeoutEvidence,
    wall_ms: u64,
    progress_window_ms: u64,
) -> TimeoutKind {
    if let Some(since_growth_ms) = evidence.ms_since_last_growth
        && since_growth_ms <= progress_window_ms
    {
        return TimeoutKind::Progressing;
    }
    classify_timeout(evidence.cpu_ms, wall_ms, evidence.loadavg_1m, evidence.ncpu)
}

/// CPU (user+sys) consumed by `pid`, sampled while it is still alive.
#[cfg(target_os = "macos")]
fn pid_cpu_ms(pid: i32) -> Option<u64> {
    let mut ri: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_INFO_V2 writes exactly one rusage_info_v2 through the
    // struct address cast to `rusage_info_t*` — the same call carrick-host's
    // `self_cpu_total_ns` makes, with another pid.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V2,
            &mut ri as *mut libc::rusage_info_v2 as *mut libc::rusage_info_t,
        )
    };
    if rc != 0 {
        return None;
    }
    // ri_*_time are mach time units; on Apple Silicon the timebase is 1:1 with
    // nanoseconds, and an exact conversion is not needed for a duty-cycle
    // threshold.
    Some(ri.ri_user_time.saturating_add(ri.ri_system_time) / 1_000_000)
}

#[cfg(not(target_os = "macos"))]
fn pid_cpu_ms(_pid: i32) -> Option<u64> {
    None
}

fn loadavg_1m() -> Option<f64> {
    let mut avg = [0f64; 3];
    // SAFETY: writes at most 3 doubles into a 3-element array.
    let got = unsafe { libc::getloadavg(avg.as_mut_ptr(), 3) };
    (got >= 1).then_some(avg[0])
}

impl RunOutput {
    /// Load the captured output into a parser-ready [`crate::parsers::Raw`]
    /// (lossy UTF-8 — guest output may contain non-UTF-8 bytes).
    pub fn raw(&self) -> crate::parsers::Raw {
        let read = |p: &Path| {
            ::std::fs::read(p)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        };
        crate::parsers::Raw {
            stdout: read(&self.stdout_path),
            stderr: read(&self.stderr_path),
            exit_code: self.exit_code,
            timed_out: self.timed_out,
        }
    }
}

pub fn raw_dir() -> PathBuf {
    PathBuf::from("target/conformance/raw")
}

pub(crate) use crate::argv::{carrick_argv, docker_argv};

pub fn carrick_dry_run(
    suite: &Suite,
    carrick_bin: &str,
    run_id: &str,
    lane: &crate::lane::Lane,
    fast_timeout_s: u64,
    timeout_cap_s: Option<u64>,
) -> Vec<String> {
    let mut effective_suite = suite.clone();
    effective_suite.timeout_s =
        effective_carrick_timeout_s(suite.timeout_s, fast_timeout_s, timeout_cap_s, None)
            .effective_s;
    crate::lane::carrick_invocation_argv(&effective_suite, carrick_bin, run_id, lane)
}
pub fn docker_dry_run(
    suite: &Suite,
    run_id: &str,
    platform: crate::lane::DockerPlatform,
) -> Vec<String> {
    docker_argv(suite, run_id, platform)
}

/// Timeout inputs for one Carrick suite execution.
#[derive(Clone, Copy)]
pub struct CarrickTimeoutPolicy {
    pub fast_timeout_s: u64,
    pub timeout_cap_s: Option<u64>,
    pub oracle_elapsed_ms: Option<u64>,
}

/// Context needed to execute a suite on `Lane::SoftA64` (`carrick debug soft-run`).
#[derive(Clone, Copy)]
pub struct SoftRunContext<'a> {
    pub rootfs: &'a crate::native::NativeRootfs,
    pub el1_elf: &'a Path,
}

pub fn run_carrick(
    suite: &Suite,
    carrick_bin: &str,
    run_id: &str,
    lane: &crate::lane::Lane,
    timeout: CarrickTimeoutPolicy,
    soft_ctx: Option<SoftRunContext<'_>>,
) -> anyhow::Result<RunOutput> {
    let deadline = effective_carrick_timeout_s(
        suite.timeout_s,
        timeout.fast_timeout_s,
        timeout.timeout_cap_s,
        timeout.oracle_elapsed_ms,
    );
    let mut effective_suite = suite.clone();
    effective_suite.timeout_s = deadline.effective_s;
    let (argv, soft_stall_report) = if matches!(lane, crate::lane::Lane::SoftA64(_)) {
        let soft = soft_ctx.ok_or_else(|| {
            anyhow::anyhow!(
                "--lane soft-a64 requires an exported rootfs and EL1 ELF for {}",
                suite.name
            )
        })?;
        std::fs::create_dir_all(raw_dir())?;
        let stall_path = raw_dir().join(format!("{run_id}.stall"));
        let mut argv =
            crate::argv::soft_a64_argv(&effective_suite, carrick_bin, soft.rootfs, soft.el1_elf);
        if let Some(sep) = argv.iter().position(|arg| arg == "--") {
            argv.insert(sep, stall_path.to_string_lossy().into_owned());
            argv.insert(sep, "--stall-report".to_string());
        }
        (argv, Some(stall_path))
    } else {
        (
            crate::lane::carrick_invocation_argv(&effective_suite, carrick_bin, run_id, lane),
            None,
        )
    };
    // SAFE: argv comes from the version-controlled manifest (suites.toml), not external
    // input; `Command::args` passes each token literally (no shell), so there is no
    // metacharacter interpolation / injection surface.
    let mut cmd = Command::new(&argv[0]); // nosemgrep
    cmd.args(&argv[1..]);
    // Scope comes from `--name <run_id>` in the argv now (carrick derives the
    // proctitle/kill id from it). Remove an operator's inherited outer scope:
    // CARRICK_RUN_ID deliberately has precedence over --name, which otherwise
    // makes every concurrent case share one cleanup identity.
    clear_inherited_carrick_run_id(&mut cmd);
    if matches!(lane, crate::lane::Lane::SoftA64(_)) {
        // `debug soft-run` takes its census scope from CARRICK_RUN_ID rather
        // than `--name`.
        cmd.env("CARRICK_RUN_ID", run_id);
    }
    // Hvf still sets the insecure-registry env on the LOCAL process; Kvm already
    // carried it INTO the guest argv (`env …`), so only set it for Hvf.
    if lane.needs_local_registry_env()
        && let Some(host) = suite.registry_host()
    {
        cmd.env("CARRICK_INSECURE_REGISTRIES", host);
    }
    let cleanup = ExecutionCleanup::from_lane(lane);
    // Lane-scaled deadline: nested-KVM runs get a stretched budget (the gate
    // asserts correctness parity with docker, not speed parity); docker
    // oracles below keep the unscaled suite budget.
    let remote = if let crate::lane::Lane::Kvm(config) = lane {
        let directory = crate::lane::lima_census_directory(run_id);
        // Each selected suite owns this exact run ID. Clear an interrupted
        // earlier invocation before admitting the next guest population.
        run_evidence_command(
            vec![
                "limactl".into(),
                "shell".into(),
                config.vm.clone(),
                "--".into(),
                "rm".into(),
                "-rf".into(),
                "--".into(),
                directory.clone(),
            ],
            &format!("{run_id}-census-reset"),
        )?;
        Some((config, directory))
    } else {
        None
    };
    let output = run_one(
        cmd,
        argv,
        deadline.scaled_by(|s| lane.scaled_timeout(s)),
        run_id,
        Engine::Carrick,
        Some(cleanup),
    )?;
    if let Some(stall_path) = soft_stall_report {
        if output.timed_out {
            let cpu_ms = output
                .timeout_evidence
                .as_ref()
                .and_then(|evidence| evidence.cpu_ms);
            match std::fs::read_to_string(&stall_path) {
                Ok(report) if !report.is_empty() => {
                    eprintln!("  [soft-a64 stall-report {run_id} cpu_ms={cpu_ms:?}]\n{report}");
                    if let Ok(mut err) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&output.stderr_path)
                    {
                        use std::io::Write as _;
                        let _ = writeln!(
                            err,
                            "\n=== soft-a64 stall-report (cpu_ms={cpu_ms:?}) ===\n{report}"
                        );
                    }
                }
                Ok(_) => {
                    eprintln!("  [soft-a64 stall-report {run_id} cpu_ms={cpu_ms:?}] <empty>");
                }
                Err(error) => {
                    eprintln!(
                        "  [soft-a64 stall-report {run_id} cpu_ms={cpu_ms:?}] <unavailable: {error}>"
                    );
                }
            }
        }
        let _ = std::fs::remove_file(&stall_path);
    }
    if let Some((config, directory)) = remote {
        let local = tempfile::tempdir()?;
        let destination = local.path().join("census");
        run_evidence_command(
            vec![
                "limactl".into(),
                "copy".into(),
                "-r".into(),
                format!("{}:{directory}", config.vm),
                destination.to_string_lossy().into_owned(),
            ],
            &format!("{run_id}-census-copy"),
        )?;
        let evidence = crate::census::read_directory(&destination)?;
        append_census(&output.stderr_path, &evidence)?;
        run_evidence_command(
            vec![
                "limactl".into(),
                "shell".into(),
                config.vm.clone(),
                "--".into(),
                "rm".into(),
                "-rf".into(),
                "--".into(),
                directory,
            ],
            &format!("{run_id}-census-cleanup"),
        )?;
    }
    Ok(output)
}

/// Collectors have their own short bound; they never alter the guest's
/// measured duration or invoke a Docker/guest cleanup authority.
fn run_evidence_command(argv: Vec<String>, run_id: &str) -> anyhow::Result<()> {
    let mut command = Command::new("limactl");
    command.args(&argv[1..]);
    let output = run_one(
        command,
        argv,
        CarrickDeadline {
            declared_s: 10,
            effective_s: 10,
            origin: DeadlineOrigin::Declared,
        },
        run_id,
        Engine::Evidence,
        None,
    )?;
    anyhow::ensure!(
        !output.timed_out && output.exit_code == 0,
        "census collection failed; see {}",
        output.stderr_path.display()
    );
    Ok(())
}

fn append_census(path: &Path, evidence: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut log = std::fs::OpenOptions::new().append(true).open(path)?;
    writeln!(log, "\n{evidence}")?;
    Ok(())
}

/// Apply the operator's Carrick-only diagnostic deadline without changing the
/// suite declaration or Docker oracle key. Routine rows get a short deadline;
/// a cached Docker duration raises it only far enough to measure the 2x target,
/// plus two seconds of scheduling grace. An explicit cap remains a hard upper
/// bound; zero preserves the declared budget for a targeted long-run investigation.
fn effective_carrick_timeout_s(
    declared_s: u64,
    fast_timeout_s: u64,
    timeout_cap_s: Option<u64>,
    oracle_elapsed_ms: Option<u64>,
) -> CarrickDeadline {
    let declared = |origin| CarrickDeadline {
        declared_s,
        effective_s: declared_s,
        origin,
    };
    if timeout_cap_s == Some(0) {
        return declared(DeadlineOrigin::Declared);
    }
    let oracle_budget_s = oracle_elapsed_ms.map_or(0, |elapsed_ms| {
        elapsed_ms
            .saturating_mul(2)
            .saturating_add(999)
            .saturating_div(1_000)
            .saturating_add(2)
    });
    let adaptive_s = fast_timeout_s.max(oracle_budget_s);
    let adaptive_origin = if oracle_budget_s > fast_timeout_s {
        DeadlineOrigin::AdaptiveOracle
    } else {
        DeadlineOrigin::Fast
    };
    let (diagnostic_s, diagnostic_origin) = match timeout_cap_s {
        Some(cap_s) if cap_s <= adaptive_s => (cap_s, DeadlineOrigin::Cap),
        _ => (adaptive_s, adaptive_origin),
    };
    if declared_s <= diagnostic_s {
        declared(DeadlineOrigin::Declared)
    } else {
        CarrickDeadline {
            declared_s,
            effective_s: diagnostic_s,
            origin: diagnostic_origin,
        }
    }
}

fn clear_inherited_carrick_run_id(cmd: &mut Command) {
    cmd.env_remove("CARRICK_RUN_ID");
}

pub fn run_docker(
    suite: &Suite,
    run_id: &str,
    platform: crate::lane::DockerPlatform,
) -> anyhow::Result<RunOutput> {
    // Idempotent pre-clean: a prior crashed run with the same deterministic id
    // may have left the container around; free the name before `docker run --name`.
    let container = run_id.to_string();
    let _ = Command::new("docker")
        .args(["rm", "-f", &container])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let argv = docker_argv(suite, run_id, platform);
    // SAFE: see run_carrick — argv is from the trusted manifest; `Command::args` is shell-free.
    let mut cmd = Command::new(&argv[0]); // nosemgrep
    cmd.args(&argv[1..]);
    // The oracle is always held to the suite's own declaration: the operator's
    // diagnostic budget is Carrick-only, so a Docker deadline is never a
    // budget kill.
    let deadline = CarrickDeadline {
        declared_s: suite.timeout_s,
        effective_s: suite.timeout_s,
        origin: DeadlineOrigin::Declared,
    };
    let out = run_one(cmd, argv, deadline, run_id, Engine::Docker, None);
    // Always remove the container we named (no `--rm`, so the exit code came
    // straight from the `docker run` process).
    let _ = Command::new("docker")
        .args(["rm", "-f", &container])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    out
}

/// Run in a private writable root; the cached OCI extraction is never mutated.
pub fn run_native(
    suite: &Suite,
    run_id: &str,
    lower: &crate::native::NativeRootfs,
) -> anyhow::Result<RunOutput> {
    let scratch = tempfile::tempdir()?;
    let root = scratch.path().join("root");
    std::fs::create_dir(&root)?;
    let result = (|| -> anyhow::Result<RunOutput> {
        let copied = Command::new("sudo")
            .args(["-n", "cp", "-a", "--reflink=auto", "--"])
            .arg(lower.root.join("."))
            .arg(&root)
            .status()?;
        anyhow::ensure!(copied.success(), "cannot copy native rootfs");
        for dir in ["proc", "dev", "tmp"] {
            let path = root.join(dir);
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) => anyhow::ensure!(
                    metadata.file_type().is_dir(),
                    "native rootfs {dir} must be a real directory"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        if let Some(probe) = &lower.probe_binary {
            let prepared = Command::new("sudo")
                .args(["-n", "mkdir", "-p", "--"])
                .arg(root.join("tmp"))
                .status()?;
            anyhow::ensure!(prepared.success(), "cannot prepare probe rootfs");
            let copied = Command::new("sudo")
                .args(["-n", "cp", "--"])
                .arg(probe)
                .arg(root.join("tmp/p"))
                .status()?;
            anyhow::ensure!(copied.success(), "cannot inject identical probe ELF");
        }
        let rootfs = crate::native::NativeRootfs {
            root: root.clone(),
            ..lower.clone()
        };
        let argv = crate::argv::native_argv(suite, &rootfs)?;
        let mut cmd = Command::new(&argv[0]); // nosemgrep
        cmd.args(&argv[1..]);
        let deadline = CarrickDeadline {
            declared_s: suite.timeout_s,
            effective_s: suite.timeout_s,
            origin: DeadlineOrigin::Declared,
        };
        let output = run_one(
            cmd,
            argv,
            deadline,
            run_id,
            Engine::Native,
            Some(ExecutionCleanup::NativeInit(
                scratch.path().join("init.stat"),
            )),
        )?;
        let init_ready = ::std::fs::read(scratch.path().join("init-ready"));
        anyhow::ensure!(
            init_ready.ok().as_deref() == Some(b"ready\n"),
            "native image init did not enter its chroot; /bin/sh and its loader are required"
        );
        Ok(output)
    })();
    // Workloads run as namespace root and can create root-owned directories.
    // This exact scratch is ours; never delete the shared lower or another run.
    let cleaned = Command::new("sudo")
        .args(["-n", "rm", "-rf", "--"])
        .arg(&root)
        .status()?;
    anyhow::ensure!(
        cleaned.success(),
        "native rootfs cleanup failed: {}",
        root.display()
    );
    result
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub(crate) enum Engine {
    Carrick,
    Docker,
    Native,
    Evidence,
}

#[derive(::core::clone::Clone)]
pub(crate) enum ExecutionCleanup {
    Hvf,
    KvmLima(crate::lane::LimaConfig),
    KvmLocal,
    BhyveLocal,
    NvmmLocal,
    SoftA64,
    SoftX86,
    NativeInit(PathBuf),
}

impl ExecutionCleanup {
    fn from_lane(lane: &crate::lane::Lane) -> Self {
        match lane {
            crate::lane::Lane::Hvf => ExecutionCleanup::Hvf,
            crate::lane::Lane::Kvm(cfg) => ExecutionCleanup::KvmLima(cfg.clone()),
            crate::lane::Lane::KvmLocal(_) => ExecutionCleanup::KvmLocal,
            crate::lane::Lane::BhyveLocal(_) => ExecutionCleanup::BhyveLocal,
            crate::lane::Lane::NvmmLocal(_) => ExecutionCleanup::NvmmLocal,
            crate::lane::Lane::SoftA64(_) => ExecutionCleanup::SoftA64,
            crate::lane::Lane::SoftX86(_) => ExecutionCleanup::SoftX86,
        }
    }
}

pub(crate) fn run_one(
    mut cmd: Command,
    argv: Vec<String>,
    deadline_budget: CarrickDeadline,
    run_id: &str,
    engine: Engine,
    cleanup: Option<ExecutionCleanup>,
) -> anyhow::Result<RunOutput> {
    std::fs::create_dir_all(raw_dir())?;
    let stdout_path = raw_dir().join(format!("{run_id}.out"));
    let stderr_path = raw_dir().join(format!("{run_id}.err"));
    let census = if matches!(engine, Engine::Carrick) {
        let directory = tempfile::Builder::new()
            .prefix("census-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(raw_dir())?;
        cmd.env("CARRICK_EL1_CENSUS", directory.path().canonicalize()?);
        Some(directory)
    } else {
        None
    };
    let out_file = File::create(&stdout_path)?;
    let err_file = File::create(&stderr_path)?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .process_group(0); // own group, so we can kill the whole guest tree

    throttle_under_extreme_load();
    let start = Instant::now();
    let deadline = Duration::from_secs(deadline_budget.effective_s);
    let mut child = cmd.spawn()?;
    let pid = child.id() as i32;

    let mut timed_out = false;
    let mut timeout_evidence = None;
    // Transcript growth, sampled on the SAME 200 ms cadence the wait loop
    // already runs on (two `stat`s per step, no new syscalls outside it). A
    // growing transcript at the kill is the only positive proof that the run
    // was progressing rather than stuck.
    let mut transcript = TranscriptGrowth::new(&stdout_path, &stderr_path);
    let (exit_code, exit_signal) = loop {
        match child.try_wait()? {
            Some(status) => break (status.code().unwrap_or(-1), status.signal()),
            None => {
                if start.elapsed() >= deadline {
                    timed_out = true;
                    // Sample BEFORE the kill: once the process is gone the host
                    // can no longer tell us whether it was spinning or idle,
                    // and that is the whole difference between "carrick hung"
                    // and "this box was too busy to measure anything".
                    transcript.sample();
                    timeout_evidence = Some(TimeoutEvidence {
                        cpu_ms: pid_cpu_ms(pid),
                        loadavg_1m: loadavg_1m(),
                        ncpu: std::thread::available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(0),
                        stdout_bytes: transcript.stdout_bytes,
                        stderr_bytes: transcript.stderr_bytes,
                        ms_since_last_growth: transcript.ms_since_last_growth(),
                    });
                    if let Some(evidence) = timeout_evidence.as_ref() {
                        report_deadline_receipt(run_id, deadline_budget, evidence);
                    }
                    let killed = kill_scoped(pid, run_id, engine, cleanup.as_ref());
                    if matches!(engine, Engine::Native) {
                        killed?;
                    }
                    // Reap whatever is left.
                    let _ = child.wait();
                    break (-1, None);
                }
                transcript.sample();
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    };

    // Reap any guest processes that escaped this run's process group — a guest
    // that did setsid/setpgid (LTP process-group tests), or a forked child that
    // re-parented to init when the carrick parent exited. The in-loop
    // kill_scoped only fires on TIMEOUT, so a normally-completing test that
    // leaked a re-parented child would leave it lingering; across a 1429-suite
    // run these accumulate and drive box load up, which spuriously TIMEOUTs
    // *other* concurrent suites (turning a clean ~33 CRASH_TIMEOUT baseline into
    // 160+). The pkill is scoped to this run's unique `--name` and is a no-op
    // when nothing escaped, so always running it after the wait is safe.
    if matches!(engine, Engine::Carrick) {
        kill_scoped(pid, run_id, engine, cleanup.as_ref())?;
        if (128..=159).contains(&exit_code) {
            maybe_append_crash_core_summary(&stderr_path, pid, &argv);
        }
    }

    if let Some(directory) = census {
        let evidence = crate::census::read_directory(directory.path())?;
        append_census(&stderr_path, &evidence)?;
    }
    Ok(RunOutput {
        stdout_path,
        stderr_path,
        exit_code,
        exit_signal,
        timed_out,
        elapsed_ms: elapsed_ms(start.elapsed()),
        run_id: run_id.to_string(),
        argv,
        deadline: deadline_budget,
        timeout_evidence,
    })
}

/// Name the deadline that fired at the moment it fires, with the transcript
/// evidence that was sampled just before the kill. Which budget cut the run off
/// is the difference between a perf observation and a hang, and it is decided
/// by construction here — never re-derived downstream from elapsed-vs-budget
/// arithmetic.
fn report_deadline_receipt(run_id: &str, deadline: CarrickDeadline, evidence: &TimeoutEvidence) {
    let budget = if deadline.is_diagnostic() {
        "diagnostic"
    } else {
        "declared"
    };
    let growth = match evidence.ms_since_last_growth {
        Some(ms) => format!("{ms}ms"),
        None => "never".to_string(),
    };
    eprintln!(
        "  [deadline] {run_id} cut off at {}s ({budget}, origin={:?}, declared={}s);          stdout={}B stderr={}B last-growth={growth}",
        deadline.effective_s,
        deadline.origin,
        deadline.declared_s,
        evidence.stdout_bytes,
        evidence.stderr_bytes,
    );
}

/// Byte-length watch over a run's two capture files.
///
/// Only GROWTH is recorded, never its absence: an old-API LTP test block-buffers
/// stdout and flushes in `tst_exit()`, so a silent transcript says nothing about
/// whether the guest is alive.
struct TranscriptGrowth {
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    stdout_bytes: u64,
    stderr_bytes: u64,
    last_growth: Option<Instant>,
}

impl TranscriptGrowth {
    fn new(stdout_path: &Path, stderr_path: &Path) -> Self {
        TranscriptGrowth {
            stdout_path: stdout_path.to_path_buf(),
            stderr_path: stderr_path.to_path_buf(),
            stdout_bytes: 0,
            stderr_bytes: 0,
            last_growth: None,
        }
    }

    fn sample(&mut self) {
        let len = |path: &Path| std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let stdout_bytes = len(&self.stdout_path);
        let stderr_bytes = len(&self.stderr_path);
        if stdout_bytes > self.stdout_bytes || stderr_bytes > self.stderr_bytes {
            self.last_growth = Some(Instant::now());
        }
        self.stdout_bytes = self.stdout_bytes.max(stdout_bytes);
        self.stderr_bytes = self.stderr_bytes.max(stderr_bytes);
    }

    fn ms_since_last_growth(&self) -> Option<u64> {
        self.last_growth.map(|at| elapsed_ms(at.elapsed()))
    }
}

fn maybe_append_crash_core_summary(stderr_path: &Path, pid: i32, argv: &[String]) {
    use std::io::Write;
    let candidate_paths = [
        PathBuf::from("core"),
        PathBuf::from(format!("core.{pid}")),
        PathBuf::from("/tmp/coredumpfile/core"),
        PathBuf::from("/tmp/core"),
    ];
    for path in &candidate_paths {
        if path.exists()
            && let Ok(file_len) = std::fs::metadata(path).map(|m| m.len())
            && file_len > 0
            && let Some(carrick_bin) = argv.first()
            && let Ok(output) = Command::new(carrick_bin)
                .args(["debug", "core", &path.to_string_lossy()])
                .output()
            && output.status.success()
        {
            if let Ok(mut err_file) = std::fs::OpenOptions::new().append(true).open(stderr_path) {
                let _ = writeln!(
                    err_file,
                    "\n[carrick-conformance] Crash core summary from {}:\n{}",
                    path.display(),
                    String::from_utf8_lossy(&output.stdout)
                );
            }
            break;
        }
    }
}

fn throttle_under_extreme_load() {
    let Ok(ncpu) = std::thread::available_parallelism().map(|n| n.get()) else {
        return;
    };
    if let Some(load) = loadavg_1m()
        && load >= 2.0 * ncpu as f64
    {
        // Box is severely oversubscribed; pause briefly to let bursty sibling tasks clear.
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn elapsed_ms(duration: Duration) -> u64 {
    let ms = duration.as_millis();
    if ms > u64::MAX as u128 {
        u64::MAX
    } else {
        ms as u64
    }
}

fn parse_remaining_processes(stdout: &[u8]) -> anyhow::Result<usize> {
    let text = String::from_utf8_lossy(stdout);
    let mut remaining = None;
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("remaining carrick procs (") {
            continue;
        }
        let Some((_description, value)) = line.rsplit_once('=') else {
            anyhow::bail!("scoped cleanup receipt has no remaining-process count");
        };
        let value = value
            .trim()
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("scoped cleanup receipt count is not an integer"))?;
        if remaining.replace(value).is_some() {
            anyhow::bail!("scoped cleanup emitted more than one remaining-process receipt");
        }
    }
    remaining.ok_or_else(|| anyhow::anyhow!("scoped cleanup emitted no remaining-process receipt"))
}

fn validate_cleanup_helper(path: &Path) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    if !path.is_absolute() {
        anyhow::bail!("scoped cleanup helper must be an absolute path");
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        anyhow::anyhow!(
            "cannot inspect scoped cleanup helper {}: {error}",
            path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        anyhow::bail!(
            "scoped cleanup helper must not be a symlink: {}",
            path.display()
        );
    }
    if !metadata.is_file() {
        anyhow::bail!(
            "scoped cleanup helper is not a regular file: {}",
            path.display()
        );
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        anyhow::bail!(
            "scoped cleanup helper is not executable: {}",
            path.display()
        );
    }
    path.canonicalize().map_err(|error| {
        anyhow::anyhow!(
            "cannot resolve scoped cleanup helper {}: {error}",
            path.display()
        )
    })
}

fn scoped_cleanup_helper() -> anyhow::Result<PathBuf> {
    let configured = std::env::var_os("CARRICK_SCOPED_CLEANUP_HELPER").map(PathBuf::from);
    let path = configured.unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/sudo/kill.sh")
    });
    validate_cleanup_helper(&path)
}

fn hvf_cleanup_command(helper: &Path, run_id: &str, privileged: bool) -> Command {
    let mut command = if privileged {
        let mut command = Command::new("sudo");
        command.arg("-n").arg(helper);
        command
    } else {
        Command::new(helper)
    };
    command.arg(run_id);
    command
}

fn run_hvf_cleanup_with<F>(helper: &Path, run_id: &str, mut run: F) -> anyhow::Result<()>
where
    F: FnMut(&mut Command) -> std::io::Result<std::process::Output>,
{
    if run_id.is_empty() || run_id == "--all" {
        anyhow::bail!("scoped cleanup requires a non-global run id");
    }
    let mut failures = Vec::new();
    for privileged in [false, true] {
        let mut command = hvf_cleanup_command(helper, run_id, privileged);
        let attempt = if privileged { "sudo -n" } else { "direct" };
        match run(&mut command) {
            Ok(output) => match parse_remaining_processes(&output.stdout) {
                Ok(0) if output.status.success() => return Ok(()),
                Ok(remaining) => failures.push(format!(
                    "{attempt} status={} remaining={remaining}: {}{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )),
                Err(error) => failures.push(format!(
                    "{attempt} status={}: {error}: {}{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )),
            },
            Err(error) => failures.push(format!("{attempt} could not run: {error}")),
        }
    }
    anyhow::bail!(
        "scoped carrick cleanup did not prove zero residue for {run_id}: {}",
        failures.join("; ")
    )
}

fn run_hvf_cleanup(run_id: &str) -> anyhow::Result<()> {
    let helper = scoped_cleanup_helper()?;
    run_hvf_cleanup_with(&helper, run_id, |command| command.output())
}

/// Kill exactly this run — never an unscoped reap.
fn kill_scoped(
    pid: i32,
    run_id: &str,
    engine: Engine,
    cleanup: Option<&ExecutionCleanup>,
) -> anyhow::Result<()> {
    if matches!(engine, Engine::Native) {
        let Some(ExecutionCleanup::NativeInit(record)) = cleanup else {
            anyhow::bail!("native cleanup requires namespace init authority");
        };
        return crate::native::kill_init(record);
    }
    // Group kill of the direct child tree (cheap, scoped to our spawned pid).
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    match (engine, cleanup) {
        (Engine::Carrick, Some(ExecutionCleanup::KvmLima(cfg))) => {
            // KVM lane: the group kill above only reached the MAC side (limactl/
            // ssh); the carrick tree lives in the GUEST and carrick escapes its
            // process group there (it manages guest pgids), so reap it with a
            // SCOPED in-guest pkill. On Linux carrick never rewrites argv
            // (proctitle.rs is macOS-only) and fork children / in-place execve
            // keep the spawn argv, so `run --name <run-id> ` (trailing space:
            // run-id prefix safety) matches exactly this run's host processes.
            // Killing the run's leftover wrapper sh/sg as well is fine — the
            // whole run is being torn down. Best-effort: the in-band guest-side
            // `timeout`+pkill (lane.rs) is the backstop if this cannot connect.
            let _ = Command::new("limactl")
                .args([
                    "shell",
                    &cfg.vm,
                    "--",
                    "pkill",
                    "-9",
                    "-f",
                    &format!("run --name {run_id} "),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        (
            Engine::Carrick,
            Some(
                ExecutionCleanup::KvmLocal
                | ExecutionCleanup::BhyveLocal
                | ExecutionCleanup::NvmmLocal
                | ExecutionCleanup::SoftX86,
            ),
        ) => {
            // Local Linux/KVM, FreeBSD/bhyve, NetBSD/NVMM: a guest may have
            // escaped its process group (setsid/setpgid), so kill by name, not
            // by tree. TWO patterns, both scoped to this run's unique id:
            //   - the top-level carrick parent keeps its argv `run --name <id>`
            //   - the guest CHILDREN rewrite their argv/comm to
            //     `carrick:<id>: <test>` (the proctitle IS rewritten on Linux —
            //     a prior comment claiming otherwise was wrong), so the first
            //     pattern misses them and they leak (re-parented to init). Over
            //     a full suite the leaked guests accumulate and drive box load
            //     up, spuriously TIMEOUTing other concurrent suites.
            for pat in [format!("run --name {run_id} "), format!("carrick:{run_id}")] {
                let _ = Command::new("pkill")
                    .args(["-9", "-f", &pat])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        (Engine::Carrick, Some(ExecutionCleanup::SoftA64)) => {
            // `debug soft-run` runs in a single host process inside its own
            // process group (`process_group(0)`), which was already SIGKILLed
            // above.
        }
        (Engine::Carrick, Some(ExecutionCleanup::Hvf) | None) => {
            // Belt for a guest that escaped its group (setpgid/setsid): the
            // SCOPED kill.sh matches only `carrick:<run-id>` and refuses a
            // global reap. Direct execution handles ordinary same-user guests;
            // sudo -n is a fallback for hosts with privileged wrappers. The
            // helper's exact zero-residue receipt is required either way.
            run_hvf_cleanup(run_id)?;
        }
        (Engine::Carrick, Some(ExecutionCleanup::NativeInit(_))) => {
            anyhow::bail!("native init authority cannot clean up a Carrick run");
        }
        (Engine::Native, _) => {
            anyhow::bail!("native cleanup must use its namespace init authority");
        }
        (Engine::Evidence, _) => {}
        (Engine::Docker, _) => {
            let container = run_id.to_string();
            let _ = Command::new("docker")
                .args(["kill", &container])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{TimeoutKind, classify_timeout};

    /// A bare TIMEOUT conflates three different worlds. These thresholds are the
    /// line between "carrick is broken" and "this box was too busy to measure
    /// anything", so they are pinned: a healthy `kill10` was once condemned as a
    /// hang purely because leaked guests had degraded the machine.
    #[test]
    fn timeout_classification_separates_spinning_starved_and_blocked() {
        // Burned CPU nearly the whole wall time: a real spin, regardless of load.
        assert_eq!(
            classify_timeout(Some(190_000), 200_000, Some(0.5), 10),
            TimeoutKind::Spinning
        );
        assert_eq!(
            classify_timeout(Some(190_000), 200_000, Some(40.0), 10),
            TimeoutKind::Spinning,
            "a spin is a spin even on a busy box"
        );
        // Idle process on an oversubscribed box: the scheduler starved it.
        assert_eq!(
            classify_timeout(Some(3_000), 200_000, Some(20.0), 10),
            TimeoutKind::Starved
        );
        // Idle process on an IDLE box: nobody was competing, so it was waiting
        // on something that never came. That is a real hang.
        assert_eq!(
            classify_timeout(Some(3_000), 200_000, Some(1.0), 10),
            TimeoutKind::Blocked
        );
        // Right at the oversubscription line, blaming the scheduler is not
        // credible below 1.5x.
        assert_eq!(
            classify_timeout(Some(3_000), 200_000, Some(14.9), 10),
            TimeoutKind::Blocked
        );
        assert_eq!(
            classify_timeout(Some(3_000), 200_000, Some(15.0), 10),
            TimeoutKind::Starved
        );
    }

    #[test]
    fn timeout_classification_admits_when_the_host_did_not_answer() {
        // Never guess: an unmeasured timeout must not masquerade as a diagnosis.
        assert_eq!(
            classify_timeout(None, 200_000, Some(20.0), 10),
            TimeoutKind::Unknown
        );
        assert_eq!(
            classify_timeout(Some(3_000), 200_000, None, 10),
            TimeoutKind::Unknown
        );
        assert_eq!(
            classify_timeout(Some(3_000), 0, Some(1.0), 10),
            TimeoutKind::Unknown
        );
        assert_eq!(
            classify_timeout(Some(3_000), 200_000, Some(1.0), 0),
            TimeoutKind::Unknown
        );
    }

    #[test]
    fn only_starvation_is_a_measurement_failure() {
        // Starved measured the box; everything else measured carrick.
        assert!(TimeoutKind::Starved.is_measurement_failure());
        for kind in [
            TimeoutKind::Spinning,
            TimeoutKind::Blocked,
            TimeoutKind::Unknown,
        ] {
            assert!(!kind.is_measurement_failure(), "{kind:?} must still block");
        }
    }

    use super::*;

    #[test]
    fn scoped_cleanup_parser_requires_an_exact_successful_zero_receipt() {
        assert_eq!(
            parse_remaining_processes(
                b"pass 1: killing 1 procs (run-id exact)\n\
                  remaining carrick procs (run-id exact) = 0\n"
            )
            .unwrap(),
            0
        );
        assert!(parse_remaining_processes(b"permission denied\n").is_err());
        assert!(
            parse_remaining_processes(
                b"remaining carrick procs (run-id exact) = 0\n\
                  remaining carrick procs (run-id exact) = 1\n"
            )
            .is_err()
        );
    }

    #[test]
    fn scoped_cleanup_helper_rejects_relative_nonexecutables_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        assert!(validate_cleanup_helper(Path::new("relative/kill.sh")).is_err());
        let directory = std::env::temp_dir().join(format!(
            "carrick-conformance-cleanup-helper-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let helper = directory.join("kill.sh");
        std::fs::write(&helper, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_cleanup_helper(&helper).is_err());
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            validate_cleanup_helper(&helper).unwrap(),
            helper.canonicalize().unwrap()
        );
        let linked = directory.join("linked-kill.sh");
        symlink(&helper, &linked).unwrap();
        assert!(validate_cleanup_helper(&linked).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn scoped_cleanup_retries_privileged_only_after_direct_failure() {
        use std::os::unix::process::ExitStatusExt as _;

        let helper = Path::new("/validated/kill.sh");
        let mut privileged_attempts = Vec::new();
        run_hvf_cleanup_with(helper, "conf-exact", |command| {
            let privileged = command.get_program() == std::ffi::OsStr::new("sudo");
            privileged_attempts.push(privileged);
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(if privileged { 0 } else { 256 }),
                stdout: b"remaining carrick procs (run-id conf-exact) = 0\n".to_vec(),
                stderr: Vec::new(),
            })
        })
        .unwrap();

        assert_eq!(privileged_attempts, vec![false, true]);
    }

    /// The gate's own diagnostic budget must be distinguishable from the
    /// suite's declared one, BY CONSTRUCTION rather than by comparing elapsed
    /// time against a budget after the fact.
    ///
    /// sep14 receipt (`target/conformance/sep14-ecosystem/`): `go-go_types`
    /// was killed at 14181 ms against an adaptive budget of
    /// `2 x 5883 ms oracle + 2000 ms` = 13766 ms -> 14 s, while its DECLARED
    /// budget was 300 s. Re-run serially at the declared budget it was a plain
    /// MATCH in 14672 ms. A kill at 14 s therefore proves a 2.49x ratio, never
    /// a hang.
    #[test]
    fn budget_kill_is_named_by_the_deadline_that_fired() {
        let adaptive = effective_carrick_timeout_s(300, 5, None, Some(5_883));
        assert_eq!(adaptive.declared_s, 300);
        assert_eq!(adaptive.effective_s, 14);
        assert_eq!(adaptive.origin, DeadlineOrigin::AdaptiveOracle);
        assert!(
            adaptive.is_diagnostic(),
            "a deadline below the declaration is the operator's, not the suite's"
        );

        // `--carrick-timeout-cap-s 0` restores the declared budget: a kill
        // there IS the suite failing its own declaration.
        let declared = effective_carrick_timeout_s(300, 5, Some(0), Some(5_883));
        assert_eq!(declared.effective_s, 300);
        assert_eq!(declared.origin, DeadlineOrigin::Declared);
        assert!(!declared.is_diagnostic(), "equal values are not diagnostic");

        // A short declaration wins over a long adaptive budget: still the
        // suite's own deadline.
        let short = effective_carrick_timeout_s(15, 5, None, Some(20_766));
        assert_eq!(short.effective_s, 15);
        assert_eq!(short.origin, DeadlineOrigin::Declared);
        assert!(!short.is_diagnostic());

        // The operator's explicit hard cap is its own origin.
        let capped = effective_carrick_timeout_s(300, 5, Some(10), Some(20_766));
        assert_eq!(capped.effective_s, 10);
        assert_eq!(capped.origin, DeadlineOrigin::Cap);
        assert!(capped.is_diagnostic());

        // No oracle evidence: the fast routine budget names itself.
        let fast = effective_carrick_timeout_s(300, 5, None, None);
        assert_eq!(fast.effective_s, 5);
        assert_eq!(fast.origin, DeadlineOrigin::Fast);
        assert!(fast.is_diagnostic());
    }

    /// `[blocked]` means "idle on an idle box, waiting for something that never
    /// came". A transcript that was still growing 500 ms before the kill
    /// disproves that outright, whatever the duty cycle says: an I/O-bound or
    /// `sleep`-heavy suite is indistinguishable from a hang on CPU duty alone.
    /// 21 of the 22 sep14 TIMEOUT rows were annotated `[blocked]`, and five of
    /// the first ten were plain MATCHes when re-run serially.
    #[test]
    fn a_growing_transcript_is_never_blocked() {
        let evidence = TimeoutEvidence {
            cpu_ms: Some(4_000),
            loadavg_1m: Some(1.0),
            ncpu: 10,
            stdout_bytes: 65_536,
            stderr_bytes: 0,
            ms_since_last_growth: Some(500),
        };
        // Duty 0.02 on an idle 10-core box: the ladder alone says "hang".
        assert_eq!(
            classify_timeout(evidence.cpu_ms, 200_000, evidence.loadavg_1m, evidence.ncpu),
            TimeoutKind::Blocked
        );
        assert_eq!(
            classify_timeout_with_progress(&evidence, 200_000, PROGRESS_WINDOW_MS),
            TimeoutKind::Progressing
        );
        assert_eq!(TimeoutKind::Progressing.as_str(), "progressing");
        assert!(
            !TimeoutKind::Progressing.is_measurement_failure(),
            "a progressing budget kill is resolved by confirmation, never waived"
        );

        // Growth OUTSIDE the window is not evidence of progress, and the
        // absence of any growth is not evidence of a hang either — both fall
        // through to the existing duty/load ladder.
        let stale = TimeoutEvidence {
            ms_since_last_growth: Some(120_000),
            ..evidence
        };
        assert_eq!(
            classify_timeout_with_progress(&stale, 200_000, PROGRESS_WINDOW_MS),
            TimeoutKind::Blocked
        );
        let silent = TimeoutEvidence {
            ms_since_last_growth: None,
            ..evidence
        };
        assert_eq!(
            classify_timeout_with_progress(&silent, 200_000, PROGRESS_WINDOW_MS),
            TimeoutKind::Blocked
        );
        // A spin that also emits output stays a spin: progress does not excuse
        // burning a core.
        let spinning = TimeoutEvidence {
            cpu_ms: Some(190_000),
            ms_since_last_growth: Some(500),
            ..evidence
        };
        assert_eq!(
            classify_timeout_with_progress(&spinning, 200_000, PROGRESS_WINDOW_MS),
            TimeoutKind::Progressing,
            "progress wins over the duty/load ladder"
        );
    }

    #[test]
    fn carrick_timeout_is_fast_unless_the_oracle_proves_the_case_is_slow() {
        assert_eq!(
            effective_carrick_timeout_s(300, 5, None, None).effective_s,
            5
        );
        assert_eq!(
            effective_carrick_timeout_s(300, 5, None, Some(400)).effective_s,
            5
        );
        assert_eq!(
            effective_carrick_timeout_s(300, 5, None, Some(1_600)).effective_s,
            6
        );
        assert_eq!(
            effective_carrick_timeout_s(300, 5, None, Some(20_766)).effective_s,
            44
        );
        assert_eq!(
            effective_carrick_timeout_s(15, 5, None, Some(20_766)).effective_s,
            15
        );
        assert_eq!(
            effective_carrick_timeout_s(300, 5, Some(10), Some(20_766)).effective_s,
            10
        );
        assert_eq!(
            effective_carrick_timeout_s(300, 5, Some(0), Some(400)).effective_s,
            300
        );
        // Suiteboard-style cap (fast_timeout_s == cap): caps long declared budgets
        // without loosening shorter ones.
        let capped = effective_carrick_timeout_s(300, 60, Some(60), Some(400));
        assert_eq!(capped.effective_s, 60);
        assert_eq!(capped.origin, super::DeadlineOrigin::Cap);
        let short_declared = effective_carrick_timeout_s(30, 60, Some(60), Some(400));
        assert_eq!(short_declared.effective_s, 30);
        assert_eq!(short_declared.origin, super::DeadlineOrigin::Declared);
    }

    #[test]
    fn soft_a64_run_carrick_kills_hanging_row_at_cap() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let fake_bin = dir.path().join("fake-soft-carrick");
        std::fs::write(&fake_bin, "#!/bin/sh\nexec sleep 5\n").expect("write script");
        let mut perms = std::fs::metadata(&fake_bin).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms).expect("chmod");

        let rootfs = crate::native::NativeRootfs {
            root: dir.path().to_path_buf(),
            image_digest: format!("sha256:{}", "0".repeat(64)),
            env: Vec::new(),
            entrypoint: Vec::new(),
            cmd: Vec::new(),
            workdir: Some("/".into()),
            ..Default::default()
        };
        let mut suite = crate::manifest::Suite::for_test(
            &format!("localhost:5050/cpython-test@sha256:{}", "0".repeat(64)),
            &["fixture-hang"],
        );
        suite.timeout_s = 300;
        let lane =
            crate::lane::Lane::SoftA64(crate::lane::LocalSoftA64Config { timeout_scale: 1.0 });
        let el1_elf = dir.path().join("carrick-el1");
        std::fs::write(&el1_elf, b"\x7fELF").expect("write elf");

        let out = super::run_carrick(
            &suite,
            fake_bin.to_str().expect("utf8 path"),
            "test-soft-a64-hang-c00",
            &lane,
            super::CarrickTimeoutPolicy {
                fast_timeout_s: 1,
                timeout_cap_s: Some(1),
                oracle_elapsed_ms: Some(200),
            },
            Some(super::SoftRunContext {
                rootfs: &rootfs,
                el1_elf: &el1_elf,
            }),
        )
        .expect("run_carrick");

        assert!(out.timed_out, "hanging soft-a64 row must time out");
        assert_eq!(out.deadline.declared_s, 300);
        assert_eq!(out.deadline.effective_s, 1);
        assert_eq!(out.deadline.origin, super::DeadlineOrigin::Cap);
        assert!(
            out.elapsed_ms < 4_000,
            "hanging soft-a64 row must be killed near 1s cap, got {}ms",
            out.elapsed_ms
        );
    }

    #[test]
    fn carrick_command_removes_inherited_outer_run_id() {
        let mut command = Command::new("carrick");
        command.env("CARRICK_RUN_ID", "outer-scope");
        clear_inherited_carrick_run_id(&mut command);

        assert!(command.get_envs().any(|(key, value)| {
            key == std::ffi::OsStr::new("CARRICK_RUN_ID") && value.is_none()
        }));
    }
    use crate::lane::DockerPlatform;

    #[test]
    fn carrick_argv_has_no_per_run_pull() {
        let suite = Suite::for_test("localhost:5050/ltp:arm64", &["true"]);

        let argv = carrick_argv(&suite, "target/release/carrick", "conf-1");

        // No per-run `--pull`: `--pull always` re-fetches the registry manifest
        // for every suite, pinning the Docker backend/VM at hundreds of % CPU in
        // contention with carrick's HVF (and corrupting timing-sensitive fuzzy-
        // sync verdicts). Version skew is handled ONCE by the harness image-guard;
        // `--pull` defaults to `missing` (pull each image at most once).
        assert!(
            !argv.windows(2).any(|w| w[0] == "--pull"),
            "carrick_argv must not add a per-run --pull; got {argv:?}"
        );
    }

    #[test]
    fn docker_argv_uses_requested_platform() {
        let suite = Suite::for_test("localhost:5050/ltp:amd64", &["true"]);

        let argv = docker_dry_run(&suite, "conf-1", DockerPlatform::LinuxAmd64);

        let platform = argv
            .windows(2)
            .find(|w| w[0] == "--platform")
            .map(|w| w[1].as_str());
        assert_eq!(platform, Some("linux/amd64"));
    }

    fn unconfined_pair_count(argv: &[String]) -> usize {
        argv.windows(2)
            .filter(|w| w[0] == "--security-opt" && w[1] == "seccomp=unconfined")
            .count()
    }

    #[test]
    fn carrick_argv_mirrors_docker_seccomp_unconfined() {
        // A suite whose docker oracle is deliberately unconfined (keyring/
        // pidfd_getfd/fanotify/clone3 families compare real-syscall capability)
        // must run the carrick side unconfined too — otherwise carrick's
        // default container policy (the Docker default-seccomp model) would be
        // compared against an unconfined oracle.
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/conformance/suites.toml"
        ))
        .unwrap();
        let manifest = crate::manifest::Manifest::from_toml(&text).unwrap();
        let suite = manifest
            .suite
            .iter()
            .find(|suite| suite.name == "ltp-add_key01")
            .unwrap();
        let argv = carrick_argv(suite, "target/release/carrick", "conf-1");
        assert_eq!(
            unconfined_pair_count(&argv),
            1,
            "carrick side must mirror the oracle's seccomp exactly once: {argv:?}"
        );

        // The one-token docker spelling must be recognized too — a manifest
        // reformat to `--security-opt=seccomp=unconfined` must not silently
        // drop the symmetry.
        let mut suite = Suite::for_test("localhost:5050/ltp:arm64", &["add_key01"]);
        suite.docker_flags = vec!["--security-opt=seccomp=unconfined".to_string()];
        let argv = carrick_argv(&suite, "target/release/carrick", "conf-1");
        assert_eq!(
            unconfined_pair_count(&argv),
            1,
            "one-token --security-opt= spelling must forward exactly once: {argv:?}"
        );
    }

    #[test]
    fn carrick_argv_stays_default_confined_without_docker_unconfined() {
        // Default suites (no docker unconfined flag) run BOTH engines under the
        // default container policy: no --security-opt is injected.
        let suite = Suite::for_test("localhost:5050/ltp:arm64", &["true"]);
        let argv = carrick_argv(&suite, "target/release/carrick", "conf-1");
        assert!(
            !argv.iter().any(|t| t == "--security-opt"),
            "no security-opt for a default-confined suite: {argv:?}"
        );
    }

    #[test]
    fn run_one_preserves_exit_code_and_records_exit_signal_separately() {
        let pid = std::process::id();
        let deadline = CarrickDeadline {
            declared_s: 5,
            effective_s: 5,
            origin: DeadlineOrigin::Declared,
        };

        let mut exit_cmd = Command::new("/bin/sh");
        exit_cmd.args(["-c", "exit 7"]);
        let exited = run_one(
            exit_cmd,
            vec!["/bin/sh".into(), "-c".into(), "exit 7".into()],
            deadline,
            &format!("test-exit-{pid}"),
            Engine::Evidence,
            None,
        )
        .expect("run_one exit");
        assert_eq!(exited.exit_code, 7);
        assert_eq!(exited.exit_signal, None);
        assert!(!exited.timed_out);
        assert_eq!(exited.raw().exit_code, 7);

        let mut sig_cmd = Command::new("/bin/sh");
        sig_cmd.args(["-c", "kill -ABRT $$"]);
        let signaled = run_one(
            sig_cmd,
            vec!["/bin/sh".into(), "-c".into(), "kill -ABRT $$".into()],
            deadline,
            &format!("test-sig-{pid}"),
            Engine::Evidence,
            None,
        )
        .expect("run_one signal");
        assert_eq!(
            signaled.exit_code, -1,
            "signal termination must preserve pre-existing exit_code = -1"
        );
        assert_eq!(signaled.exit_signal, Some(libc::SIGABRT));
        assert!(!signaled.timed_out);
        assert_eq!(signaled.raw().exit_code, -1);

        let mut hang_cmd = Command::new("/bin/sh");
        hang_cmd.args(["-c", "exec sleep 10"]);
        let hung = run_one(
            hang_cmd,
            vec!["/bin/sh".into(), "-c".into(), "exec sleep 10".into()],
            CarrickDeadline {
                declared_s: 1,
                effective_s: 1,
                origin: DeadlineOrigin::Declared,
            },
            &format!("test-hang-{pid}"),
            Engine::Evidence,
            None,
        )
        .expect("run_one timeout");
        assert_eq!(hung.exit_code, -1);
        assert_eq!(hung.exit_signal, None);
        assert!(hung.timed_out);
        assert_eq!(hung.raw().exit_code, -1);
    }
}
