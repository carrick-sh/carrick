use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::command::{self, CommandError};
use crate::probe_coverage::{self, CoverageError};

#[derive(Parser, Debug)]
#[command(name = "carrick-xtask", about = "Carrick xtask maintenance tool")]
pub struct Cli {
    #[arg(long, global = true, help = "Path to repository root or worktree")]
    pub root: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Reconcile organization project 1 from GitHub facts (dry-run by default).
    Board(crate::board::Args),
    /// Start or attach to the job-local compiler cache under its socket lock.
    CompilerCacheStart,
    /// Check free space only after exclusive host admission.
    CheckDisk(crate::host_lease::DiskArgs),
    #[command(
        about = "On a CI runner, remove its own Cargo target dir when the volume is below the floor"
    )]
    CiReclaimTarget(crate::ci_reclaim::ReclaimArgs),
    #[command(about = "Acquire and renew CAS leases over refs/claims/*")]
    Claims(crate::claims::ClaimsArgs),
    /// Repeat a signed test and capture the first selected failure (macOS).
    StressCapture(crate::stress_capture::Args),
    #[command(hide = true)]
    StressCaptureChild(crate::stress_capture::ChildArgs),
    #[command(about = "Lint work-order v1 schema and GitHub provenance")]
    Workorder(crate::workorder::WorkOrderArgs),
    #[command(about = "Compare guest asm source between two git revisions")]
    AsmDiff(crate::asm_diff::AsmDiffArgs),
    #[command(about = "Display repository information as JSON")]
    Info,
    #[command(about = "Prove unit shards preserve every unsharded Cargo test selection")]
    CheckTestShards,
    #[command(about = "Run every source lint ratchet and report all failures")]
    LintSource,
    /// Require retained CI workflow patches to be applied in this tree.
    WorkflowPatches,
    #[command(about = "Compile all recipe lanes once and run their test binaries")]
    TestBatch(crate::test_batch::TestBatchArgs),
    /// List every test CI compiled for a recipe (and test lanes) as a per-head manifest.
    TestList(crate::test_list::TestListArgs),
    /// Run just-test selections for changed crates and reverse dependencies.
    TestTouched(crate::test_touched::TestTouchedArgs),
    #[command(about = "Run each lib test of one package in its own process")]
    TestIsolated(crate::test_isolated::TestIsolatedArgs),
    #[command(about = "Build loom binaries separately, then stream tests under a deadline")]
    LoomRun(crate::loom_run::LoomRunArgs),
    #[command(about = "Package a guest carrier image for an arbitrary composition root")]
    PackageGuestImage(crate::guest_image::PackageGuestImageArgs),

    #[command(about = "Owner-approved JIT ephemeral runners: Willow KVM clones and cloudmac HVF")]
    CiScaler(crate::ci_scaler::ScalerArgs),
    #[command(about = "Retire all other processes of the calling non-root uid")]
    RetireProcesses(crate::process_helper::RetireArgs),
    #[command(about = "Compare trusted-runner accept receipts against a per-SHA baseline")]
    CiReceipt(crate::ci_receipt::ReceiptArgs),
    #[command(about = "Authorize, execute and publish the on-demand signed Actions gate")]
    SignedGate(crate::signed_gate::SignedGateArgs),
    #[command(
        about = "Score Python, Node and Go rows against a carrick binary; writes a JSON receipt"
    )]
    Scoreboard(crate::scoreboard::ScoreboardArgs),
    #[command(
        alias = "language-suites",
        about = "Plan shards/matrices, bind rootfs maps, render #3535 tables, summarize #3948 populations, and update nightly comments"
    )]
    SoftA64Suites(crate::soft_a64_suites::SoftA64SuitesArgs),
    #[cfg(feature = "smoke-signed")]
    #[command(
        about = "Signed first-boot smoke (carrick-embed smoke_signed) with an exact-HEAD receipt"
    )]
    SmokeSigned(crate::smoke_signed::SmokeSignedArgs),
    #[command(about = "Classify CI diff paths and derive referenced doc/agent dependencies")]
    CiChanges(crate::ci_changes::CiChangesArgs),
    /// Classify cancelled Actions jobs without retrying or changing a verdict.
    CiStarvedJobs(crate::ci_changes::StarvedJobsArgs),
    /// Fail when a PR changes an owner-approved file without the owner's approval (ci-ok).
    CiOwnerApproval(crate::ci_changes::OwnerApprovalArgs),
    #[command(about = "Census clean landed worktrees; dry-run unless --apply")]
    WorktreeGc(crate::worktree_gc::WorktreeGcArgs),

    #[command(
        hide = true,
        about = "Descriptor-anchored prebuilt remote pruning helper"
    )]
    TargetPrune(crate::target_prune::TargetPruneArgs),

    #[command(about = "Hold checkout admission through a foreground command")]
    WorktreeRun(crate::worktree_admission::WorktreeRunArgs),
    #[command(about = "Fail when a gated test is dropped or renamed without a retired-tests entry")]
    RetiredTests(crate::retired_gate::RetiredTestsArgs),
    #[command(about = "Live position-free authority debt and PR-base ratchet")]
    AuthorityDebt(crate::authority_debt::AuthorityDebtArgs),

    #[command(
        about = "Emit source-bound Rust dialect and production verdicts for retained scanners"
    )]
    AuthorityCensus,

    #[cfg(feature = "impact")]
    #[command(about = "Per-landing Carrick vs native Docker receipts")]
    Impact(crate::impact::ImpactArgs),

    #[command(about = "Three-way merge of schema-aware classification ledgers")]
    LedgerMerge {
        #[arg(long, help = "Repo-relative path of the ledger being merged")]
        path: PathBuf,
        #[arg(long, help = "Path to base file")]
        base: PathBuf,
        #[arg(long, help = "Path to ours file")]
        ours: PathBuf,
        #[arg(long, help = "Path to theirs file")]
        theirs: PathBuf,
        #[arg(long, help = "Path to output file")]
        output: PathBuf,
    },

    #[command(about = "Provision guest artifacts before signed execution")]
    Provision(crate::provision::ProvisionArgs),

    #[command(
        about = "Build, restore, or verify immutable signed-tier guest fixtures without Docker"
    )]
    Fixtures(crate::fixtures::FixturesArgs),

    #[command(
        name = "probe-coverage",
        about = "Validate probe inventory coverage against baseline"
    )]
    ProbeCoverage(ProbeCoverageArgs),

    #[command(
        name = "probe-emitters",
        about = "Check that declared USDT probes have live emitters in the workspace"
    )]
    ProbeEmitters(crate::probe_emitters::ProbeEmittersArgs),

    #[command(
        name = "host-lease",
        about = "Run command under local machine/VM lease flock (carrick shared, gate/docker exclusive)",
        long_about = "Run command under local machine/VM lease flock. Runner death and supervisor SIGTERM/SIGINT/SIGHUP cancel supervised work before successful release. Cleanup errors or the single five-second cleanup deadline fail the run explicitly and release the lease. On macOS, either supervisor or guardian survives the other's SIGKILL and retains exclusion during cleanup; loss of both releases flock. Linux still has a sole supervisor. On Darwin, detached descendants closing all inherited scope descriptors escape; the final process-start-time check to kill also has a PID reuse window. See docs/host-lease-containment-follow-up.md."
    )]
    HostLease(HostLeaseArgs),

    #[command(hide = true)]
    LeaseSupervisor(crate::lease_supervisor::SupervisorArgs),

    #[command(
        name = "signed-phases",
        about = "Run a signed command's build phase under the carrick lease, then its execution phase under gate",
        long_about = "Run COMMAND twice with CARRICK_SIGNED_PHASE=build and then =execute (#2013). The build phase runs under the shared carrick lease and lists every artifact the execution phase runs in $CARRICK_SIGNED_STATE/artifacts, one `<signed|content>\t<absolute path>` line each; their identity (SHA-256 for all, plus CDHash and LC_UUID for signed Mach-O executables on macOS) is captured before that lease is released. `accept --phase signed` drives its own build and guest execution through this. The execution phase waits for gate with the ordinary lease wait, re-verifies the identity and refuses to run if any artifact changed. The two leases are never held together. Under an inherited gate both phases reuse it; under an inherited carrick lease the run is refused before building, because shared admission is never upgraded."
    )]
    SignedPhases(crate::signed_phase::SignedPhasesArgs),

    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    LeaseGuardian(crate::lease_supervisor::GuardianArgs),

    #[command(about = "Run the host and/or signed landing gate and output a JSON receipt")]
    Accept(crate::accept::AcceptArgs),

    #[command(
        name = "remote-accept",
        about = "Run accept gate on a remote Mac over ssh and fetch the receipt"
    )]
    RemoteAccept(crate::remote_accept::RemoteAcceptArgs),

    #[command(
        name = "test-lanes",
        about = "Derive each test target's gate lane from Cargo metadata and check coverage"
    )]
    TestLanes(crate::test_lanes::TestLanesArgs),
    #[command(
        name = "commit-trailers",
        about = "Enforce the Co-Authored-By trailer standard on commit messages and ranges"
    )]
    CommitTrailers(crate::commit_trailers::CommitTrailersArgs),

    #[command(
        name = "trusted-steps",
        about = "Refuse a trusted-ref workflow step that runs something the PR adds (#2092)"
    )]
    TrustedSteps(crate::trusted_steps::TrustedStepsArgs),

    #[command(
        name = "claim-table",
        about = "Check that a PR body's claim table describes its head (#3288)"
    )]
    ClaimTable(crate::claim_table::ClaimTableArgs),

    #[command(
        name = "witness-hunks",
        about = "Revert each production hunk in a scratch worktree and verify witness tests turn red (#3987)"
    )]
    WitnessHunks(crate::witness_hunks::WitnessHunksArgs),

    #[command(
        name = "guest-copy-debt",
        about = "Ratchet guest-copy error collapses and bool copy trait methods"
    )]
    GuestCopyDebt {
        #[arg(long)]
        list: bool,
        #[arg(long)]
        base: Option<String>,
    },

    #[command(
        name = "copyout-debt",
        about = "Ratchet direct user-memory writes in the syscall dispatcher"
    )]
    CopyoutDebt {
        #[arg(long, help = "Print current per-file direct-write counts for review")]
        list: bool,
        #[arg(
            long,
            help = "Actual change-range base; defaults to CARRICK_AUTHORITY_BASE"
        )]
        base: Option<String>,
    },

    #[command(
        name = "neutral-debt",
        about = "Ratchet personality and backend debt in neutral crates (#3734)"
    )]
    NeutralDebt {
        #[arg(long, help = "Print every nonzero counter as `family crate count`")]
        list: bool,
        #[arg(
            long,
            help = "Actual change-range base; defaults to CARRICK_AUTHORITY_BASE"
        )]
        base: Option<String>,
    },

    #[command(
        name = "executor-census",
        about = "Report executor production lines by backend/role and ratchet structural counts (#3950 / #3948)"
    )]
    ExecutorCensus(crate::executor_census::ExecutorCensusArgs),

    #[command(
        name = "terminal-custody",
        about = "Ratchet neutral terminal decision ownership"
    )]
    TerminalCustody {
        #[arg(long, help = "Print current retiring decision sites for review")]
        list: bool,
        #[arg(
            long,
            help = "Actual change-range base; defaults to CARRICK_AUTHORITY_BASE"
        )]
        base: Option<String>,
    },
}

#[derive(clap::Args, Debug, Clone)]
pub struct HostLeaseArgs {
    #[arg(
        long,
        value_enum,
        help = "Lock mode: carrick (shared), gate or docker (exclusive)"
    )]
    pub mode: crate::host_lease::HostLeaseMode,

    #[arg(long, help = "Refuse yes/stress/stress-ng unless CARRICK_ALLOW_LOAD=1")]
    pub check_load: bool,

    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        help = "Command and arguments to run under the host lease"
    )]
    pub command: Vec<OsString>,
}

#[derive(clap::Args, Debug, Clone)]
pub struct ProbeCoverageArgs {
    #[arg(
        long,
        env = "CARRICK_PROBE_COVERAGE_BASE",
        help = "Base commit to validate coverage against"
    )]
    pub base: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoInfo {
    pub schema_version: u32,
    pub repository_root: PathBuf,
    pub head: String,
}

#[derive(Debug, Error)]
pub enum CliError {
    #[error("compiler cache: {0}")]
    CompilerCache(String),
    #[error("loom-run: {message}")]
    LoomRun { message: String, code: i32 },
    #[error("lint-source: {0} check(s) failed")]
    LintSource(usize),
    #[error("lint-source: no change-range base: {0}")]
    LintSourceBase(String),
    #[error("{0}")]
    WorkflowPatches(String),
    #[error("claims: {0}")]
    Claims(#[from] crate::claims::ClaimError),
    #[error("work order: {0}")]
    Workorder(#[from] crate::workorder::WorkOrderError),
    #[error("soft-a64-suites: {0}")]
    SoftA64Suites(#[from] crate::soft_a64_suites::SoftA64SuitesError),
    #[error("asm diff: {0}")]
    AsmDiff(#[from] crate::asm_diff::AsmDiffError),
    #[error("ci-scaler: {0}")]
    CiScaler(#[from] crate::ci_scaler::ScalerError),
    #[error(transparent)]
    Process(#[from] crate::process_helper::ProcessError),
    #[error("ci-receipt: {0}")]
    CiReceipt(#[from] crate::ci_receipt::ReceiptError),
    #[error("ci-changes: {0}")]
    CiChanges(#[from] crate::ci_changes::CiChangesError),
    #[error("worktree gc: {0}")]
    WorktreeGc(#[from] crate::worktree_gc::GcError),
    #[error(transparent)]
    AuthorityDebt(#[from] crate::authority_debt::DebtError),
    #[error("impact: {0}")]
    Impact(String),
    #[error("test shards: {0}")]
    TestShards(String),
    #[error("{0}")]
    Clap(#[from] clap::Error),

    #[error("command error: {0}")]
    Command(#[from] CommandError),

    #[error("coverage error: {0}")]
    Coverage(#[from] CoverageError),

    #[error("git is unavailable: {0}")]
    GitUnavailable(std::io::Error),

    #[error("invalid git repository at '{}': {details}", path.display())]
    InvalidRepository { path: PathBuf, details: String },

    #[error("git rev-parse HEAD failed at '{}': {details}", path.display())]
    GitHeadFailed { path: PathBuf, details: String },

    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to serialize repository info to JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ledger merge conflict: {0}")]
    MergeConflict(#[from] crate::ledger_merge::MergeConflict),

    #[error("provision error: {0}")]
    Provision(#[from] crate::provision::ProvisionError),
    #[error("fixtures error: {0}")]
    Fixtures(#[from] crate::fixtures::FixturesError),
    #[error("host lease error: {0}")]
    HostLease(#[from] crate::host_lease::HostLeaseError),
    #[error("{0}")]
    SignedPhase(#[from] crate::signed_phase::SignedPhaseError),
    #[error("stress-capture: {0}")]
    StressCapture(#[from] crate::stress_capture::Error),
    #[error("scoreboard: {0}")]
    Scoreboard(#[from] crate::scoreboard::ScoreboardError),
    #[cfg(feature = "smoke-signed")]
    #[error("smoke-signed: {0}")]
    SmokeSigned(#[from] crate::smoke_signed::SmokeSignedError),
    #[error("accept error: {0}")]
    Accept(#[from] crate::accept::AcceptError),
    #[error("remote accept error: {0}")]
    RemoteAccept(#[from] crate::remote_accept::RemoteAcceptError),
    #[error("test lanes: {0}")]
    TestLanes(#[from] crate::test_lanes::TestLanesError),
    #[error("probe emitters: {0}")]
    ProbeEmitters(#[from] crate::probe_emitters::ProbeEmittersError),
    #[error("guest image: {0}")]
    GuestImage(#[from] crate::guest_image::GuestImageError),
    #[error(transparent)]
    CommitTrailers(#[from] crate::commit_trailers::CommitTrailersError),
    #[error(transparent)]
    TrustedSteps(#[from] crate::trusted_steps::TrustedStepsError),
    #[error(transparent)]
    ClaimTable(#[from] crate::claim_table::ClaimTableError),
    #[error(transparent)]
    WitnessHunks(#[from] crate::witness_hunks::WitnessHunksError),
}

pub fn resolve_repo_info(root: Option<&Path>) -> Result<RepoInfo, CliError> {
    let current_dir;
    let start_path = match root {
        Some(r) => r,
        None => {
            current_dir = std::env::current_dir().map_err(|e| CliError::Io {
                path: PathBuf::from("."),
                source: e,
            })?;
            &current_dir
        }
    };

    if !start_path.exists() {
        return Err(CliError::InvalidRepository {
            path: start_path.to_path_buf(),
            details: "path does not exist".to_string(),
        });
    }

    let toplevel_out =
        match command::run_checked("git", ["rev-parse", "--show-toplevel"], Some(start_path)) {
            Ok(out) => out,
            Err(CommandError::Spawn { source, .. }) => {
                return Err(CliError::GitUnavailable(source));
            }
            Err(CommandError::NonZeroExit { stderr, .. }) => {
                return Err(CliError::InvalidRepository {
                    path: start_path.to_path_buf(),
                    details: stderr.trim().to_string(),
                });
            }
        };

    let toplevel_str = toplevel_out.stdout.trim();
    let toplevel_path = Path::new(toplevel_str);
    let canonical_root = std::fs::canonicalize(toplevel_path).map_err(|e| CliError::Io {
        path: toplevel_path.to_path_buf(),
        source: e,
    })?;

    let head_out = match command::run_checked("git", ["rev-parse", "HEAD"], Some(&canonical_root)) {
        Ok(out) => out,
        Err(CommandError::Spawn { source, .. }) => return Err(CliError::GitUnavailable(source)),
        Err(CommandError::NonZeroExit { stderr, .. }) => {
            return Err(CliError::GitHeadFailed {
                path: canonical_root,
                details: stderr.trim().to_string(),
            });
        }
    };

    let head = head_out.stdout.trim().to_string();

    Ok(RepoInfo {
        schema_version: 1,
        repository_root: canonical_root,
        head,
    })
}

pub fn run<I, T>(args: I) -> Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_with_writer(args, &mut std::io::stdout())
}

pub fn run_with_writer<I, T, W>(args: I, writer: &mut W) -> Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    W: Write,
{
    let argv: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let cli = match Cli::try_parse_from(&argv) {
        Ok(cli) => cli,
        // `--help` and `--version` are successful requests: print to stdout
        // and exit 0, so callers that probe a subcommand's flags (the
        // standing CI template qualification) see a clean status.
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            write!(writer, "{}", err.render()).map_err(|source| CliError::Io {
                path: PathBuf::from("stdout"),
                source,
            })?;
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    if std::env::var_os("CARRICK_HOST_LEASE_SOCKET").is_none() {
        let mode = match &cli.command {
            Commands::StressCapture(_) if cfg!(target_os = "macos") => {
                Some((crate::host_lease::HostLeaseMode::Carrick, true))
            }
            Commands::CheckDisk(_) => Some((crate::host_lease::HostLeaseMode::Gate, false)),
            // Host-only compilation takes carrick; signed runs take carrick
            // for their build and gate only for guest execution, through the
            // signed-phase driver (#2013); guest-booting host profiles, gate.
            Commands::Accept(args) => crate::accept::validate_request_for_host(
                args,
                std::env::consts::OS,
                std::env::consts::ARCH,
            )
            .ok()
            .and_then(|phase| crate::accept::cli_lease(args.profile, phase))
            .map(|mode| (mode, true)),
            Commands::Fixtures(args) => match &args.action {
                crate::fixtures::FixturesAction::Restore { .. }
                | crate::fixtures::FixturesAction::Prepare { .. } => {
                    Some((crate::host_lease::HostLeaseMode::Gate, false))
                }
                _ => None,
            },
            #[cfg(feature = "impact")]
            Commands::Impact(args) => match &args.action {
                crate::impact::Action::Carrick { .. } => {
                    Some((crate::host_lease::HostLeaseMode::Carrick, true))
                }
                crate::impact::Action::Docker { .. } => {
                    Some((crate::host_lease::HostLeaseMode::Docker, true))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some((mode, check_load)) = mode {
            let mut command = vec![
                std::env::current_exe()
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("current executable"),
                        source,
                    })?
                    .into_os_string(),
            ];
            command.extend(argv.into_iter().skip(1));
            let code = match crate::host_lease::run_command(mode, check_load, &command) {
                Ok(code) => code,
                Err(error) => {
                    if let Commands::Accept(args) = &cli.command {
                        crate::accept::publish_refusal(cli.root.as_deref(), args, &error)?;
                    }
                    return Err(error.into());
                }
            };
            std::process::exit(code);
        }
    }
    match cli.command {
        Commands::StressCaptureChild(args) => {
            crate::stress_capture::run_child(args)?;
            Ok(())
        }
        Commands::StressCapture(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::stress_capture::run(&root, args)?;
            Ok(())
        }
        Commands::CiReclaimTarget(args) => {
            crate::ci_reclaim::run(&args).map_err(|source| CliError::Io {
                path: PathBuf::from("target"),
                source,
            })?;
            Ok(())
        }
        Commands::CheckDisk(args) => {
            crate::host_lease::check_disk(&cli.root.unwrap_or_else(|| PathBuf::from(".")), args)?;
            Ok(())
        }
        Commands::LintSource => run_lint_source(cli.root, writer),
        Commands::WorkflowPatches => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            check_workflow_patches(&info.repository_root)
        }
        Commands::Workorder(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::workorder::run(&root, args, writer)?;
            Ok(())
        }
        Commands::Board(args) => {
            crate::board::run(args, writer)?;
            Ok(())
        }
        Commands::Claims(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::claims::run(&root, args, writer)?;
            Ok(())
        }
        Commands::LoomRun(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::loom_run::run(&root, args).map_err(|e| CliError::LoomRun {
                code: e
                    .downcast_ref::<crate::loom_run::FailureStatus>()
                    .and_then(|s| s.0.code())
                    .unwrap_or(1),
                message: e.to_string(),
            })
        }
        Commands::TestTouched(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::test_touched::run(&root, args).map_err(|e| CliError::TestShards(e.to_string()))
        }
        Commands::TestList(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::test_list::run(&root, args).map_err(|e| CliError::TestShards(e.to_string()))
        }
        Commands::TestBatch(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::test_batch::run(&root, args).map_err(|e| CliError::TestShards(e.to_string()))
        }
        Commands::TestIsolated(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::test_isolated::run(&root, args).map_err(CliError::TestShards)
        }
        Commands::CheckTestShards => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            let report = crate::test_shards::check(&root)
                .map_err(|e| CliError::TestShards(e.to_string()))?;
            writeln!(writer, "{report}").map_err(|source| CliError::Io {
                path: PathBuf::from("stdout"),
                source,
            })
        }
        Commands::AsmDiff(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::asm_diff::run(&info.repository_root, args, writer)?;
            Ok(())
        }
        Commands::RetireProcesses(args) => Ok(crate::process_helper::retire(args)?),
        Commands::CiScaler(args) => {
            crate::ci_scaler::run(args)?;
            Ok(())
        }
        Commands::SignedGate(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::signed_gate::run(&root, args)?;
            Ok(())
        }
        Commands::Scoreboard(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::scoreboard::run(&root, args, &mut std::io::stdout())?;
            Ok(())
        }
        Commands::SoftA64Suites(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::soft_a64_suites::run(&root, args, writer)?;
            Ok(())
        }
        #[cfg(feature = "smoke-signed")]
        Commands::SmokeSigned(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            let receipt = crate::smoke_signed::run(&root, args)?;
            if !receipt.passed {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::CiReceipt(args) => {
            crate::ci_receipt::run(args)?;
            Ok(())
        }
        Commands::CiStarvedJobs(args) => {
            crate::ci_changes::starved_jobs(args, writer)?;
            Ok(())
        }
        Commands::CiOwnerApproval(args) => {
            crate::ci_changes::owner_approval(args, writer)?;
            Ok(())
        }
        Commands::CiChanges(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::ci_changes::run(&root, args, writer)?;
            Ok(())
        }
        Commands::TargetPrune(args) => {
            crate::target_prune::run_helper(args, writer)?;
            Ok(())
        }
        Commands::WorktreeRun(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::worktree_admission::run(&info.repository_root, args)?;
            Ok(())
        }
        Commands::WorktreeGc(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::worktree_gc::run(&info.repository_root, args, writer)?;
            Ok(())
        }
        #[cfg(feature = "impact")]
        Commands::Impact(args) => crate::impact::run(cli.root.as_deref(), args.action)
            .map_err(|e| CliError::Impact(e.to_string())),
        Commands::CompilerCacheStart => {
            crate::compiler_cache::start().map_err(|e| CliError::CompilerCache(e.to_string()))
        }
        Commands::Info => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            let json = serde_json::to_string_pretty(&info)?;
            writeln!(writer, "{json}").map_err(|e| CliError::Io {
                path: PathBuf::from("stdout"),
                source: e,
            })?;
            Ok(())
        }
        Commands::LedgerMerge {
            path,
            base,
            ours,
            theirs,
            output,
        } => {
            let base_str = std::fs::read_to_string(&base).map_err(|e| CliError::Io {
                path: base.clone(),
                source: e,
            })?;
            let ours_str = std::fs::read_to_string(&ours).map_err(|e| CliError::Io {
                path: ours.clone(),
                source: e,
            })?;
            let theirs_str = std::fs::read_to_string(&theirs).map_err(|e| CliError::Io {
                path: theirs.clone(),
                source: e,
            })?;

            let path_str = path.to_string_lossy();
            let merged =
                crate::ledger_merge::merge_ledger(&path_str, &base_str, &ours_str, &theirs_str)?;

            let parent_dir = output.parent().unwrap_or_else(|| Path::new("."));
            let file_name = output
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_else(|| "output".to_string());
            let temp_path = parent_dir.join(format!(".{file_name}.tmp-{}", std::process::id()));

            let write_res = (|| -> Result<(), std::io::Error> {
                let mut f = std::fs::File::create(&temp_path)?;
                f.write_all(merged.to_json().as_bytes())?;
                f.sync_all()?;
                std::fs::rename(&temp_path, &output)?;
                Ok(())
            })();

            if let Err(e) = write_res {
                let _ = std::fs::remove_file(&temp_path);
                return Err(CliError::Io {
                    path: output.clone(),
                    source: e,
                });
            }

            writeln!(writer, "{}", merged.summary()).map_err(|e| CliError::Io {
                path: PathBuf::from("stdout"),
                source: e,
            })?;
            Ok(())
        }
        Commands::Provision(args) => {
            crate::provision::run(cli.root.as_deref(), args.action, writer)?;
            Ok(())
        }
        Commands::Fixtures(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::fixtures::run(&info.repository_root, args.action, writer)?;
            Ok(())
        }
        Commands::ProbeCoverage(args) => {
            probe_coverage::run_probe_coverage(cli.root.as_deref(), args.base.as_deref())?;
            writeln!(writer, "probe-coverage: ok").map_err(|e| CliError::Io {
                path: PathBuf::from("stdout"),
                source: e,
            })?;
            Ok(())
        }
        Commands::ProbeEmitters(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::probe_emitters::run(&info.repository_root, args, writer)?;
            Ok(())
        }
        Commands::HostLease(args) => {
            let exit_code =
                crate::host_lease::run_command(args.mode, args.check_load, &args.command)?;
            std::process::exit(exit_code);
        }
        Commands::LeaseSupervisor(args) => {
            let code = crate::lease_supervisor::run(args)?;
            std::process::exit(code);
        }
        Commands::SignedPhases(args) => {
            let code = crate::signed_phase::run_cli(args)?;
            std::process::exit(code);
        }
        #[cfg(target_os = "macos")]
        Commands::LeaseGuardian(args) => {
            let code = crate::lease_supervisor::run_guardian(args)?;
            std::process::exit(code);
        }
        Commands::Accept(args) => {
            crate::accept::run(cli.root.as_deref(), args)?;
            Ok(())
        }
        Commands::RemoteAccept(args) => {
            let exit_code = crate::remote_accept::run(cli.root.as_deref(), args)?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
            Ok(())
        }
        Commands::AuthorityCensus => {
            let root = match cli.root.as_deref() {
                Some(path) => path.canonicalize().map_err(|source| CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })?,
                None => resolve_repo_info(None)?.repository_root,
            };
            let verdict = match crate::authority_source::SourceCensus::load(&root) {
                Ok(source) => source.verdict(&root)?,
                Err(error) => {
                    serde_json::json!({"schema": 1, "rejections": [error.to_string()], "files": {}})
                }
            };
            writeln!(writer, "{}", serde_json::to_string(&verdict)?).map_err(|source| {
                CliError::Io {
                    path: PathBuf::from("stdout"),
                    source,
                }
            })?;
            Ok(())
        }
        Commands::AuthorityDebt(args) => {
            let root = resolve_repo_info(cli.root.as_deref())?.repository_root;
            crate::authority_debt::run(&root, &args)?;
            Ok(())
        }
        Commands::RetiredTests(args) => {
            let root = resolve_repo_info(cli.root.as_deref())?.repository_root;
            crate::retired_gate::run(&root, &args)?;
            Ok(())
        }
        Commands::TestLanes(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::test_lanes::run(&info.repository_root, args, writer)?;
            Ok(())
        }
        Commands::GuestCopyDebt { list, base } => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            if list {
                crate::guest_copy_debt::list(&info.repository_root, writer)
            } else {
                crate::guest_copy_debt::check(&info.repository_root, base.as_deref())
            }
            .map_err(CliError::Impact)
        }
        Commands::CopyoutDebt { list, base } => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            if list {
                for (path, count) in crate::copyout_debt::discover(&info.repository_root)
                    .map_err(CliError::Impact)?
                {
                    writeln!(writer, "{count}\t{path}").map_err(|source| CliError::Io {
                        path: PathBuf::from("stdout"),
                        source,
                    })?;
                }
                Ok(())
            } else {
                crate::copyout_debt::check(&info.repository_root, base.as_deref())
                    .map_err(CliError::Impact)
            }
        }
        Commands::NeutralDebt { list, base } => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            if list {
                for line in
                    crate::neutral_debt::list(&info.repository_root).map_err(CliError::Impact)?
                {
                    writeln!(writer, "{line}").map_err(|source| CliError::Io {
                        path: PathBuf::from("stdout"),
                        source,
                    })?;
                }
                Ok(())
            } else {
                crate::neutral_debt::check(&info.repository_root, base.as_deref())
                    .map_err(CliError::Impact)
            }
        }
        Commands::ExecutorCensus(args) => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            crate::executor_census::run(&info.repository_root, &args, writer)
                .map_err(CliError::Impact)
        }
        Commands::TerminalCustody { list, base } => {
            let info = resolve_repo_info(cli.root.as_deref())?;
            if list {
                for site in crate::terminal_custody::discover(&info.repository_root)
                    .map_err(CliError::Impact)?
                {
                    writeln!(writer, "{site}").map_err(|source| CliError::Io {
                        path: PathBuf::from("stdout"),
                        source,
                    })?;
                }
                Ok(())
            } else {
                crate::terminal_custody::check(&info.repository_root, base.as_deref())
                    .map_err(CliError::Impact)
            }
        }
        Commands::PackageGuestImage(args) => {
            crate::guest_image::run_package_guest_image(&args)?;
            Ok(())
        }
        Commands::CommitTrailers(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::commit_trailers::run(&root, args, writer)?;
            Ok(())
        }
        Commands::TrustedSteps(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::trusted_steps::run(&root, &args, writer)?;
            Ok(())
        }
        Commands::ClaimTable(args) => {
            let root = cli.root.unwrap_or_else(|| PathBuf::from("."));
            crate::claim_table::run(&root, args, writer)?;
            Ok(())
        }
        Commands::WitnessHunks(args) => {
            let root = crate::witness_hunks::resolve_repo_root(cli.root.as_deref())?;
            crate::witness_hunks::run(&root, &args, writer)?;
            Ok(())
        }
    }
}

/// The ref whose merge base with `HEAD` is the local range base, as CI's
/// PR base is the merge base of the PR with `main`.
pub const LINT_BASE_REF: &str = "origin/main";
/// Deliberate opt-out for a run with no git context: the range checks run
/// without a base, print SKIPPED, and the opt-out is the only way to pass so.
pub const LINT_NO_BASE_ENV: &str = "CARRICK_LINT_NO_BASE";
const AUTHORITY_BASE_ENV: &str = "CARRICK_AUTHORITY_BASE";
const PROBE_COVERAGE_BASE_ENV: &str = "CARRICK_PROBE_COVERAGE_BASE";

/// Which environment variable names a range check's change base.
#[derive(Clone, Copy)]
enum RangeBase {
    None,
    Authority,
    ProbeCoverage,
}

impl RangeBase {
    fn env(self) -> Option<&'static str> {
        match self {
            RangeBase::None => None,
            RangeBase::Authority => Some(AUTHORITY_BASE_ENV),
            RangeBase::ProbeCoverage => Some(PROBE_COVERAGE_BASE_ENV),
        }
    }
}

fn env_is_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.trim().is_empty())
}

/// The base a local run compares against: the merge base with
/// [`LINT_BASE_REF`], or its first parent when `HEAD` is that merge base (a
/// run on main itself compares the tip commit, as CI's push base does).
/// Returns the base and the derivation that produced it.
fn derive_lint_base(root: Option<&Path>) -> Result<(String, String), String> {
    let root = resolve_repo_info(root)
        .map_err(|error| error.to_string())?
        .repository_root;
    let rev = |args: &[&str]| {
        command::run_checked("git", args, Some(&root))
            .map(|out| out.stdout.trim().to_string())
            .map_err(|error| format!("git {}: {error}", args.join(" ")))
    };
    let head = rev(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    let base = rev(&["merge-base", LINT_BASE_REF, "HEAD"])?;
    if base != head {
        return Ok((base, format!("git merge-base {LINT_BASE_REF} HEAD")));
    }
    rev(&["rev-parse", "--verify", "HEAD^1^{commit}"]).map(|parent| {
        (
            parent,
            format!("HEAD^1: HEAD is the merge base with {LINT_BASE_REF}"),
        )
    })
}

fn run_lint_source<W: Write>(root: Option<PathBuf>, writer: &mut W) -> Result<(), CliError> {
    let checks: [(&[&str], RangeBase); 11] = [
        (&["workflow-patches"], RangeBase::None),
        (&["terminal-custody"], RangeBase::Authority),
        (&["neutral-debt"], RangeBase::Authority),
        (&["executor-census", "--check"], RangeBase::Authority),
        (&["copyout-debt"], RangeBase::Authority),
        (&["guest-copy-debt"], RangeBase::Authority),
        (&["test-lanes", "check"], RangeBase::None),
        (&["probe-coverage"], RangeBase::ProbeCoverage),
        (&["probe-emitters", "check"], RangeBase::None),
        (&["authority-debt", "--source-only"], RangeBase::Authority),
        (&["retired-tests"], RangeBase::Authority),
    ];
    let io = |source| CliError::Io {
        path: PathBuf::from("stdout"),
        source,
    };
    // A range check with no base passes vacuously, so a local run would pass
    // where CI fails (#3770). Derive the base CI would use, or fail closed.
    let unset: Vec<&str> = [AUTHORITY_BASE_ENV, PROBE_COVERAGE_BASE_ENV]
        .into_iter()
        .filter(|name| !env_is_set(name))
        .collect();
    let opted_out = std::env::var(LINT_NO_BASE_ENV).is_ok_and(|value| value == "1");
    let derived = if unset.is_empty() {
        None
    } else if opted_out {
        let message = format!(
            "lint-source: SKIPPED: {} unset and {LINT_NO_BASE_ENV}=1; range checks run without a base and their delta ratchets did NOT run",
            unset.join(", ")
        );
        eprintln!("{message}");
        writeln!(writer, "{message}").map_err(io)?;
        None
    } else {
        let (base, source) = derive_lint_base(root.as_deref()).map_err(|reason| {
            CliError::LintSourceBase(format!(
                "{} unset and no base could be derived from `git merge-base {LINT_BASE_REF} HEAD` ({reason}); fetch {LINT_BASE_REF}, set {} to the change-range base, or set {LINT_NO_BASE_ENV}=1 to skip the range checks deliberately",
                unset.join(", "),
                unset.join(" and "),
            ))
        })?;
        writeln!(
            writer,
            "lint-source: {} unset; derived range base {base} ({source})",
            unset.join(", ")
        )
        .map_err(io)?;
        Some(base)
    };
    let mut failed = 0;
    for (args, range) in checks {
        let mut argv = vec![OsString::from("carrick-xtask")];
        if let Some(root) = &root {
            argv.extend([OsString::from("--root"), root.as_os_str().to_owned()]);
        }
        argv.extend(args.iter().map(OsString::from));
        if let (Some(base), Some(name)) = (&derived, range.env())
            && unset.contains(&name)
        {
            argv.extend([OsString::from("--base"), OsString::from(base)]);
        }
        // Reuse the standalone parser and dispatch in-process, so defaults and
        // environment-base validation have exactly one implementation.
        let verdict = match run_with_writer(argv, writer) {
            Ok(()) => "ok",
            Err(error) => {
                failed += 1;
                writeln!(writer, "{error}").map_err(io)?;
                "FAIL"
            }
        };
        writeln!(writer, "lint-source: {}: {verdict}", args.join(" ")).map_err(io)?;
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(CliError::LintSource(failed))
    }
}

// Check every retained patch, including unchanged ones: main must never carry
// an unapplied workflow half. No diff base or CI environment is required.
fn check_workflow_patches(root: &Path) -> Result<(), CliError> {
    let directory = root.join("docs/ci/patches");
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(CliError::Io {
                path: directory,
                source,
            });
        }
    };
    let mut patches = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: directory.clone(),
            source,
        })?;
        if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "patch")
        {
            patches.push(entry.path());
        }
    }
    patches.sort();
    let mut failures = Vec::new();
    for patch in patches {
        let relative = patch
            .strip_prefix(root)
            .map_err(|error| CliError::WorkflowPatches(error.to_string()))?;
        // A filtered reverse check also succeeds when Git selects no files.
        // Require workflow content, then reverse-check the entire patch below.
        // Filtering the reverse check could silently omit a rename's old path.
        match command::run_checked(
            "git",
            [
                std::ffi::OsStr::new("apply"),
                std::ffi::OsStr::new("--numstat"),
                std::ffi::OsStr::new("-z"),
                std::ffi::OsStr::new("--include=.github/**"),
                relative.as_os_str(),
            ],
            Some(root),
        ) {
            Ok(output) if output.stdout.is_empty() => {
                failures.push(format!(
                    "{}: patch touches no workflow files; it doesnt belong in docs/ci/patches",
                    relative.display()
                ));
                continue;
            }
            Ok(_) => {}
            Err(error) => {
                failures.push(format!(
                    "cannot inspect workflow patch: {}\n{error}",
                    relative.display()
                ));
                continue;
            }
        }
        if let Err(error) = command::run_checked(
            "git",
            [
                std::ffi::OsStr::new("apply"),
                std::ffi::OsStr::new("--check"),
                std::ffi::OsStr::new("-R"),
                relative.as_os_str(),
            ],
            Some(root),
        ) {
            failures.push(format!("workflow patch not applied: {}; the director applies it on this branch before landing\n{error}", relative.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(CliError::WorkflowPatches(failures.join("\n")))
    }
}
