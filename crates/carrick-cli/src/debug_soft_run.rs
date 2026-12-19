//! `carrick debug soft-run`: one AArch64 Linux process on the soft AArch64
//! CPU (#1236), from a rootfs directory, through the production EL1 image and
//! the production kernel dispatcher, its root run by the shared
//! `CarrierExecutor` pool (`carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root`,
//! #3631 L2b-2), as KVM x86 and soft x86 run theirs. Diagnostics only: it
//! is the soft-a64 provider of `carrick debug discover` (#1906), so a parity
//! row's first single-process command reaches ARM semantics on a Linux host.
//!
//! The command is looked up the way `execve` and a shell's `PATH` search do,
//! inside the rootfs (`carrick_softcpu_aarch64_host::rootfs_command`, shared
//! with the soft-CPU row witnesses). The guest's stdout and stderr are this
//! command's; the exit status is the guest's, or 128 plus the signal that
//! killed it. A command the lookup cannot run exits as a shell's would: 127
//! when it is not found, 126 when it is found but cannot be executed (no
//! execute bit, not an ELF or a script), 125 when the lookup can't run it.
//! With `CARRICK_EL1_CENSUS=<directory>` the run publishes the same terminal
//! census a hardware carrier does, cut from the EL1 image's counters.
//!
//! The soft CPU executes translated blocks natively, so a run needs a Linux
//! arm64 host; anywhere else the runner refuses it (`UnsupportedHost`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use carrick_softcpu_aarch64_host::rootfs_command::{env_path, resolve_command};

/// The exit status of a run the carrier could not finish (as `carrick run`).
const CARRIER_ERROR_STATUS: i32 = 125;

/// What `carrick debug soft-run` was asked to run.
pub(crate) struct SoftRunOptions<'a> {
    pub(crate) rootfs: &'a Path,
    /// A writable host upper layered over `rootfs`; `None` keeps it in
    /// memory.
    pub(crate) upper: Option<&'a Path>,
    /// The production EL1 ELF; default `CARRICK_A64_ELF`.
    pub(crate) el1_elf: Option<&'a Path>,
    /// Initial guest working directory inside the rootfs (absolute path).
    pub(crate) workdir: Option<&'a str>,
    /// `KEY=VALUE` guest environment entries.
    pub(crate) env: &'a [String],
    pub(crate) max_syscalls: usize,
    /// Write the run's summary here as JSON.
    pub(crate) summary_out: Option<&'a Path>,
    /// Write a stall report here if the run is still going after 10 s.
    pub(crate) stall_report: Option<&'a Path>,
    pub(crate) argv: &'a [String],
}

/// The run's summary line and `--summary-out` record.
#[derive(Debug, serde::Serialize)]
struct SoftRunSummary {
    executable: String,
    argv: Vec<String>,
    /// The guest's exit status; absent when the carrier failed.
    exit_code: Option<i32>,
    /// The signal of a terminating synchronous fault.
    signal: Option<i32>,
    fault_addr: Option<String>,
    fault_pc: Option<String>,
    carrier_error: Option<String>,
    syscalls_dispatched: u64,
    ring_completed: u64,
    kernel_dispatched: u64,
    runner_refused: u64,
    /// `(aarch64 nr, name, count)` answered with a counted ENOSYS.
    counted_enosys: Vec<(u64, String, u64)>,
    /// Nonzero `(aarch64 nr, count)` forwarded by EL1 to the host (`None` when
    /// EL1 counters are unavailable, `Some` array whenever counters were read).
    forwarded_syscalls: Option<Vec<(u64, u64)>>,
    census_published: bool,
    /// Guest entries the shared executor pool's lanes made: nonzero when
    /// the root ran in the pool.
    executor_entries: u64,
    /// Zone-wait `Custody` resumes that ran through the shared IPC resume path.
    ipc_custody_resumes: u64,
    /// `IPC_HANDBACK_NR` traps settled through the shared `drive_ipc_route` path.
    ipc_handbacks: u64,
    /// Exec services the carrier finished before settling their thread into
    /// a zone wait, and the first such wait's park and resume (#4225).
    exec_zone_parks: u64,
    exec_zone_resume: Option<String>,
    /// The first loaded stop after an exec service (#4225 exec-0).
    exec_first_stop: Option<String>,
    /// EL1's recorded `execve` frames: `(source, elr, x0)`, where source is
    /// `SyscallFrameSource` (1 fresh trap, 4 scheduler saved return, ...).
    exec_syscall_frames: Option<Vec<(u64, u64, u64)>>,
    /// The zone's #4225 exec-0 handback counters.
    zone_handback_counts: Option<ZoneHandbackCounts>,
    /// The first native exec the carrier refused, by where.
    exec_refusal: Option<String>,
    /// The EL1 adapter's ring pipe/eventfd/epoll wait census
    /// (`Counters::ipc_waits` by `IpcWait` name) and its host leaves
    /// (`Counters::ipc_leaves` summed); `None` when EL1 counters are
    /// unavailable (#4118).
    ipc_ring_waits: Option<IpcRingWaits>,
    /// The authenticated terminal source, when the idle root-exit route settled.
    terminal_owner: Option<&'static str>,
    /// The root vCPU's soft-CPU work across the whole run; absent when the
    /// carrier failed.
    soft_cpu: Option<SoftCpuWork>,
}

/// Each ring IPC wait cause the EL1 adapter counted, and the calls it left
/// for the host (#4118).
#[derive(Debug, serde::Serialize)]
struct IpcRingWaits {
    parked: u64,
    woke_in_ring: u64,
    woke_deferred: u64,
    leaves: u64,
}

impl IpcRingWaits {
    fn from_counters(counters: &carrick_el1_abi::Counters) -> Self {
        use carrick_el1_abi::IpcWait;
        use std::sync::atomic::Ordering;
        let wait = |cause: IpcWait| counters.ipc_waits[cause as usize].load(Ordering::Relaxed);
        Self {
            parked: wait(IpcWait::Parked),
            woke_in_ring: wait(IpcWait::WokeInRing),
            woke_deferred: wait(IpcWait::WokeDeferred),
            leaves: counters
                .ipc_leaves
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .sum(),
        }
    }
}

/// The soft CPU's own cost counters for the root vCPU
/// (`carrick_softcpu_aarch64::dispatch::RunWork`), so a cost contract can
/// count translation work instead of timing it (#3787).
#[derive(Debug, serde::Serialize)]
struct SoftCpuWork {
    retired_instructions: u64,
    dispatches: u64,
    executed_blocks: u64,
    decoded_blocks: u64,
    emitted_blocks: u64,
    stage1_walks: u64,
    memory_exits: u64,
    code_flushes: u64,
    tlb_invalidations: u64,
    quantum_exits: u64,
    table_hits: u64,
    table_misses: u64,
    links_written: u64,
    link_drops: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    memory_exit_breakdown: Vec<(&'static str, String, u64)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    top_memory_exits: Vec<String>,
}

impl SoftCpuWork {
    fn from_vcpu(
        work: carrick_softcpu_aarch64::dispatch::RunWork,
        census: Option<&carrick_softcpu_aarch64::dispatch::MemoryExitCensus>,
    ) -> Self {
        let carrick_softcpu_aarch64::dispatch::RunWork {
            retired_instructions,
            dispatches,
            executed_blocks,
            decoded_blocks,
            emitted_blocks,
            stage1_walks,
            memory_exits,
            code_flushes,
            tlb_invalidations,
            quantum_exits,
            chain,
        } = work;
        use carrick_softcpu_aarch64::slow_path::SlowPathClass;
        let memory_exit_breakdown = census
            .map(|c| {
                c.by_class()
                    .into_iter()
                    .map(|(privilege, cause, count)| {
                        (
                            privilege.name(),
                            SlowPathClass::name(cause).to_owned(),
                            count,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let top_memory_exits = census
            .map(|c| {
                c.top_sites(12)
                    .into_iter()
                    .map(|site| {
                        format!(
                            "{} pc={:#x} word={:#010x} {} x{}",
                            site.privilege.name(),
                            site.pc,
                            site.encoding,
                            SlowPathClass::name(site.class),
                            site.count
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            retired_instructions,
            dispatches,
            executed_blocks,
            decoded_blocks,
            emitted_blocks,
            stage1_walks,
            memory_exits,
            code_flushes,
            tlb_invalidations,
            quantum_exits,
            table_hits: chain.table_hits(),
            table_misses: chain.table_misses(),
            links_written: chain.links_written(),
            link_drops: chain.link_drops(),
            memory_exit_breakdown,
            top_memory_exits,
        }
    }
}

/// Run `carrick debug soft-run` and exit with the guest's status.
pub(crate) fn run(options: &SoftRunOptions<'_>) -> Result<()> {
    let status = run_to_status(options)?;
    use std::io::Write as _;
    std::io::stdout().flush()?;
    std::process::exit(status);
}

fn run_to_status(options: &SoftRunOptions<'_>) -> Result<i32> {
    ensure!(
        options.rootfs.is_dir(),
        "--rootfs {} is not a directory",
        options.rootfs.display()
    );
    for entry in options.env {
        ensure!(entry.contains('='), "--env {entry:?} is not KEY=VALUE");
    }
    if let Some(workdir) = options.workdir {
        ensure!(
            workdir.starts_with('/'),
            "--workdir {workdir:?} must be an absolute guest path"
        );
    }
    let el1_path = match options.el1_elf {
        Some(path) => path.to_path_buf(),
        None => std::env::var_os("CARRICK_A64_ELF").map(PathBuf::from).context(
            "soft-run needs the production EL1 ELF: --el1-elf <path> or CARRICK_A64_ELF \
             (the carrick-el1-image build's el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1)",
        )?,
    };
    let el1_elf =
        std::fs::read(&el1_path).with_context(|| format!("read {}", el1_path.display()))?;
    ensure!(
        el1_elf.starts_with(b"\x7fELF"),
        "{} is not an ELF (soft-run loads the linked EL1 ELF, not the flat image)",
        el1_path.display()
    );
    let command = match resolve_command(options.rootfs, options.argv, env_path(options.env)) {
        Ok(command) => command,
        Err(error) => {
            // As a shell reports it: 127 not found, 126 not executable.
            eprintln!("carrick: soft-run: {error}");
            return Ok(error.exit_status());
        }
    };
    let elf_bytes = std::fs::read(command.host_executable(options.rootfs))
        .with_context(|| format!("read {}", command.executable))?;
    let config = build_soft_run_config(
        &elf_bytes,
        &command.executable,
        &command.argv,
        options.rootfs,
        options.upper,
        options.workdir,
        &el1_elf,
        options.env,
        options.max_syscalls,
    );
    let mut summary = SoftRunSummary {
        executable: command.executable.clone(),
        argv: command.argv.clone(),
        exit_code: None,
        signal: None,
        fault_addr: None,
        fault_pc: None,
        carrier_error: None,
        syscalls_dispatched: 0,
        ring_completed: 0,
        kernel_dispatched: 0,
        runner_refused: 0,
        counted_enosys: Vec::new(),
        forwarded_syscalls: None,
        census_published: false,
        executor_entries: 0,
        ipc_custody_resumes: 0,
        ipc_handbacks: 0,
        exec_zone_parks: 0,
        exec_zone_resume: None,
        exec_first_stop: None,
        exec_syscall_frames: None,
        zone_handback_counts: None,
        exec_refusal: None,
        ipc_ring_waits: None,
        terminal_owner: None,
        soft_cpu: None,
    };
    let status = match run_root(&config, options.stall_report) {
        Ok((run, metrics)) => {
            use std::io::Write as _;
            std::io::stdout().write_all(&run.stdout)?;
            std::io::stdout().flush()?;
            std::io::stderr().write_all(&run.stderr)?;
            summary.syscalls_dispatched = run.syscalls_dispatched;
            summary.ring_completed = run.reply_census.ring_completed;
            summary.kernel_dispatched = run.reply_census.kernel_dispatched;
            summary.runner_refused = run.reply_census.runner_refused;
            summary.counted_enosys = run
                .counted_enosys
                .iter()
                .map(|&(nr, name, count)| (nr, name.to_owned(), count))
                .collect();
            summary.forwarded_syscalls = el1_counters(&run.engine).map(|counters| {
                counters
                    .forwarded
                    .iter()
                    .enumerate()
                    .filter_map(|(nr, slot)| {
                        let count = slot.load(std::sync::atomic::Ordering::Relaxed);
                        (count > 0).then_some((nr as u64, count))
                    })
                    .collect()
            });
            summary.ipc_ring_waits = el1_counters(&run.engine).map(IpcRingWaits::from_counters);
            summary.census_published = publish_census(&run.engine)?;
            summary.executor_entries = metrics.executor_entries;
            summary.ipc_custody_resumes = metrics.ipc_custody_resumes;
            summary.ipc_handbacks = metrics.ipc_handbacks;
            summary.exec_zone_parks = metrics.exec_zone_parks;
            summary.exec_zone_resume = metrics.exec_zone_resume.map(|resume| format!("{resume:?}"));
            summary.exec_first_stop = metrics.exec_first_stop.map(|stop| format!("{stop:?}"));
            summary.exec_syscall_frames = el1_counters(&run.engine).map(exec_syscall_frames);
            summary.zone_handback_counts = zone_handback_counts(&run.engine);
            summary.exec_refusal = run.engine.vm().exec_refusal();
            summary.terminal_owner = run.terminal_owner.map(|owner| owner.name());
            summary.soft_cpu = Some(SoftCpuWork::from_vcpu(
                run.engine.vcpu().run_work(),
                run.engine.vcpu().memory_exit_census(),
            ));
            match run.terminating_fault {
                Some(fault) => {
                    summary.signal = Some(fault.signum);
                    summary.fault_addr = Some(format!("{:#x}", fault.fault_addr));
                    summary.fault_pc = Some(format!("{:#x}", fault.elr));
                    128 + fault.signum
                }
                None => {
                    summary.exit_code = Some(run.exit_code);
                    run.exit_code & 0xff
                }
            }
        }
        Err(error) => {
            summary.carrier_error = Some(error);
            CARRIER_ERROR_STATUS
        }
    };
    eprintln!("{}", summary_line(&summary));
    if let Some(path) = options.summary_out {
        std::fs::write(path, serde_json::to_vec_pretty(&summary)?)
            .with_context(|| format!("write {}", path.display()))?;
    }
    Ok(status)
}

/// Run the root through the shared executor pool: the production soft A64
/// path on a Linux arm64 host.
#[cfg(target_arch = "aarch64")]
fn run_root(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
    stall_report: Option<&Path>,
) -> Result<
    (
        carrick_softcpu_aarch64_host::SoftProcessRun<carrick_softcpu_aarch64_host::HostBlockRunner>,
        carrick_runtime::vcpu_loop::executor::carrier::CarrierRunMetrics,
    ),
    String,
> {
    carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(config, stall_report)
}

/// Anywhere else the soft CPU's block runner refuses the host.
#[cfg(not(target_arch = "aarch64"))]
fn run_root(
    _config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
    _stall_report: Option<&Path>,
) -> Result<
    (
        carrick_softcpu_aarch64_host::SoftProcessRun<carrick_softcpu_aarch64_host::HostBlockRunner>,
        carrick_runtime::vcpu_loop::executor::carrier::CarrierRunMetrics,
    ),
    String,
> {
    Err(match carrick_softcpu_aarch64_host::HostBlockRunner::new() {
        Err(error) => format!("HostBlockRunner::new failed: {error:?}"),
        Ok(_) => "the soft A64 executor pool runs only on a Linux arm64 host".to_owned(),
    })
}

/// Publish the terminal census when `CARRICK_EL1_CENSUS` asks for one.
fn publish_census(
    engine: &carrick_softcpu_aarch64_host::SoftAarch64Engine<
        carrick_softcpu_aarch64_host::HostBlockRunner,
    >,
) -> Result<bool> {
    carrick_runtime::el1_census::init_from_env();
    if !carrick_runtime::el1_census::enabled() {
        return Ok(false);
    }
    let counters =
        el1_counters(engine).context("the soft engine has no EL1 counters to publish")?;
    let scope = std::env::var("CARRICK_RUN_ID")
        .ok()
        .and_then(|id| carrick_kernel::kernel::CarrierScopeId::new(id).ok());
    carrick_runtime::el1_census::publish_counters_terminal(
        scope.as_ref(),
        counters,
        carrick_spec::syscall_census::CensusIsa::Aarch64,
        // The soft carrier lends no host fork stock (#3012).
        None,
    )
    .context("publish the soft run's terminal census")?;
    Ok(true)
}

/// The EL1 image's live counters in the engine's EL1 region, the record a
/// carrier's terminal census is cut from. `None` when nothing is mapped there.
/// EL1's recorded `execve` frames (#4225 exec-0): `(source, elr, x0)`.
fn exec_syscall_frames(counters: &carrick_el1_abi::Counters) -> Vec<(u64, u64, u64)> {
    use std::sync::atomic::Ordering;
    let execve = carrick_syscall_abi::nr::EXECVE.raw();
    counters
        .syscall_frames
        .iter()
        .filter(|row| {
            row[0].load(Ordering::Acquire) == 1 && row[2].load(Ordering::Relaxed) == execve
        })
        .map(|row| {
            (
                row[1].load(Ordering::Relaxed),
                row[3].load(Ordering::Relaxed),
                row[9].load(Ordering::Relaxed),
            )
        })
        .collect()
}

fn el1_counters(
    engine: &carrick_softcpu_aarch64_host::SoftAarch64Engine<
        carrick_softcpu_aarch64_host::HostBlockRunner,
    >,
) -> Option<&carrick_el1_abi::Counters> {
    use carrick_el1_abi::{Counters, EL1_COUNTERS_BASE};
    let ptr = carrick_hal::GuestVmBackend::host_ptr(
        engine.backend(),
        EL1_COUNTERS_BASE,
        size_of::<Counters>(),
    )?;
    if ptr.align_offset(align_of::<Counters>()) != 0 {
        return None;
    }
    // SAFETY: the engine's stage 2 maps `size_of::<Counters>()` bytes at the
    // aligned `EL1_COUNTERS_BASE` for as long as `engine` lives, and every
    // field of `Counters` is an atomic, valid for any bit pattern.
    Some(unsafe { &*ptr.cast::<Counters>() })
}

/// The zone's #4225 exec-0 handback counters.
#[derive(Debug, serde::Serialize)]
struct ZoneHandbackCounts {
    /// Native-handback route ends, `[not_live, not_needed, refused, held,
    /// placed]`, for records not service-parked when the route began.
    routes_unparked: Vec<u64>,
    /// The same, for records that were service-parked then.
    routes_service_parked: Vec<u64>,
    /// Routes whose table was not the carrier's `zone()` table.
    routes_other_table: u64,
    /// `take_host_wanted` handovers, `[service_park,
    /// owner_continuation_only, neither]`.
    host_wanted_takes: Vec<u64>,
    /// `SERVICE_PARK` ends, `[resume, repark, enrollment_rollback,
    /// reallocated]`.
    service_park_clears: Vec<u64>,
    /// EL1 loads, `[affinity_refused, space_refused, no_pending,
    /// retry_saved_syscall, retry_syscall, returned, left]`.
    load_outcomes: Vec<u64>,
    /// `take_host_wanted` handbacks, `[none, resumed_or_service, woken,
    /// other]`.
    host_wanted_take_handbacks: Vec<u64>,
    /// Owner-resume steps, `[branch_notice, branch_owner_wait, branch_park,
    /// result_failed, result_cancelled, result_refused, result_other,
    /// finish_exec_cancelled, finish_exiting, finish_result,
    /// resume_returned, resume_left, resume_other, resume_err,
    /// drain_not_now]`.
    service_resume_steps: Vec<u64>,
    /// The thread-group leader's member moved onto another lane record
    /// (#4225): a ring-resident root keeps its registered record.
    leader_rehomes: u64,
    /// Slot publications that refused to retain a home (#4225).
    retained_home_refusals: u64,
}

/// The zone's #4225 exec-0 handback counters, read through the engine's
/// mapping of the zone tables.
fn zone_handback_counts(
    engine: &carrick_softcpu_aarch64_host::SoftAarch64Engine<
        carrick_softcpu_aarch64_host::HostBlockRunner,
    >,
) -> Option<ZoneHandbackCounts> {
    use carrick_el1_abi::{EL1_ZONE_BASE, ZoneTables};
    use std::sync::atomic::{AtomicU64, Ordering};
    let ptr = carrick_hal::GuestVmBackend::host_ptr(
        engine.backend(),
        EL1_ZONE_BASE,
        size_of::<ZoneTables>(),
    )?;
    if ptr.align_offset(align_of::<ZoneTables>()) != 0 {
        return None;
    }
    // SAFETY: the engine's stage 2 maps the zone tables at the aligned
    // `EL1_ZONE_BASE` for as long as `engine` lives; only their atomic
    // counters are read.
    let zone = unsafe { &*ptr.cast::<ZoneTables>() };
    let counts = |row: &[AtomicU64]| -> Vec<u64> {
        row.iter()
            .map(|count| count.load(Ordering::Relaxed))
            .collect()
    };
    let routes = counts(&zone.counters.native_routes);
    let (unparked, parked) = routes.split_at(routes.len() / 2);
    Some(ZoneHandbackCounts {
        routes_unparked: unparked.to_vec(),
        routes_service_parked: parked.to_vec(),
        routes_other_table: zone
            .counters
            .native_route_other_table
            .load(Ordering::Relaxed),
        host_wanted_takes: counts(&zone.counters.host_wanted_takes),
        service_park_clears: counts(&zone.counters.service_park_clears),
        load_outcomes: counts(&zone.counters.load_outcomes),
        host_wanted_take_handbacks: counts(&zone.counters.host_wanted_take_handbacks),
        service_resume_steps: counts(&zone.counters.service_resume_steps),
        leader_rehomes: zone.counters.leader_rehomes.load(Ordering::Relaxed),
        retained_home_refusals: zone.counters.retained_home_refusals.load(Ordering::Relaxed),
    })
}

fn summary_line(summary: &SoftRunSummary) -> String {
    let ending = match (&summary.carrier_error, summary.signal, summary.exit_code) {
        (Some(error), _, _) => format!("carrier error: {error}"),
        (None, Some(signal), _) => format!(
            "signal {signal} (fault at {}, pc {})",
            summary.fault_addr.as_deref().unwrap_or("?"),
            summary.fault_pc.as_deref().unwrap_or("?")
        ),
        (None, None, Some(code)) => format!("exit {code}"),
        (None, None, None) => "no ending".to_owned(),
    };
    let enosys: Vec<String> = summary
        .counted_enosys
        .iter()
        .map(|(nr, name, count)| format!("{nr}({name})x{count}"))
        .collect();
    format!(
        "carrick: soft-run {}: {ending}; syscalls {} (ring {}, kernel {}, refused {}); counted ENOSYS [{}]",
        summary.executable,
        summary.syscalls_dispatched,
        summary.ring_completed,
        summary.kernel_dispatched,
        summary.runner_refused,
        enosys.join(", ")
    )
}

#[allow(clippy::too_many_arguments)]
fn build_soft_run_config<'a>(
    elf_bytes: &'a [u8],
    executable_path: &'a str,
    argv: &'a [String],
    rootfs: &'a Path,
    upper: Option<&'a Path>,
    workdir: Option<&'a str>,
    el1_elf: &'a [u8],
    env: &'a [String],
    max_syscalls: usize,
) -> carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'a> {
    carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes,
        executable_path,
        argv: argv.iter().map(|arg| arg.as_bytes().to_vec()).collect(),
        envp: env.iter().map(|entry| entry.as_bytes().to_vec()).collect(),
        rootfs_dir: Some(rootfs),
        upper_dir: upper,
        workdir,
        el1_elf_override: Some(el1_elf),
        max_syscalls,
        stdio: carrick_spec::StdioMode::Inherit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_run_config_uses_inherited_stdio() {
        let argv = vec!["/bin/echo".to_owned(), "hi".to_owned()];
        let rootfs = Path::new("/tmp");
        let cfg = build_soft_run_config(
            b"elf",
            "/bin/echo",
            &argv,
            rootfs,
            None,
            None,
            b"el1",
            &[],
            4096,
        );
        assert_eq!(
            cfg.stdio,
            carrick_spec::StdioMode::Inherit,
            "carrick debug soft-run must inherit stdio so stdout/stderr stream live"
        );
    }
}
