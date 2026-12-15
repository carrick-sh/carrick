//! The run lifecycle: load an image, drive the trap→dispatch→complete loop, and
//! own the process/thread, signal-delivery, and fault-handling models.
//!
//! # The loop
//!
//! Every `run_*` entry point converges on [`finish_and_run_image`], which
//! finalises a loaded [`AddressSpace`] (EL0 trampoline → EL1 vectors → stage-1
//! page tables → vDSO) and enters the trap engine. The core of the runtime is a
//! tight loop:
//!
//! 1. `next_syscall` runs the vCPU (`hv_vcpu_run`) until the guest executes
//!    `svc #0`, faults synchronously at EL0, or is forced out by a cross-thread
//!    kick.
//! 2. The trapped frame (`x8` = syscall number, `x0..x5` = args) is handed to
//!    the [`SyscallDispatcher`], which emulates it against Darwin host
//!    primitives and returns a [`DispatchOutcome`].
//! 3. The loop acts on the outcome — write the return value into `x0` and resume
//!    (`Returned`/`Errno`), block on host fds and re-dispatch on readiness
//!    (`WaitOn*`), create or retire a logical process or thread
//!    (`Fork`/`CloneThread`/`Execve`/`Exit`), or pop a signal frame (`SigReturn`).
//! 4. Between syscalls it delivers any pending signal (`vcpu_loop`'s
//!    `deliver_pending_signal_with_restart`).
//!
//! There is **one** loop implementation (the single-threaded fixture loop
//! beside it was retired in #4081; no product run reached it):
//!
//! - **HVPatch unified kernel loop** ([`run_threaded_hvf_loop`] →
//!   `threaded_loop::run_threaded_loop` →
//!   `vcpu_loop::launch_persistent_hvpatch_job`): every Linux process and
//!   thread of the container is a logical task in Carrick's kernel graph,
//!   multiplexed inside ONE host process (the carrier) and ONE HVF VM. Each
//!   logical guest thread has a host pthread, but HVF vCPUs are a bounded,
//!   reclaimable set of leases (`carrick_hal::vcpu_sched`).
//!   Shared kernel state lives behind [`KernelState`](crate::vcpu_loop::KernelState)
//!   (an `Arc`, each subsystem internally synchronised — there is no single big
//!   lock). This is the path every product run takes (Go, CPython, Node,
//!   apt/dpkg).
//!
//! The loop produces a [`RunResult`] (exit code + captured stdio + the
//! [`CompatReport`](crate::compat::CompatReport)).
//!
//! # The process/thread model
//!
//! No guest operation creates a host process. macOS HVF allows one VM per host
//! process (a second `hv_vm_create` returns `HV_BUSY`), and the kernel graph
//! makes that irrelevant:
//!
//! - **`clone(2)` that creates a thread** (`CLONE_VM`):
//!   [`DispatchOutcome::CloneThread`] spawns a host thread that acquires a vCPU
//!   lease in the *same* VM and runs `run_vcpu_until_exit`.
//! - **`fork(2)` / `vfork(2)` / process-creating `clone(2)`**:
//!   [`DispatchOutcome::Fork`] is a logical kernel-graph fork
//!   (`prepare_in_process_fork` → `complete_persistent_process_fork` in
//!   `vcpu_loop`): the child gets its own mm, pid, credentials and wait edges
//!   inside the carrier, COW-armed private pages, and a fresh logical thread.
//!   Process-fork admission must win before the child waits for a vCPU lease,
//!   and fork participates in exec/exit cancellation.
//! - **`execve(2)`**: [`DispatchOutcome::Execve`] tears down the task's address
//!   space and reloads the new ELF in place; the host process is untouched.
//!
//! Orthogonal to fork, a stage-1 **page-table edit** (mmap/mprotect/munmap that
//! changes a mm's shared descriptors) is a lighter stop-the-world: `pt_pause`
//! (in `vcpu_loop`) kicks in-guest siblings of that mm out so none walks a
//! half-edited table, but *keeps* every vCPU alive. The handshake between an
//! editing coordinator and a vCPU about to enter the guest is a Dekker pattern
//! on `quiescing` ↔ `in_guest` (SeqCst), so neither side misses the other.
//!
//! # PID-namespace placement
//!
//! A container `carrick run` that requests PID-ns placement initializes the
//! kernel arena and namespace table directly in the one VM carrier. Guest
//! processes remain logical Carrick-kernel tasks; launch placement never forks
//! a host namespace-supervisor process. `run-elf` never requests placement, so
//! it stays in the identity namespace.
//!
//! # Faults are signals
//!
//! A synchronous guest EL0 fault (nil deref, bad access, `BRK`, single-step) is
//! not fatal to carrick: [`crate::vcpu_loop`]'s `deliver_fault_signal` maps the
//! `ESR_EL1`
//! to the Linux `(signum, si_code)` the kernel would deliver (SIGSEGV/SIGBUS/
//! SIGTRAP) and injects it into the guest, so Go's `sigpanic`/`recover`, glibc
//! backtraces, and any installed handler run exactly as on Linux.
//!
//! # Exit is an unwind, never `_exit`
//!
//! Because no guest exit is a host-process exit, every exit path of the loop
//! returns a [`RunResult`] and unwinds normally through `Drop`.
//!
//! [`AddressSpace`]: crate::memory::AddressSpace
//! [`DispatchOutcome`]: carrick_kernel::dispatch::DispatchOutcome
//! [`DispatchOutcome::CloneThread`]: carrick_kernel::dispatch::DispatchOutcome::CloneThread
//! [`DispatchOutcome::Fork`]: carrick_kernel::dispatch::DispatchOutcome::Fork
//! [`DispatchOutcome::Execve`]: carrick_kernel::dispatch::DispatchOutcome::Execve

use std::path::{Path, PathBuf};

use crate::linux_abi::LinuxErrno;
use crate::memory::{AddressSpace, AddressSpaceError};
use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_kernel::dispatch::rosetta::ROSETTA_INTERPRETER;
use carrick_vfs::rootfs::RootFs;

// The EL0 synchronous-fault translation + the threaded vCPU loop were hoisted
// into the unconditional `crate::vcpu_loop` module (generic over
// `carrick_hal::ThreadedEngine`). The single-threaded loop below still uses the
// forked-child / execve helpers in `exec`, so that submodule stays here; it is
// `pub(crate)` so `vcpu_loop` can reach the same helpers.
pub(crate) mod exec;
use crate::vcpu_loop::apply_image_proc_state;
use carrick_kernel::kernel::identity_page::stamp_identity_page;

use crate::trap::HvfTrapEngine;

// vDSO attach policy (`VdsoDebugMode`, `with_optional_vdso[_at]`,
// `vdso_enabled_for_debug`) and the `--debug-state-path` snapshot moved to the
// platform-NEUTRAL `carrick_kernel::vdso_policy` / `crate::debug_state` modules so the
// native backend resolves them on every host OS. Re-exported here so the
// original `crate::runtime::…` paths are unchanged on this arm.
pub(crate) use carrick_kernel::vdso_policy::{
    debug_env_flag_enabled, vdso_enabled_for_debug, with_optional_vdso_for_clock_with_visibility,
};

pub use crate::debug_state::{DebugRegionSnapshot, DebugStateSnapshot, maybe_dump_debug_state};

pub(crate) fn hardware_tso_for_debug(requested: bool) -> bool {
    requested && !debug_env_flag_enabled(std::env::var("CARRICK_DISABLE_TSO").ok().as_deref())
}

#[cfg(test)]
fn hardware_tso_for_debug_from_env(requested: bool, disable: Option<&str>) -> bool {
    requested && !debug_env_flag_enabled(disable)
}

// `RunResult` / `RuntimeError` / `TerminalReason` are kernel types
// (`carrick_kernel::run_result`, unified with the Linux KVM loop). This is a
// PRIVATE import: the carrier does not re-export a moved type, so every
// consumer — carrick-engine, carrick-cli, carrick-embed, the tests — names
// `carrick_kernel::run_result::…` and there is exactly one path to each type.
use carrick_kernel::run_result::{RunResult, RuntimeError};

pub fn run_static_elf_with_hvf(
    path: impl AsRef<Path>,
    max_traps: usize,
) -> Result<RunResult, RuntimeError> {
    run_static_elf_with_hvf_and_dispatcher(
        path,
        SyscallDispatcher::with_bridges(crate::platform_bridges()),
        max_traps,
    )
}

pub fn run_static_elf_with_hvf_and_dispatcher(
    path: impl AsRef<Path>,
    dispatcher: SyscallDispatcher,
    max_traps: usize,
) -> Result<RunResult, RuntimeError> {
    let path = path.as_ref();
    let argv0 = canonical_host_executable_path(path);
    run_static_elf_with_hvf_args_and_dispatcher(
        path,
        dispatcher,
        [argv0],
        std::iter::empty(),
        max_traps,
    )
}

pub fn run_static_elf_with_hvf_args_and_dispatcher<A, E>(
    path: impl AsRef<Path>,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    max_traps: usize,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    run_static_elf_with_hvf_args_and_dispatcher_debug(path, dispatcher, argv, env, max_traps, None)
}

pub fn run_static_elf_with_hvf_args_and_dispatcher_debug<A, E>(
    path: impl AsRef<Path>,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    max_traps: usize,
    debug_state_path: Option<&PathBuf>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    let path = path.as_ref();
    let argv: Vec<String> = argv.into_iter().collect();
    let env: Vec<String> = env.into_iter().collect();
    let identity = argv
        .first()
        .cloned()
        .unwrap_or_else(|| canonical_host_executable_path(path));
    dispatcher.set_executable_identity(
        identity,
        argv.clone(),
        env.iter().map(|s| s.as_bytes().to_vec()).collect(),
    );
    let file = std::fs::read(path).map_err(AddressSpaceError::Io)?;
    let launch_context = dispatcher.capture_one_task_context().map_err(|error| {
        RuntimeError::Unsupported(format!("capture static launch Kernel context: {error}"))
    })?;
    let loaded = dispatcher.with_kernel_credentials(&launch_context, || {
        AddressSpace::load_elf_bytes_with_reader(&file, &|p| {
            dispatcher
                .read_exec_file(p)
                .or_else(|| std::fs::read(p).ok())
        })
    });
    drop(launch_context);
    let image = loaded?
        .with_vdso_auxv(vdso_enabled_for_debug())
        .with_linux_initial_stack_page_size(
            argv,
            env,
            carrick_kernel::page_profile::DEFAULT_LINUX_PAGE_SIZE,
        )?;
    let requires_syscall_traps = dispatcher.requires_syscall_traps();
    finish_and_run_image(
        image,
        dispatcher,
        requires_syscall_traps,
        max_traps,
        debug_state_path,
    )
}

pub struct RunStaticElfBackendOptions<'a> {
    pub arm_ring_first: carrick_spec::ArmRingFirst,
    pub max_traps: usize,
    pub debug_state_path: Option<&'a PathBuf>,
    pub exec_backend: carrick_spec::ExecBackendRequest,
}

pub fn run_static_elf_with_backend_args_and_dispatcher_debug<A, E>(
    path: impl AsRef<Path>,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    options: RunStaticElfBackendOptions<'_>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    let plan = carrick_kernel::page_profile::resolve_execution_plan_for_request(
        carrick_spec::Platform::host_native(),
        options.exec_backend,
        crate::hardware_device_present(),
    )?;
    // Kept for its capability check: it refuses a non-macOS/AArch64 lane
    // before the guest is built. HVPatch is the only backend, so the plan
    // carries no selection any more.
    let _plan = plan;
    crate::hvpatch::run_static_hvpatch(
        path.as_ref(),
        dispatcher,
        argv,
        env,
        options.max_traps,
        options.debug_state_path,
        options.arm_ring_first,
    )
}

fn canonical_host_executable_path(path: &Path) -> String {
    path.canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

pub fn run_static_elf_bytes_with_hvf_and_dispatcher(
    bytes: &[u8],
    dispatcher: SyscallDispatcher,
    max_traps: usize,
) -> Result<RunResult, RuntimeError> {
    let image = AddressSpace::load_elf_bytes(bytes)?;
    let requires_syscall_traps = dispatcher.requires_syscall_traps();
    finish_and_run_image(image, dispatcher, requires_syscall_traps, max_traps, None)
}

pub fn run_static_elf_bytes_with_hvf_args_and_dispatcher<A, E>(
    bytes: &[u8],
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    max_traps: usize,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    let argv: Vec<String> = argv.into_iter().collect();
    let env: Vec<String> = env.into_iter().collect();
    if let Some(first) = argv.first() {
        dispatcher.set_executable_identity(
            first.clone(),
            argv.clone(),
            env.iter().map(|s| s.as_bytes().to_vec()).collect(),
        );
    }
    let image = AddressSpace::load_elf_bytes(bytes)?
        .with_vdso_auxv(vdso_enabled_for_debug())
        .with_linux_initial_stack_page_size(
            argv,
            env,
            carrick_kernel::page_profile::DEFAULT_LINUX_PAGE_SIZE,
        )?;
    let requires_syscall_traps = dispatcher.requires_syscall_traps();
    finish_and_run_image(image, dispatcher, requires_syscall_traps, max_traps, None)
}

pub fn run_rootfs_elf_with_hvf_args_and_dispatcher<A, E>(
    path: impl AsRef<Path>,
    rootfs: &RootFs,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    max_traps: usize,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    run_rootfs_elf_with_hvf_args_and_dispatcher_debug(
        path,
        rootfs,
        dispatcher,
        argv,
        env,
        max_traps,
        None,
        carrick_spec::ArmRingFirst::Strict,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_rootfs_elf_with_hvf_args_and_dispatcher_debug<A, E>(
    path: impl AsRef<Path>,
    rootfs: &RootFs,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    max_traps: usize,
    debug_state_path: Option<&PathBuf>,
    arm_ring_first: carrick_spec::ArmRingFirst,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    run_rootfs_elf_with_hvf_args_and_dispatcher_debug_owned(
        path,
        rootfs,
        dispatcher,
        argv,
        env,
        RunRootfsElfExecutionOptions {
            arm_ring_first,
            max_traps,
            debug_state_path,
            ownership: None,
        },
    )
}

pub(crate) struct RunElfExecutionOptions<'a> {
    pub arm_ring_first: carrick_spec::ArmRingFirst,
    pub max_traps: usize,
    pub debug_state_path: Option<&'a PathBuf>,
    pub carrier: crate::carrier::CarrierRuntime,
    pub lease: crate::carrier::CarrierLease,
}

pub(crate) struct RunRootfsElfExecutionOptions<'a> {
    pub arm_ring_first: carrick_spec::ArmRingFirst,
    pub max_traps: usize,
    pub debug_state_path: Option<&'a PathBuf>,
    pub ownership: Option<(crate::carrier::CarrierRuntime, crate::carrier::CarrierLease)>,
}

#[cfg(feature = "fs-memory")]
pub(crate) fn run_rootfs_elf_with_hvf_args_and_dispatcher_debug_on<A, E>(
    path: impl AsRef<Path>,
    rootfs: &RootFs,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    options: RunElfExecutionOptions<'_>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    run_rootfs_elf_with_hvf_args_and_dispatcher_debug_owned(
        path,
        rootfs,
        dispatcher,
        argv,
        env,
        RunRootfsElfExecutionOptions {
            arm_ring_first: options.arm_ring_first,
            max_traps: options.max_traps,
            debug_state_path: options.debug_state_path,
            ownership: Some((options.carrier, options.lease)),
        },
    )
}

fn run_rootfs_elf_with_hvf_args_and_dispatcher_debug_owned<A, E>(
    path: impl AsRef<Path>,
    rootfs: &RootFs,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    options: RunRootfsElfExecutionOptions<'_>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    let RunRootfsElfExecutionOptions {
        arm_ring_first,
        max_traps,
        debug_state_path,
        ownership,
    } = options;
    let path = path.as_ref();
    let argv: Vec<String> = argv.into_iter().collect();
    let env: Vec<String> = env.into_iter().collect();
    dispatcher.set_executable_identity(
        path.to_string_lossy().into_owned(),
        argv.clone(),
        env.iter().map(|s| s.as_bytes().to_vec()).collect(),
    );
    // Read the main binary from the rootfs here (runtime layer); AddressSpace
    // resolves any PT_INTERP through the rootfs read-closure, staying
    // rootfs-agnostic so `memory` doesn't depend on `rootfs`.
    let file = rootfs.read(path)?;
    // Redirect x86_64 binaries through Rosetta 2 (binfmt_misc-style). Rosetta
    // is read from the host (not the rootfs); it is statically linked, so the
    // rootfs reader below is never asked for a Rosetta PT_INTERP.
    let path_str = path.to_string_lossy();
    // argv normalises to opaque bytes (Linux ABI) past this point so the rosetta
    // and non-rosetta arms share a type; with_linux_initial_stack accepts bytes.
    let mut needs_at_base = false;
    let (file, argv): (Vec<u8>, Vec<Vec<u8>>) =
        match maybe_redirect_to_rosetta(&path_str, &file, &argv) {
            None => (file, argv.into_iter().map(String::into_bytes).collect()),
            Some(Ok(redirect)) => {
                // Faithful binfmt: keep the target's identity (/proc/self/exe
                // stays the program); flag binfmt-interpreted (uname → x86_64) and
                // record the stack argv so /proc/self/cmdline survives Rosetta's
                // argv-skip. (redirect.argv is consumed for the stack below.)
                needs_at_base = redirect.target_is_dynamic;
                dispatcher.enter_binfmt(&redirect.argv);
                (redirect.interpreter_bytes, redirect.argv)
            }
            Some(Err(errno)) => return Err(rosetta_unavailable(errno, &path_str)),
        };
    let mut image = AddressSpace::load_elf_bytes_with_reader(&file, &|p| {
        rootfs.read(p).ok().or_else(|| std::fs::read(p).ok())
    })?
    .with_vdso_auxv(vdso_enabled_for_debug());
    if needs_at_base {
        image = image.with_auxv_base(ROSETTA_AT_BASE_PLACEHOLDER);
    }
    let image = image.with_linux_initial_stack_page_size(
        argv,
        env,
        carrick_kernel::page_profile::DEFAULT_LINUX_PAGE_SIZE,
    )?;
    let requires_syscall_traps = dispatcher.requires_syscall_traps();
    finish_and_run_image_owned(
        image.with_arm_ring_first(arm_ring_first),
        dispatcher,
        requires_syscall_traps,
        max_traps,
        debug_state_path,
        ownership,
    )
}

// `resolve_entrypoint_path` / `resolve_entrypoint_program` (Docker `execvp` PATH
// search + `#!` shebang resolution) were hoisted into the cross-platform
// `carrick_kernel::exec_helpers`, shared by the macOS HVF and Linux KVM `carrick run`
// paths — only the run-loop entry that consumes the assembled image differs.

/// Run an ELF whose filesystem is entirely in the dispatcher's overlay
/// (i.e. `--fs host` after `extract_layers`). The initial binary AND its
/// PT_INTERP are loaded via `dispatcher.read_exec_file` — the same
/// overlay-first reader used by the guest-runtime execve path — so no
/// in-memory `RootFs` is required.
pub(crate) fn run_elf_from_dispatcher_debug_on<A, E>(
    path: &str,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    options: RunElfExecutionOptions<'_>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    run_elf_from_dispatcher_debug_owned(path, dispatcher, argv, env, options)
}

fn run_elf_from_dispatcher_debug_owned<A, E>(
    path: &str,
    dispatcher: SyscallDispatcher,
    argv: A,
    env: E,
    options: RunElfExecutionOptions<'_>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    let RunElfExecutionOptions {
        arm_ring_first,
        max_traps,
        debug_state_path,
        carrier,
        lease,
    } = options;
    let argv: Vec<String> = argv.into_iter().collect();
    let env: Vec<String> = env.into_iter().collect();
    let launch_context = dispatcher.capture_one_task_context().map_err(|error| {
        RuntimeError::Unsupported(format!("capture image launch Kernel context: {error}"))
    })?;
    let crate::execute::InitialEntrypoint {
        path: resolved,
        bytes,
        argv,
    } = crate::execute::prepare_initial_entrypoint(&dispatcher, &launch_context, path, argv, &env)?;
    let path = resolved.as_str();
    // Redirect x86_64 binaries through Rosetta 2 (binfmt_misc-style). argv is
    // already opaque bytes (Linux ABI).
    let mut needs_at_base = false;
    let mut main_image_path = Some(path);
    let (bytes, argv): (Vec<u8>, Vec<Vec<u8>>) =
        match maybe_redirect_to_rosetta(path, &bytes, &argv) {
            None => (bytes, argv),
            Some(Ok(redirect)) => {
                // Faithful binfmt: /proc/self/exe stays the target (the redirect
                // is transparent on real Linux; Rosetta finds itself without it).
                // Flag the guest (uname → x86_64) and record the stack argv so
                // /proc/self/cmdline survives Rosetta's argv-skip.
                needs_at_base = redirect.target_is_dynamic;
                main_image_path = None;
                dispatcher.enter_binfmt(&redirect.argv);
                (redirect.interpreter_bytes, redirect.argv)
            }
            Some(Err(errno)) => return Err(rosetta_unavailable(errno, path)),
        };
    // The platform-neutral image assembly (load + auxv + initial stack) is shared
    // with the KVM run path via `exec_helpers::build_run_image`; only the run-loop
    // entry below (HVF `finish_and_run_image`) is macOS-specific.
    let built = dispatcher.with_kernel_credentials(&launch_context, || {
        carrick_kernel::exec_helpers::build_run_image(
            &bytes,
            argv,
            &env,
            &dispatcher,
            vdso_enabled_for_debug(),
            needs_at_base.then_some(ROSETTA_AT_BASE_PLACEHOLDER),
        )
    });
    drop(launch_context);
    let mut image = built?.with_arm_ring_first(arm_ring_first);
    if let Some(path) = main_image_path {
        // Byte-based boot loading leaves the main PT_LOAD paths empty. Bind
        // the resolved ELF identity before dispatcher VMA/backing publication.
        image = image.with_main_file_path(path);
    }
    crate::hvpatch::finish_hvpatch_image_on(
        image,
        dispatcher,
        max_traps,
        debug_state_path,
        carrier,
        lease,
    )
}

pub fn run_rootfs_elf_with_hvf_args<A, E>(
    path: impl AsRef<Path>,
    rootfs: &RootFs,
    argv: A,
    env: E,
    max_traps: usize,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    run_rootfs_elf_with_hvf_args_debug(path, rootfs, argv, env, max_traps, None)
}

pub fn run_rootfs_elf_with_hvf_args_debug<A, E>(
    path: impl AsRef<Path>,
    rootfs: &RootFs,
    argv: A,
    env: E,
    max_traps: usize,
    debug_state_path: Option<&PathBuf>,
) -> Result<RunResult, RuntimeError>
where
    A: IntoIterator<Item = String>,
    E: IntoIterator<Item = String>,
{
    let path = path.as_ref();
    run_rootfs_elf_with_hvf_args_and_dispatcher_debug(
        path,
        rootfs,
        SyscallDispatcher::with_rootfs_and_executable_on(
            crate::platform_bridges(),
            rootfs.clone(),
            path.to_string_lossy().into_owned(),
        ),
        argv,
        env,
        max_traps,
        debug_state_path,
        carrick_spec::ArmRingFirst::Strict,
    )
}

fn finalize_persistent_hvf_run<Retire, Record, Publish>(
    mut run: Result<RunResult, RuntimeError>,
    retire: Retire,
    record_terminal: Record,
    publish_artifact: Publish,
) -> Result<RunResult, RuntimeError>
where
    Retire: FnOnce() -> Result<(), RuntimeError>,
    Record: FnOnce(crate::vm_lifecycle::VmRunTerminalOutcome),
    Publish: FnOnce(&Result<RunResult, RuntimeError>) -> Result<(), RuntimeError>,
{
    if let Err(error) = retire()
        && run.is_ok()
    {
        run = Err(error);
    }
    let terminal = match &run {
        Ok(result) => crate::vm_lifecycle::VmRunTerminalOutcome::Completed {
            exit_code: result.exit_code,
            traps: u64::try_from(result.traps).unwrap_or(u64::MAX),
            trap_limit_hit: result.trap_limit_hit,
        },
        Err(_) => crate::vm_lifecycle::VmRunTerminalOutcome::RuntimeError,
    };
    record_terminal(terminal);
    publish_artifact(&run)?;
    run
}

fn run_address_space_with_hvf_and_dispatcher(
    image: AddressSpace,
    mut dispatcher: SyscallDispatcher,
    max_traps: usize,
    carrier: crate::carrier::CarrierRuntime,
    lease: crate::carrier::CarrierLease,
) -> Result<RunResult, RuntimeError> {
    let _ = crate::ulock::preinit_waiter_table();
    // The carrier owns the kernel arena; this container owns its pid region
    // inside it. Guest fork/clone creates logical Carrick-kernel tasks, never a
    // host namespace-supervisor process.
    let _ = carrick_kernel_arena::arena::KernelArena::global();
    let container = dispatcher.container();
    if lease.launch().container_id != container.id() || !lease.belongs_to(&carrier) {
        return Err(RuntimeError::CarrierFailed(
            "runtime received a carrier lease for a different container or generation".to_owned(),
        ));
    }
    lease.mark_running()?;
    // All image/spec/embed mounts are installed before this entry point. The
    // token seals that immutable routing table now and becomes its exclusive
    // terminal owner after the run loop and optional archive endpoint drain.
    let mount_retirement = dispatcher.prepare_mount_retirement();
    lease.register_mounts(mount_retirement.mount_count())?;
    // Taken by the run terminal (inside `finalize_persistent_hvf_run`), or by
    // the boot-failure path below when the loop never ran.
    let registry_id = container.launch().registry_id().map(str::to_owned);
    let mut retire = Some((container, lease, mount_retirement));
    let mut exact_control_installed = false;
    let mut run = (|| -> Result<RunResult, RuntimeError> {
        // Build the engine (create VM + vCPU, map the address space, park at the EL0
        // trampoline) — the shared `Aarch64EngineCore<HvfAarch64Vmm>` bring-up.
        let mut trap = crate::trap::new_hvf_trap_engine_with_topology(
            &image,
            carrier.guest_cpu_count(),
            carrier.hvf_topology(),
        )?;
        carrick_hal::ThreadedEngine::set_persistent_vm_lifecycle(&mut trap, true);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let ptr = carrick_vmm_hvf::read_el1_region_host_ptr();
            #[allow(
                clippy::disallowed_methods,
                reason = "the HVF carrier publishes its own mapped region"
            )]
            carrick_kernel::el1_delegation::record_el1_region_host_ptr(ptr);
            // The engine calibrated the carrier's realtime word at load; the
            // container's clock owns it from here on, so every offset change
            // (clock_settime, settimeofday, adjtimex) re-publishes it.
            if let Some(host_off) = carrick_mem::vdso::realtime_off_ns() {
                dispatcher
                    .container()
                    .clock()
                    .bind_ring_realtime(carrick_kernel::kernel::RingRealtimeWord::new(
                        host_off,
                        |offset_ns| {
                            if let Some(zone) = carrick_el1_abi::zone_tables() {
                                zone.publish_realtime_offset(offset_ns);
                            }
                        },
                    ))
                    .map_err(|_| {
                        RuntimeError::Configuration(
                            "container clock already bound a carrier".into(),
                        )
                    })?;
            }
        }
        // Hand the dispatcher the real region list + auxv so /proc/self/maps
        // (regions, bootstrap pages, stack) and /proc/self/auxv reflect the loaded
        // ELF instead of the legacy summary. Language runtimes, malloc
        // implementations, and debuggers parse these; refreshed again on each execve.
        apply_image_proc_state(&mut dispatcher, &image)?;
        // Boot-stamp the identity page before the guest runs a single syscall,
        // so the very first fast-path getpid/get*id reads the right value.
        let boot_context = dispatcher.capture_one_task_context().map_err(|error| {
            RuntimeError::Configuration(format!("capture boot identity Kernel context: {error}"))
        })?;
        let _ = stamp_identity_page(&mut trap, &dispatcher, &boot_context);
        drop(boot_context);
        let fork_stock = trap.vm().fork_stock_refusals();
        let mut completion = run_threaded_hvf_loop(trap, dispatcher, max_traps, &carrier);
        // The control server owns an archive authority over this container's
        // mount table. Stop admission and join its synchronous worker before
        // retirement proves exclusive terminal ownership. Terminal state is
        // persisted only after teardown, so a cleanup failure still reports
        // the fail-closed status 125.
        if let Some(control) = completion.carrier_control.as_mut() {
            exact_control_installed = true;
            control.quiesce();
        }
        // Container teardown: reap, drop mounts, release the pid region. The
        // VM, the arena and every other carrier facility persist for the next
        // container; `carrier::shutdown` retires them at carrier exit.
        let mut run = finalize_persistent_hvf_run(
            completion.run,
            || {
                let (container, lease, mounts) = retire.as_mut().ok_or_else(|| {
                    RuntimeError::Configuration("container retired twice".to_owned())
                })?;
                crate::carrier::retire_leased_container(Arc::clone(container), lease, mounts)?;
                retire.take();
                Ok(())
            },
            |terminal| carrier.record_terminal(terminal),
            |_| {
                let (counters, last_refusal) = fork_stock.read();
                crate::el1_census::publish_terminal(
                    Some(carrier.scope()),
                    Some(crate::el1_census::ForkRefusalCensus::from_stock(
                        &counters,
                        last_refusal,
                    )),
                )
                .map_err(|error| {
                    RuntimeError::Configuration(format!("publish terminal census: {error}"))
                })
            },
        );
        // Keep mutating control live through VM destruction, terminal receipt,
        // and optional lifecycle-artifact publication.  Only then publish the
        // exact externally visible status and release the endpoint.  Any error
        // after control installation is fail-closed as 125.
        if let Some(control) = completion.carrier_control.as_mut() {
            let exit_code = run.as_ref().map_or(125, |result| result.exit_code);
            if let Err(error) = control.complete(exit_code)
                && run.is_ok()
            {
                run = Err(RuntimeError::Configuration(format!(
                    "publish carrier terminal state: {error}"
                )));
            }
        }
        run
    })();
    // Boot failed before the loop (file authority, VM/root bring-up, boot
    // identity): `finalize_persistent_hvf_run` never ran, so the container is
    // still admitted. Retire it here; the admission's RAII drop alone would
    // un-count it but leave its tasks/mounts/pid region behind.
    if let Some((container, lease, mounts)) = retire.as_mut() {
        match crate::carrier::retire_leased_container(Arc::clone(container), lease, mounts) {
            Ok(_) => {
                retire.take();
            }
            Err(error) if run.is_ok() => run = Err(error),
            Err(_) => {}
        }
    }
    if !exact_control_installed && let Some(id) = registry_id.as_deref() {
        let exit_code = run.as_ref().map_or(125, |result| result.exit_code);
        carrick_kernel::container::mark_exited(id, exit_code);
    }
    run
}

/// Install the macOS/HVF AArch64 syscall transport in a freshly loaded image.
///
/// Every ordinary SVC publishes its complete frame through an EL1-only mailbox
/// before exiting to HVF. The optional identity shim remains an independent
/// optimization inside the vector: disabling it does not return HVF to the
/// register-scraping transport. Keeping this builder shared by boot and
/// `execve` also makes the transport immutable across a container lifecycle.
fn with_hvf_syscall_mailbox(
    image: AddressSpace,
    _requires_syscall_traps: bool,
) -> Result<AddressSpace, AddressSpaceError> {
    // EL1 vectors are carrier-wide immutable code. They cannot depend on one
    // container's observer/interceptor policy: two siblings may legitimately
    // require different visibility. Install the universal shim-capable page
    // whenever the feature is compiled, and let each container's private
    // identity-page gate decide whether matched calls return in EL1 or fall
    // through to the host dispatcher.
    let identity_fast_path = carrick_kernel::syscall_shim_enabled();
    // The carrier's interrupt model (one reader, `carrick_vmm_hvf::gic`)
    // decides whether EL1 takes GIC interrupts in the served-syscall window.
    let image = image.with_el1_vectors_mailbox_clock(
        identity_fast_path,
        true,
        carrick_vmm_hvf::el1_irq_mode(),
    )?;
    // The page is part of the compile-enabled transport shape even when its
    // runtime gate is closed. Boot/fork/exec stampers still publish the task
    // identity there; interceptor/observer visibility keeps the gate at zero
    // so every identity call traps through ordinary dispatch.
    let image = if carrick_kernel::syscall_shim_enabled() {
        image.with_identity_page()?
    } else {
        image
    };
    let image = image.with_syscall_mailbox_arena()?;
    // The ceiling vectors above already installed their control page.
    image.with_carrier_maintenance_root()
}

/// Construct the immutable HVPatch image boundary shared by initial boots and
/// its unit-level construction proof. The live dispatcher restriction is
/// sealed here so a stale caller snapshot can only make the image stricter.
fn finalize_hvf_initial_image(
    image: AddressSpace,
    dispatcher: &SyscallDispatcher,
    requires_syscall_traps: bool,
) -> Result<AddressSpace, AddressSpaceError> {
    use carrick_hal::GuestArch as _;

    type HvfArch = <HvfTrapEngine as carrick_hal::ThreadedEngine>::Arch;
    let requires_syscall_traps = requires_syscall_traps || dispatcher.requires_syscall_traps();
    let image = image.with_el0_trampoline_bytes(HvfArch::entry_trampoline_bytes())?;
    let image = with_hvf_syscall_mailbox(image, requires_syscall_traps)?;
    let image = image.with_hvpatch_stage1_page_tables()?;
    with_optional_vdso_for_clock_with_visibility::<HvfArch>(
        image,
        dispatcher.container().clock(),
        requires_syscall_traps,
    )
}

/// Finish a freshly-loaded image (its initial stack already set, if any) and
/// run it: install the EL0 trampoline, EL1 vectors, stage-1 page tables and
/// vDSO, optionally dump debug state, then enter the HVF run loop. This
/// trampoline→vectors→page-tables→vdso→dump→run tail was duplicated verbatim
/// across every `run_*` entry point; the entry points now differ only in how
/// they obtain the image bytes (host file / raw bytes / rootfs / overlay) and
/// set up identity + Rosetta redirection.
pub(crate) fn finish_and_run_image(
    image: AddressSpace,
    dispatcher: SyscallDispatcher,
    requires_syscall_traps: bool,
    max_traps: usize,
    debug_state_path: Option<&PathBuf>,
) -> Result<RunResult, RuntimeError> {
    finish_and_run_image_owned(
        image,
        dispatcher,
        requires_syscall_traps,
        max_traps,
        debug_state_path,
        None,
    )
}

pub(crate) fn finish_and_run_image_on(
    image: AddressSpace,
    dispatcher: SyscallDispatcher,
    requires_syscall_traps: bool,
    max_traps: usize,
    debug_state_path: Option<&PathBuf>,
    carrier: crate::carrier::CarrierRuntime,
    lease: crate::carrier::CarrierLease,
) -> Result<RunResult, RuntimeError> {
    finish_and_run_image_owned(
        image,
        dispatcher,
        requires_syscall_traps,
        max_traps,
        debug_state_path,
        Some((carrier, lease)),
    )
}

fn finish_and_run_image_owned(
    image: AddressSpace,
    dispatcher: SyscallDispatcher,
    requires_syscall_traps: bool,
    max_traps: usize,
    debug_state_path: Option<&PathBuf>,
    ownership: Option<(crate::carrier::CarrierRuntime, crate::carrier::CarrierLease)>,
) -> Result<RunResult, RuntimeError> {
    // The carrier's deadlock watchdog is NOT armed here. Its window is a typed
    // parameter now (`carrick_kernel::deadlock_watchdog::DeadlockWindow`),
    // stated by the caller that owns the run's budget — `carrick-embed`'s
    // carrier budget arms it for the signed test lane. This call site had no
    // window to state: it read a deleted environment variable and was a no-op
    // without it, which is how a spinning carrier ran for 29m45s with a
    // watchdog "present".
    // Back the guest's default fd table with real host descriptors. Every
    // guest-visible file is a host fd, so the carrier's own `RLIMIT_NOFILE`
    // (macOS starts at 256) must cover the guest default plus headroom, or
    // a guest well inside its own limit is refused by the host (libuv's
    // ~2500 UDP sockets, LTP creat05/fork09). Carrier-lifetime, idempotent,
    // only ever raises — see the `carrier.rs` ledger. Shared here so the
    // embedded runner gets it, not only the CLI.
    carrick_kernel::dispatch::raise_host_nofile_backing(
        carrick_kernel::kernel::objects::RlimitSet::carrick_defaults()
            .get(carrick_abi::LinuxResource::Nofile)
            .rlim_cur,
    );
    // macOS/HVF ordinary syscalls always publish through the EL1-only mailbox.
    // The feature-gated identity handlers remain a no-exit fast path within
    // that vector; native DSR and the non-macOS VMM lifecycle never enter this
    // builder.
    let image = finalize_hvf_initial_image(image, &dispatcher, requires_syscall_traps)?;
    if let Some(p) = maybe_dump_debug_state(&image, debug_state_path) {
        eprintln!("debug state written: {}", p.display());
    }
    let (carrier, lease) = match ownership {
        Some(ownership) => ownership,
        None => {
            let carrier = crate::carrier::process_carrier()?;
            let lease = carrier.reserve(dispatcher.container().launch().clone())?;
            (carrier, lease)
        }
    };
    run_address_space_with_hvf_and_dispatcher(image, dispatcher, max_traps, carrier, lease)
}

// ===================================================================
// Multi-threaded HVF runtime: logical guest threads share ONE process VM and
// a bounded set of vCPU leases. The loop ITSELF lives in the unconditional
// `crate::vcpu_loop` (generic over `carrick_hal::ThreadedEngine`):
// `threaded_loop::run_threaded_loop` launches it through
// `vcpu_loop::launch_persistent_hvpatch_job`. A blocking syscall (a shared
// futex wait included) leaves the vCPU through `persistent_block_exit` as a
// kernel continuation, and the kernel's readiness wakes it. Only the HVF
// SETUP WRAPPER (`run_threaded_hvf_loop`) stays here, building the concrete
// HVF kicker / futex table / signal-pump control and threading them in.
// ===================================================================

use crate::thread::{FutexTable, ThreadId};
use std::sync::Arc;

/// Top-level multi-threaded HVF entry. Builds the shared dispatcher lock + the
/// thread registry + futex table, then launches the root's logical job
/// through `vcpu_loop::launch_persistent_hvpatch_job`.
/// HVF's [`crate::threaded_loop::HostBackend`]: `hvf_futex`, the kqueue
/// signal-pump control, `VcpuKicker`, `HvfTimerDelivery`, the `HvfSignalArrival`
/// kqueue-pump wake, and HVF's pre-loop setup (default cross-process signal
/// handlers + a termios-restore guard) with a tty-gated LAZY pump.
struct HvfHostBackend;

impl crate::threaded_loop::HostBackend for HvfHostBackend {
    fn make_futex(
        &self,
        table: Arc<FutexTable>,
        shared: carrick_thread::platform_futex::SharedFutexTable,
    ) -> Arc<dyn carrick_hal::PlatformFutex> {
        Arc::new(crate::threaded_impl::hvf_futex(table, shared))
    }

    fn make_signal_pump(&self) -> Box<dyn carrick_hal::SignalPumpControl> {
        Box::new(crate::fork_coord::HvfSignalPumpControl::new())
    }

    fn make_kicker(&self) -> Arc<dyn carrick_hal::VcpuRegistry> {
        Arc::new(crate::vcpu_kick::VcpuKicker::new())
    }

    fn make_timer_delivery(
        &self,
        _kicker: Arc<dyn carrick_hal::VcpuRegistry>,
        _main_tid: ThreadId,
    ) -> Arc<dyn carrick_hal::TimerDelivery> {
        // HVF arms an EVFILT_TIMER on the pump kqueue and owns delivery; only a
        // pump-less fork child falls back to the shared wall-clock thread.
        Arc::new(carrick_vmm_hvf::timer_delivery::HvfTimerDelivery)
    }

    fn make_signal_arrival(
        &self,
        _kicker: &Arc<dyn carrick_hal::VcpuRegistry>,
        _platform_futex: &Arc<dyn carrick_hal::PlatformFutex>,
    ) -> Arc<dyn carrick_hal::SignalArrival> {
        // HVF's kqueue-pump wake (per-thread waiter wakes, xsig ring, child-exit
        // watches) — NOT the generic kick+futex arrival.
        Arc::new(crate::signal_arrival::HvfSignalArrival)
    }

    fn pre_loop_setup(&self) -> Box<dyn std::any::Any> {
        carrick_vmm_hvf::host_signal::install_default_handlers();
        Box::new(carrick_kernel::host_tty::TermiosRestoreGuard::new())
    }
}

/// Thin wrapper over the shared [`crate::threaded_loop::run_threaded_loop`] with
/// [`HvfHostBackend`] — the macOS twin of `run_threaded_kvm_loop` (F3). The shared
/// loop owns the scaffold (thread registry, root-pid + child-CPU table, PID-ns
/// fallback, M:N scheduler, `KernelState`, the persistent HVPatch job launch,
/// result assembly); only HVF's host trait-objects differ, and those are
/// `HvfHostBackend`.
fn run_threaded_hvf_loop(
    trap: HvfTrapEngine,
    dispatcher: SyscallDispatcher,
    max_traps: usize,
    carrier: &crate::carrier::CarrierRuntime,
) -> crate::threaded_loop::ThreadedLoopCompletion {
    crate::threaded_loop::run_threaded_loop(trap, dispatcher, HvfHostBackend, max_traps, carrier)
}

/// Placeholder `AT_BASE` value for a Rosetta-redirected *dynamic* x86_64 target.
/// carrick loads the static `rosetta` interpreter as the image, so the auxv it
/// builds has no AT_BASE. A *dynamic* x86 target needs one present so Apple's
/// Rosetta emits AT_BASE in the inner x86 auxv — filled with the real
/// ld-musl/ld-linux base Rosetta maps (carrick can't know that address; Rosetta
/// chooses it and overwrites this value). It only needs to be a present,
/// non-zero, page-aligned slot. Without it, musl's dynamic linker null-derefs at
/// startup (glibc's self-locates, so glibc-dynamic tolerated the gap).
pub(crate) const ROSETTA_AT_BASE_PLACEHOLDER: u64 = 0x10_0000_0000;

/// Inspect raw ELF bytes about to be loaded into the guest. If they describe an
/// x86_64 binary, rewrite the load to run Apple's Rosetta 2 interpreter instead
/// — exactly as Linux `binfmt_misc` redirects a foreign-arch binary to its
/// registered interpreter:
///
///   argv = [`<rosetta>`, `<target>`, `<original argv[1..]>`]
///
/// Returns:
///
/// - `None`         — the binary is AArch64 (or not an ELF we recognise); the
///   caller proceeds with the original bytes/argv.
/// - `Some(Ok(..))` — the binary is x86_64; `(rosetta_bytes, new_argv)`.
/// - `Some(Err(e))` — the binary is x86_64 but Rosetta isn't readable on this
///   host (`-errno` for the caller to surface).
///
/// Rosetta itself is statically linked, so the AddressSpace loader never needs
/// to resolve a PT_INTERP for it from the guest VFS.
/// Outcome of redirecting an x86_64 target through Apple's Rosetta interpreter.
pub(crate) struct RosettaRedirect {
    /// Bytes of the `rosetta` interpreter to load as the guest image.
    pub interpreter_bytes: Vec<u8>,
    /// argv to hand the interpreter: `[program argv0, target, args…]`.
    pub argv: Vec<Vec<u8>>,
    /// Whether the x86_64 target is dynamically linked (has a `PT_INTERP`). A
    /// dynamic target needs an `AT_BASE` auxv entry in the auxv carrick hands
    /// Rosetta, so Rosetta emits AT_BASE — filled with the real ld-musl/ld-linux
    /// base it maps — in the inner x86 auxv. Without it musl's dynamic linker
    /// null-derefs (glibc's self-locates, so it tolerated the gap). A static
    /// target must NOT get AT_BASE, matching Linux. See `with_auxv_base`.
    pub target_is_dynamic: bool,
}

pub(crate) fn maybe_redirect_to_rosetta<A: AsRef<[u8]>>(
    target_path: &str,
    target_bytes: &[u8],
    // argv items are opaque bytes (Linux ABI); accept String (initial entry)
    // or Vec<u8> (execve) and always return the byte form.
    argv: &[A],
) -> Option<Result<RosettaRedirect, LinuxErrno>> {
    use crate::linux_abi::LINUX_ENOENT;

    // Consult the binfmt_misc registry (magic/mask). A native (aarch64) or
    // non-ELF binary matches nothing and runs directly.
    let _registration = crate::binfmt::match_registration(target_bytes)?;

    crate::probes::execve_argv("rosetta-redirect", &[target_path.as_bytes().to_vec()]);

    let rosetta_bytes = match carrick_kernel::dispatch::rosetta::rosetta_binary_bytes() {
        Some(b) => b.to_vec(),
        None => return Some(Err(LINUX_ENOENT)),
    };

    // A PT_INTERP means the x86 target is dynamically linked and needs an AT_BASE
    // slot in the auxv carrick hands Rosetta (see ROSETTA_AT_BASE_PLACEHOLDER).
    let target_is_dynamic = crate::elf::inspect_elf_bytes(target_bytes)
        .ok()
        .is_some_and(|m| m.interpreter.is_some());

    let orig_argv: Vec<Vec<u8>> = argv.iter().map(|a| a.as_ref().to_vec()).collect();
    Some(Ok(RosettaRedirect {
        interpreter_bytes: rosetta_bytes,
        // The registration is `P` (preserve argv[0]); `rosetta_argv` builds the
        // form Apple's rosetta requires (argv[0] passed through, target at argv[1]).
        argv: rosetta_argv(target_path, &orig_argv),
        target_is_dynamic,
    }))
}

/// Build the argv carrick hands the loaded Apple Rosetta interpreter for an
/// x86_64 target. Apple's `rosetta` consumes `argv[1]` as the binary to
/// translate and presents the program with `argv = [argv[0], argv[2..]]` — i.e.
/// it passes OUR `argv[0]` straight through as the *program's* `argv[0]`. So
/// `argv[0]` MUST be the program's original `argv[0]`, not the interpreter path:
/// a multi-call binary (coreutils/busybox, which dispatch on `argv[0]`) otherwise
/// sees "rosetta" and fails ("coreutils: unknown program 'rosetta'"). Standalone
/// binaries ignore `argv[0]`, which is why glibc programs worked regardless.
///
/// Layout: `[<orig argv[0]>, <target>, <orig argv[1..]>]`. With no original argv
/// (should not happen for an execve), fall back to the target path as `argv[0]`.
fn rosetta_argv(target_path: &str, orig_argv: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut new_argv: Vec<Vec<u8>> = Vec::with_capacity(orig_argv.len() + 1);
    new_argv.push(
        orig_argv
            .first()
            .cloned()
            .unwrap_or_else(|| target_path.as_bytes().to_vec()),
    );
    new_argv.push(target_path.as_bytes().to_vec());
    new_argv.extend(orig_argv.iter().skip(1).cloned());
    new_argv
}

/// Build the `RuntimeError` for "this is an x86_64 binary but Rosetta 2 is not
/// available on the host" — surfaced from the initial-load call sites (the
/// execve path returns the bare `-errno` instead).
fn rosetta_unavailable(errno: LinuxErrno, path: &str) -> RuntimeError {
    let errno = errno.get();
    RuntimeError::FsBackend(anyhow::anyhow!(
        "{path}: x86_64 binary requires Apple Rosetta 2 at {ROSETTA_INTERPRETER} \
         (errno {errno}); is Rosetta installed for Linux? \
         `softwareupdate --install-rosetta`"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_rootfs_debug_entry_requires_typed_arm_policy() {
        type PolicyEntry = fn(
            PathBuf,
            &RootFs,
            SyscallDispatcher,
            Vec<String>,
            Vec<String>,
            usize,
            Option<&PathBuf>,
            carrick_spec::ArmRingFirst,
        ) -> Result<RunResult, RuntimeError>;
        let _entry: PolicyEntry = run_rootfs_elf_with_hvf_args_and_dispatcher_debug;
    }

    #[cfg(feature = "syscall-shim")]
    struct ContinueInterceptor;

    #[cfg(feature = "syscall-shim")]
    impl carrick_kernel::observe::SyscallInterceptor for ContinueInterceptor {
        fn intercept(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::InterceptedSyscall<'_>,
        ) -> carrick_kernel::observe::InterceptAction {
            carrick_kernel::observe::InterceptAction::Continue
        }
    }

    #[cfg(feature = "syscall-shim")]
    struct RequiredObserver;

    #[cfg(feature = "syscall-shim")]
    impl carrick_kernel::observe::SyscallObserver for RequiredObserver {
        fn wants_fast_path_visibility(&self) -> carrick_kernel::observe::FastPathVisibility {
            carrick_kernel::observe::FastPathVisibility::Required
        }
    }

    #[cfg(feature = "syscall-shim")]
    fn image_region(image: &AddressSpace, start: u64) -> &[u8] {
        image
            .regions()
            .iter()
            .find(|region| region.start == start)
            .expect("required image region")
            .bytes()
    }

    #[cfg(feature = "syscall-shim")]
    #[test]
    fn interceptor_initial_image_preserves_closed_identity_page() {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_interceptor(std::sync::Arc::new(ContinueInterceptor));
        let raw = AddressSpace::from_regions(0x4000, Vec::new()).expect("raw image");

        let mut image = finalize_hvf_initial_image(raw, &dispatcher, false)
            .expect("interceptor-bearing initial image");
        let context = dispatcher
            .capture_one_task_context()
            .expect("initial task context");
        stamp_identity_page(&mut image, &dispatcher, &context)
            .expect("closed identity page remains stampable");

        let identity = image_region(&image, carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE);
        let gate = usize::try_from(carrick_mem::memory::IDENTITY_OFF_SHIM_ENABLED)
            .expect("identity gate offset");
        assert_eq!(&identity[gate..gate + 4], &0_u32.to_le_bytes());

        let vdso = image_region(&image, carrick_mem::vdso::LINUX_VDSO_BASE);
        let no_fastpaths = carrick_mem::vdso::vdso_image_bytes_without_fastpaths();
        assert_eq!(&vdso[..no_fastpaths.len()], no_fastpaths.as_slice());
    }

    #[cfg(feature = "syscall-shim")]
    #[test]
    fn observer_initial_image_preserves_closed_identity_page_without_interceptor() {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(std::sync::Arc::new(RequiredObserver));
        assert!(dispatcher.interceptors().is_none());
        let raw = AddressSpace::from_regions(0x4000, Vec::new()).expect("raw image");

        let mut image = finalize_hvf_initial_image(raw, &dispatcher, false)
            .expect("observer-visible initial image");
        let context = dispatcher
            .capture_one_task_context()
            .expect("initial task context");
        stamp_identity_page(&mut image, &dispatcher, &context)
            .expect("closed observer identity page remains stampable");

        let identity = image_region(&image, carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE);
        let gate = usize::try_from(carrick_mem::memory::IDENTITY_OFF_SHIM_ENABLED)
            .expect("identity gate offset");
        assert_eq!(&identity[gate..gate + 4], &0_u32.to_le_bytes());
    }

    #[cfg(feature = "syscall-shim")]
    #[test]
    fn carrier_vector_page_is_identical_across_fast_path_visibility_policies() {
        let unrestricted = SyscallDispatcher::new();
        let mut observed = SyscallDispatcher::new();
        observed.install_observer(std::sync::Arc::new(RequiredObserver));
        let raw = || AddressSpace::from_regions(0x4000, Vec::new()).expect("raw image");
        let fast =
            finalize_hvf_initial_image(raw(), &unrestricted, false).expect("unrestricted image");
        let visible =
            finalize_hvf_initial_image(raw(), &observed, true).expect("observer-visible image");

        assert_eq!(
            image_region(&fast, carrick_mem::memory::LINUX_EL1_VECTORS_BASE),
            image_region(&visible, carrick_mem::memory::LINUX_EL1_VECTORS_BASE),
            "carrier-wide vector code must not encode per-container visibility"
        );
    }

    #[cfg(feature = "syscall-shim")]
    #[test]
    fn unrestricted_initial_image_preserves_fastpaths() {
        use carrick_hal::GuestArch as _;

        type HvfArch = <HvfTrapEngine as carrick_hal::ThreadedEngine>::Arch;
        let dispatcher = SyscallDispatcher::new();
        let raw = AddressSpace::from_regions(0x4000, Vec::new()).expect("raw image");
        let image = finalize_hvf_initial_image(raw, &dispatcher, false)
            .expect("unrestricted initial image");

        image_region(&image, carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE);
        let clock_stub = image
            .regions()
            .iter()
            .find(|region| region.start == carrick_mem::memory::LINUX_EL0_CLOCK_STUB_BASE)
            .expect("production image must install the raw-clock EL0 transport");
        assert!(clock_stub.perms.read);
        assert!(!clock_stub.perms.write);
        assert!(clock_stub.perms.execute);
        let vdso = image_region(&image, carrick_mem::vdso::LINUX_VDSO_BASE);
        assert_eq!(&vdso[..HvfArch::vdso_bytes().len()], HvfArch::vdso_bytes());
    }

    #[test]
    fn namespace_supervisor_launch_surface_is_deleted() {
        let runtime_source = include_str!("runtime.rs");
        let execute_source = include_str!("execute.rs");
        let pid_source = include_str!("../../carrick-kernel/src/namespace/pid.rs");
        let namespace_source = include_str!("../../carrick-kernel/src/namespace/mod.rs");

        for forbidden in [
            ["Supervisor", "Role"].concat(),
            ["maybe_fork_ns_", "supervisor"].concat(),
        ] {
            assert!(
                !runtime_source.contains(&forbidden),
                "runtime launch must not retain namespace-supervisor surface `{forbidden}`"
            );
        }
        let launch_source = runtime_source
            .split("fn run_address_space_with_hvf_and_dispatcher")
            .nth(1)
            .and_then(|tail| {
                tail.split("/// Install the macOS/HVF AArch64 syscall transport")
                    .next()
            })
            .expect("HVPatch runtime launch source");
        assert!(
            !launch_source.contains(&["libc::", "fork"].concat()),
            "HVPatch runtime launch must not create a host process"
        );
        for forbidden in [
            "request_supervisor",
            "supervisor_requested",
            "REG_PIPE_WRITE",
            "set_reg_pipe_write",
            "notify_registration",
        ] {
            assert!(
                !execute_source.contains(forbidden) && !pid_source.contains(forbidden),
                "carrier-only PID placement must delete {forbidden}"
            );
        }
        assert!(
            !namespace_source.contains("pub mod supervisor"),
            "carrier-only namespace module must not compile the retired supervisor"
        );
        assert!(
            !std::path::Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../carrick-kernel/src/namespace/supervisor.rs"
            ))
            .exists(),
            "retired namespace supervisor implementation must stay deleted"
        );
    }

    #[test]
    fn setup_failure_has_one_vm_teardown_and_runtime_error_artifact() {
        let ledger = std::sync::Arc::new(crate::vm_lifecycle::VmLifecycleLedger::default());
        ledger.record_raw(0, 0);
        ledger.record_raw(1, 0);
        let destroy_count = std::cell::Cell::new(0_u32);
        let terminal_count = std::cell::Cell::new(0_u32);
        let publication_count = std::cell::Cell::new(0_u32);

        let destroy_ledger = std::sync::Arc::clone(&ledger);
        let terminal_ledger = std::sync::Arc::clone(&ledger);
        let publication_ledger = std::sync::Arc::clone(&ledger);
        let result = finalize_persistent_hvf_run(
            Err(RuntimeError::Unsupported(
                "deterministic post-vCPU setup failure".to_owned(),
            )),
            || {
                destroy_count.set(destroy_count.get() + 1);
                destroy_ledger.record_raw(2, -1);
                destroy_ledger.record_raw(3, -1);
                Ok(())
            },
            |terminal| {
                terminal_count.set(terminal_count.get() + 1);
                terminal_ledger.record_terminal(terminal);
            },
            |run| {
                assert!(run.is_err());
                publication_count.set(publication_count.get() + 1);
                let digest = "00".repeat(32);
                let bytes = crate::vm_lifecycle::render_completed_artifact(
                    &publication_ledger.snapshot(),
                    digest.clone(),
                    digest.clone(),
                    digest.clone(),
                    digest,
                )
                .map_err(|error| RuntimeError::Unsupported(error.to_string()))?;
                let summary = crate::vm_lifecycle::validate_artifact(&bytes)
                    .map_err(|error| RuntimeError::Unsupported(error.to_string()))?;
                assert!(matches!(
                    summary.terminal,
                    crate::vm_lifecycle::VmRunTerminalOutcome::RuntimeError
                ));
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(destroy_count.get(), 1);
        assert_eq!(terminal_count.get(), 1);
        assert_eq!(publication_count.get(), 1);
    }

    fn rootfs_with(files: &[(&str, &[u8])]) -> carrick_vfs::rootfs::RootFs {
        let mut b = tar::Builder::new(Vec::new());
        for (path, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_mode(0o755);
            h.set_size(data.len() as u64);
            b.append_data(&mut h, path, *data).unwrap();
        }
        let bytes = b.into_inner().unwrap();
        carrick_vfs::rootfs::RootFs::from_layers(std::iter::once(
            carrick_vfs::rootfs::LayerSource::Tar(bytes),
        ))
        .unwrap()
    }

    #[test]
    fn entrypoint_path_search_resolves_bare_command_like_execvp() {
        // Docker accepts a bare entrypoint command and PATH-resolves it; `env`
        // lives ONLY in /usr/bin, so finding it proves a real $PATH walk.
        let rootfs = rootfs_with(&[("bin/ls", b"\x7fELFx"), ("usr/bin/env", b"\x7fELFx")]);
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        let env = vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_string()];

        // Bare names resolve to the first PATH dir that has them.
        assert_eq!(
            carrick_kernel::exec_helpers::resolve_entrypoint_path("ls", &env, &dispatcher),
            "/bin/ls"
        );
        assert_eq!(
            carrick_kernel::exec_helpers::resolve_entrypoint_path("env", &env, &dispatcher),
            "/usr/bin/env"
        );
        // A path containing '/' is returned unchanged (execve, not execvp).
        assert_eq!(
            carrick_kernel::exec_helpers::resolve_entrypoint_path("/sbin/foo", &env, &dispatcher),
            "/sbin/foo"
        );
        assert_eq!(
            carrick_kernel::exec_helpers::resolve_entrypoint_path("./x", &env, &dispatcher),
            "./x"
        );
        // Not found anywhere on PATH → keep the bare name (so the load error names it).
        assert_eq!(
            carrick_kernel::exec_helpers::resolve_entrypoint_path("nope", &env, &dispatcher),
            "nope"
        );
        // No PATH in env → fall back to the standard default set (covers /usr/bin).
        assert_eq!(
            carrick_kernel::exec_helpers::resolve_entrypoint_path("env", &[], &dispatcher),
            "/usr/bin/env"
        );
    }

    #[test]
    fn entrypoint_program_resolves_shebang_to_interpreter() {
        // A script entrypoint (`#!/bin/sh`) must load its INTERPRETER with the
        // script spliced into argv — Docker / execve(2) semantics — instead of
        // being handed to the ELF loader as "not an ELF binary".
        // (`carrick run --entrypoint <script>`.)
        let rootfs = rootfs_with(&[
            ("entry.sh", b"#!/bin/sh\necho hi\n"),
            ("bin/sh", b"\x7fELFx"),
        ]);
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);

        let (path, argv) = carrick_kernel::exec_helpers::resolve_entrypoint_program(
            "/entry.sh",
            &[],
            vec![b"/entry.sh".to_vec(), b"arg1".to_vec()],
            &dispatcher,
        )
        .expect("entrypoint program resolves");

        assert_eq!(path, "/bin/sh");
        assert_eq!(
            argv,
            vec![b"/bin/sh".to_vec(), b"/entry.sh".to_vec(), b"arg1".to_vec(),]
        );
    }

    #[test]
    fn entrypoint_program_passes_through_plain_elf() {
        // A normal ELF entrypoint is unchanged (no shebang, no argv splice).
        let rootfs = rootfs_with(&[("bin/true", b"\x7fELFx")]);
        let dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        let (path, argv) = carrick_kernel::exec_helpers::resolve_entrypoint_program(
            "/bin/true",
            &[],
            vec![b"/bin/true".to_vec()],
            &dispatcher,
        )
        .expect("resolve");
        assert_eq!(path, "/bin/true");
        assert_eq!(argv, vec![b"/bin/true".to_vec()]);
    }

    // `vdso_debug_control_is_opt_out` moved to `carrick_kernel::vdso_policy` with the
    // code it tests.

    #[test]
    fn hardware_tso_debug_control_only_suppresses_requested_tso() {
        assert!(hardware_tso_for_debug_from_env(true, None));
        assert!(hardware_tso_for_debug_from_env(true, Some("0")));
        assert!(hardware_tso_for_debug_from_env(true, Some("false")));
        assert!(!hardware_tso_for_debug_from_env(true, Some("1")));
        assert!(!hardware_tso_for_debug_from_env(true, Some("true")));
        assert!(!hardware_tso_for_debug_from_env(true, Some("yes")));
        assert!(!hardware_tso_for_debug_from_env(true, Some("on")));
        assert!(!hardware_tso_for_debug_from_env(false, None));
        assert!(!hardware_tso_for_debug_from_env(false, Some("1")));
    }
}

#[cfg(test)]
mod rosetta_tests {
    use super::*;

    /// Minimal goblin-parseable ELF64 header with the given `e_machine`. No
    /// program headers needed — `inspect_elf_bytes` only reads the header.
    fn synthetic_elf(e_machine: u16) -> Vec<u8> {
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf
    }

    /// Synthetic *dynamic* x86_64 ELF: a 64-byte header plus one `PT_INTERP`
    /// program header pointing at an interpreter string, so `inspect_elf_bytes`
    /// reports `interpreter.is_some()` (the signal a target needs `AT_BASE`).
    fn synthetic_dynamic_x86_elf() -> Vec<u8> {
        const PT_INTERP: u32 = 3;
        let interp = b"/lib/ld-musl-x86_64.so.1\0";
        let ph_off = 64u64; // program headers immediately follow the ELF header
        let interp_off = 64 + 56; // one 56-byte phdr, then the interp string
        let mut elf = vec![0u8; interp_off + interp.len()];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        elf[32..40].copy_from_slice(&ph_off.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = ph_off as usize;
        elf[ph..ph + 4].copy_from_slice(&PT_INTERP.to_le_bytes()); // p_type
        elf[ph + 8..ph + 16].copy_from_slice(&(interp_off as u64).to_le_bytes()); // p_offset
        elf[ph + 32..ph + 40].copy_from_slice(&(interp.len() as u64).to_le_bytes()); // p_filesz
        elf[interp_off..].copy_from_slice(interp);
        elf
    }

    const EM_AARCH64: u16 = 183;
    const EM_X86_64: u16 = 62;

    #[test]
    fn aarch64_binary_is_not_redirected() {
        let elf = synthetic_elf(EM_AARCH64);
        let argv = vec!["/bin/sh".to_string(), "-c".to_string()];
        assert!(maybe_redirect_to_rosetta("/bin/sh", &elf, &argv).is_none());
    }

    #[test]
    fn non_elf_is_not_redirected() {
        let not_elf = b"#!/bin/sh\necho hi\n";
        let argv = vec!["/script".to_string()];
        assert!(maybe_redirect_to_rosetta("/script", not_elf, &argv).is_none());
    }

    #[test]
    fn rosetta_argv_passes_program_argv0_through_not_the_interpreter() {
        // Pure argv construction — no Rosetta install needed, so the assertion
        // always runs. bash exec'ing a coreutils multi-call symlink resolves the
        // target to the real binary (/usr/bin/coreutils) but passes argv[0]="ls".
        // Apple's `rosetta` consumes argv[1] as the binary and presents the
        // program with argv = [argv[0], argv[2..]], so argv[0] MUST be "ls" — not
        // the interpreter — or the multi-call binary dispatches on "rosetta" and
        // errors ("coreutils: unknown program 'rosetta'"). Regression for that.
        let got = rosetta_argv("/usr/bin/coreutils", &[b"ls".to_vec(), b"-l".to_vec()]);
        assert_eq!(
            got,
            vec![
                b"ls".to_vec(),                 // program argv[0], passed through
                b"/usr/bin/coreutils".to_vec(), // the x86 binary for Rosetta (argv[1])
                b"-l".to_vec(),                 // program argv[1..]
            ]
        );
        assert_ne!(
            got[0],
            ROSETTA_INTERPRETER.as_bytes(),
            "argv[0] must be the program's argv0, never the interpreter path"
        );
    }

    #[test]
    fn x86_64_binary_redirects_to_rosetta_preserving_program_argv0() {
        let elf = synthetic_elf(EM_X86_64);
        let argv = vec!["uname".to_string(), "-m".to_string()];
        match maybe_redirect_to_rosetta("/usr/bin/uname", &elf, &argv) {
            // Rosetta installed: load is rewritten to Rosetta; argv[0] preserved.
            Some(Ok(redirect)) => {
                assert!(redirect.interpreter_bytes.starts_with(b"\x7fELF"));
                assert_eq!(
                    redirect.argv,
                    vec![
                        b"uname".to_vec(),          // program argv[0] (NOT the interpreter)
                        b"/usr/bin/uname".to_vec(), // x86 binary for Rosetta
                        b"-m".to_vec(),
                    ]
                );
            }
            // No Rosetta on this host: detected as x86_64 but unavailable.
            Some(Err(errno)) => assert_eq!(errno, crate::linux_abi::LINUX_ENOENT),
            None => panic!("x86_64 ELF must be detected for redirect"),
        }
    }

    #[test]
    fn dynamic_x86_64_target_is_flagged_so_rosetta_gets_at_base() {
        // A dynamic x86_64 target (has PT_INTERP) must be reported as dynamic so
        // the loader adds AT_BASE to the auxv it hands Rosetta. Without AT_BASE,
        // Rosetta omits it from the inner x86 auxv and musl's dynamic linker
        // null-derefs at startup (alpine `/bin/uname` exited 139 / SIGSEGV).
        // glibc's ld self-locates, which is why glibc-dynamic targets worked.
        let dynamic = synthetic_dynamic_x86_elf();
        let argv = vec!["uname".to_string()];
        match maybe_redirect_to_rosetta("/bin/uname", &dynamic, &argv) {
            Some(Ok(redirect)) => assert!(
                redirect.target_is_dynamic,
                "a PT_INTERP x86_64 target must be flagged dynamic so AT_BASE is added"
            ),
            // No Rosetta installed: detection still ran (it precedes the rosetta
            // read), but the redirect short-circuits to ENOENT before the flag.
            Some(Err(errno)) => assert_eq!(errno, crate::linux_abi::LINUX_ENOENT),
            None => panic!("x86_64 ELF must be detected for redirect"),
        }
    }

    #[test]
    fn static_x86_64_target_is_not_flagged_dynamic() {
        // A static x86_64 target (no PT_INTERP) must NOT be flagged: Linux omits
        // AT_BASE for static binaries, and a bogus AT_BASE with no interpreter to
        // overwrite it would mislead the translated program.
        let static_elf = synthetic_elf(EM_X86_64);
        let argv = vec!["prog".to_string()];
        match maybe_redirect_to_rosetta("/bin/prog", &static_elf, &argv) {
            Some(Ok(redirect)) => assert!(
                !redirect.target_is_dynamic,
                "a static x86_64 target must NOT be flagged dynamic"
            ),
            Some(Err(errno)) => assert_eq!(errno, crate::linux_abi::LINUX_ENOENT),
            None => panic!("x86_64 ELF must be detected for redirect"),
        }
    }

    #[test]
    fn rosetta_license_blob_is_sourced_from_binary_if_present() {
        // When Rosetta is installed, the licence blob is the NUL-terminated
        // verification string read live from its binary (never embedded here).
        if let Some(blob) = carrick_kernel::dispatch::rosetta::rosetta_license_blob() {
            assert!(blob.starts_with(b"Our hard work"));
            assert_eq!(blob.last(), Some(&0u8), "blob must end at the NUL");
        }
    }
}
