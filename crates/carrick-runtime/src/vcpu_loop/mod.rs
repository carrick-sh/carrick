#![cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! The multi-threaded vCPU run loop, hoisted out of the macOS-only `runtime`
//! module and made generic over [`carrick_hal::ThreadedEngine`].
//!
//! # One host thread + one vCPU per guest thread
//!
//! Carrick binds one host thread and one engine vCPU to each guest thread, all
//! sharing ONE process VM (stage-2 mappings are visible to every vCPU). The MAIN
//! guest thread enters `run_vcpu_until_exit`; a thread-creating `clone(2)`
//! spawns a sibling host thread that builds its own vCPU in the same VM and runs
//! the same function (`ThreadRuntimeState::spawn_clone_thread`).
//!
//! Shared kernel-half state lives behind [`KernelState`] (an `Arc`, each
//! subsystem internally synchronised). The engine-specific lifecycle — kick,
//! fork/exec VM surgery, per-thread materialisation, the private/shared futex
//! backend — is reached only through the [`carrick_hal`] traits
//! ([`ThreadedEngine`], [`VcpuRegistry`], [`PlatformFutex`],
//! [`SignalPumpControl`]), so this module names no concrete backend.
//!
//! # The two futex paths (the key seam)
//!
//! The loop threads BOTH a CONCRETE `Arc<carrick_thread::thread::FutexTable>`
//! (the process-private futex table, used UNCHANGED by `dispatch_threaded` and
//! `ThreadRuntimeState::complete_futex_wait` so the generation-snapshot
//! lost-wake handshake stays byte-identical) AND an object-safe
//! `Arc<dyn PlatformFutex>` (used only for the SHARED-futex ops and the
//! signal-pending notifications, which differ HVF-ulock vs KVM-`SYS_futex`). On
//! HVF the `PlatformFutex` wraps the SAME `FutexTable`, so they stay consistent.
//!
//! # Fork / page-table-edit stop-the-world
//!
//! See the original prose in `runtime.rs`: a guest `fork(2)` from a
//! multithreaded guest quiesces every other live vCPU at its lock-safe run-loop
//! top (`ThreadRuntimeState::handle_fork`); a stage-1 page-table edit is a
//! lighter Pause-Modify-Resume that keeps every vCPU alive
//! (`ThreadRuntimeState::pt_pause`). The `in_guest` ↔ `quiescing` Dekker
//! handshake (SeqCst on both sides) is preserved verbatim in
//! `run_vcpu_until_exit`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use carrick_fatal::carrick_fatal;
use parking_lot::{Condvar, Mutex};

use carrick_hal::{PlatformFutex, SignalPumpControl, ThreadedEngine, VcpuRegistry};

use crate::compat::CompatReporter;
use crate::linux_abi::LinuxErrno;
use crate::memory::AddressSpace;
use crate::thread::{FutexTable, ThreadId, ThreadRegistry};
use crate::trap::{SyscallTrap, TrapError};
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
use carrick_kernel::dispatch::CurrentMmMemory;
use carrick_kernel::dispatch::routing::{MutationDispatchRoute, OrdinaryDispatchRoute};
use carrick_kernel::dispatch::{
    DispatchError, DispatchOutcome, PreparedDispatch, PreparedSyscall, SyscallCompletionToken,
    SyscallDispatcher, SyscallRequest, ThreadCtx,
};
use carrick_kernel::kernel::continuation::{BlockingDispatchSplit, NonBlockingDispatchOutcome};
use carrick_kernel::kernel::{CarrierProcess, KernelContext};
use carrick_kernel::run_result::{RunResult, RuntimeError};

pub mod continuation;
pub mod executor;
mod fd_ceiling;
mod owner_wait;
#[cfg(all(test, feature = "loom"))]
mod owner_wait_loom;
#[cfg(all(test, feature = "loom"))]
mod terminal_clear_loom;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
type HvfPersistentCarrier = carrick_vmm_hvf::hvf_aarch64_engine::HvfAarch64Vmm;

mod thread_adoption;
mod thread_lifecycle;

pub(crate) mod memory;
#[cfg(test)]
pub(crate) mod native_probe;
#[cfg(feature = "platform-macos")]
pub(crate) use memory::apply_image_proc_state;
pub(crate) use memory::{
    KernelFrameCowAuthority, RefuseAliasInstallSpec, apply_alias_frame_inventory,
    refuse_alias_install, requires_no_unwind_host_exit, stamp_ns_visible_guest_tid,
    syscall_edits_stage1,
};
#[cfg(test)]
pub(crate) use memory::{
    fixed_frame_cow_owner_inventory_for_test, kernel_frame_cow_authority_for_test,
};

// ---------------------------------------------------------------------------
// NON-engine helpers the generic loop calls.
//
// On macOS these live in `crate::runtime::exec`: `load_execve_image` builds the
// HVF AddressSpace, and the no-unwind forked-child death paths flush stdio +
// `_exit`/`raise`. The generic loop reaches them through this thin shim.
//
// On the non-macOS (Linux/KVM) build the generic `run_vcpu_until_exit` IS now
// instantiated (`run_threaded_kvm_loop`, Task 7), so the child-shutdown /
// signal-death helpers below are REAL portable-libc implementations — NOT
// `unreachable!()`. Only `load_execve_image` (HVF image builder) and
// `hardware_tso_for_debug` (Apple TSO) remain macOS-only stubs.
// ---------------------------------------------------------------------------
#[cfg(feature = "platform-macos")]
use crate::runtime::exec::{forked_child_die_by_signal, load_execve_image, stop_by_signal};
#[cfg(feature = "platform-macos")]
use crate::runtime::hardware_tso_for_debug;

/// Attach the architecture-appropriate VMM vDSO after sealing the live
/// dispatcher's fast-path visibility. Carrick has no x86_64 no-fastpaths vDSO
/// image yet, so the fail-closed x86 choice is to omit AT_SYSINFO_EHDR and the
/// mapping entirely; libc then uses ordinary syscalls. AArch64 retains the
/// existing no-fastpaths image because it still provides rt_sigreturn.
#[cfg(any(
    test,
    feature = "platform-linux",
    feature = "platform-freebsd",
    feature = "platform-netbsd"
))]
#[cfg(any(test, target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
fn with_vmm_vdso_for_dispatcher<A: carrick_hal::GuestArch>(
    image: AddressSpace,
    dispatcher: &SyscallDispatcher,
    requires_syscall_traps: bool,
) -> Result<AddressSpace, carrick_mem::memory::AddressSpaceError> {
    carrick_kernel::vdso_policy::with_vmm_vdso_for_clock::<A>(
        image,
        dispatcher.container().clock(),
        requires_syscall_traps || dispatcher.requires_syscall_traps(),
    )
}

// On the non-macOS (Linux/KVM) build the generic `run_vcpu_until_exit` IS now
// instantiated — `run_threaded_kvm_loop` (Phase 2 Task 7) drives it for
// fork/execve/threads/futex guests. So the forked-child shutdown and
// default-signal-death helpers must be REAL here, not `unreachable!()`: their
// bodies are portable libc (`_exit`, `raise`, `sigprocmask`) plus the
// cross-platform `crate::guest_cpu` shim and the carrier's `HostSignalBridge`, identical to
// the macOS versions in `crate::runtime::exec`. Without them a forked child that
// runs `exit_group`/dies-by-signal panics instead of `_exit`ing with the guest's
// code (the `shared-futex-fork` exit-5 bug: the child reached `_exit(7)` but the
// stub panicked, so the parent's `wait4` saw the wrong status).
//
// `load_execve_image` (HVF AddressSpace builder) and `hardware_tso_for_debug`
// (Apple TSO) stay genuinely macOS-only stubs — the KVM execve path builds its
// own image (Task 7d) and KVM has no Rosetta TSO toggle.
#[cfg(any(
    test,
    feature = "platform-linux",
    feature = "platform-freebsd",
    feature = "platform-netbsd"
))]
#[cfg(any(test, target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
#[cfg_attr(
    all(test, feature = "platform-macos"),
    allow(dead_code, unused_imports)
)]
#[allow(unused_variables, clippy::needless_pass_by_value)]
mod macos_helper_stubs {
    use super::{AddressSpace, SyscallDispatcher};

    fn execve_trace_filter() -> Option<Option<String>> {
        static FILTER: std::sync::OnceLock<Option<Option<String>>> = std::sync::OnceLock::new();
        FILTER
            .get_or_init(|| {
                std::env::var_os("CARRICK_EXECVE_TRACE").map(|value| {
                    let value = value.to_string_lossy();
                    if value.is_empty() || value == "1" {
                        None
                    } else {
                        Some(value.into_owned())
                    }
                })
            })
            .clone()
    }

    fn trace_execve(path: &str, args: std::fmt::Arguments<'_>) {
        let Some(filter) = execve_trace_filter() else {
            return;
        };
        if filter.as_ref().is_none_or(|needle| path.contains(needle)) {
            eprintln!("[EXECVE] {args}");
        }
    }

    /// KVM execve image builder — the Linux twin of `crate::runtime::exec::
    /// load_execve_image`. It resolves the target through the dispatcher's
    /// exec-file reader (overlay/rootfs first, then the host fs) and shebangs,
    /// then builds a KVM-flavored `AddressSpace`: ELF segments + vdso/auxv +
    /// the Linux initial stack, but NO syscall shim, NO Rosetta redirect, and NO
    /// EL0 trampoline / stage-1 tables / EL1 vectors (KVM's `execve_into` →
    /// `GuestRam::build_for_image` adds the sentinel-vector bring-up pages
    /// itself, mirroring `run_elf_real_dispatch`'s boot image). Returns `-errno`
    /// (as a positive `i32` Linux errno) on any load failure, exactly like the
    /// macOS twin, so the dispatcher reports the same execve(2) error to the guest.
    pub(super) fn load_execve_image(
        dispatcher: &SyscallDispatcher,
        path: &str,
        argv: Vec<Vec<u8>>,
        env: Vec<Vec<u8>>,
        requires_syscall_traps: bool,
    ) -> Result<AddressSpace, crate::linux_abi::LinuxErrno> {
        use crate::linux_abi::LINUX_ENOENT;
        let argv = if argv.is_empty() {
            vec![path.as_bytes().to_vec()]
        } else {
            argv
        };
        // Absolutize a relative target against the guest cwd, then resolve any
        // `#!` shebang to its interpreter via the shared cross-platform helper.
        let named_target = dispatcher.resolve_exec_path(path);
        // fanotify FAN_OPEN_EXEC, kept in step with the macOS twin in
        // `crate::runtime::exec::load_execve_image` so the two lanes report the
        // same events. (This lane has no `check_exec_target` gate, so the event
        // precedes validation here; a load failure below still aborts the exec.)
        dispatcher.fanotify_notify_exec(&named_target);
        let (path, argv) =
            carrick_kernel::exec_helpers::resolve_shebang(dispatcher, named_target.clone(), argv)?;
        if path != named_target {
            dispatcher.fanotify_notify_exec(&path);
        }
        trace_execve(&path, format_args!("load path={path}"));
        // Read the binary overlay-first. Fall back to the literal host fs ONLY
        // for a bare run-elf boot (host-staged target, no container fs). In a
        // container run the fallback is OFF, so a target absent from the rootfs
        // ENOENTs instead of silently loading the matching HOST binary (the
        // containment hole that loaded host glibc `/usr/bin/echo` into a musl
        // rootfs mid-execvp PATH search).
        let host_fallback = dispatcher.exec_host_fs_fallback();
        let host_read = |p: &str| -> Option<Vec<u8>> {
            if host_fallback {
                std::fs::read(p).ok()
            } else {
                None
            }
        };
        let raw_bytes = match dispatcher
            .read_exec_file(&path)
            .or_else(|| host_read(&path))
        {
            Some(bytes) => {
                trace_execve(
                    &path,
                    format_args!("main path={path} bytes={}", bytes.len()),
                );
                bytes
            }
            None => {
                trace_execve(&path, format_args!("main path={path} missing"));
                return Err(LINUX_ENOENT);
            }
        };
        // The ELF machine this lane accepts. The byte-based loader otherwise
        // defaults to EM_AARCH64 (the aarch64 KVM lane); the x86_64 lanes
        // (KVM-x86, bhyve) MUST pass EM_X86_64 or an x86_64 execve target is
        // rejected as a machine mismatch → the dispatcher reports ENOEXEC for
        // execve (trap-confirmed on the bhyve lane: a static-musl x86_64 execd
        // failed to load until the machine was threaded through). Resolve it from
        // the build target arch (the engine's GuestArch::elf_machine()).
        #[cfg(target_arch = "x86_64")]
        let machine = {
            use carrick_hal::guest_arch::GuestArch as _;
            carrick_hal::x8664_arch::X8664GuestArch::elf_machine()
        };
        #[cfg(not(target_arch = "x86_64"))]
        let machine = goblin::elf::header::EM_AARCH64;
        // Load the ELF, resolving a dynamic interpreter through the same reader.
        let raw = match AddressSpace::load_elf_bytes_with_reader_for(
            &raw_bytes,
            &|p| {
                let bytes = dispatcher.read_exec_file(p).or_else(|| host_read(p));
                match bytes.as_ref() {
                    Some(found) => {
                        trace_execve(&path, format_args!("interp path={p} bytes={}", found.len()));
                    }
                    None => trace_execve(&path, format_args!("interp path={p} missing")),
                }
                bytes
            },
            machine,
        ) {
            Ok(raw) => raw.with_main_file_path(path.clone()),
            Err(err) => {
                trace_execve(&path, format_args!("elf-load path={path} err={err:?}"));
                return Err(carrick_kernel::exec_helpers::exec_image_errno(err));
            }
        };
        // KVM boot-image shape: vdso (so AT_SYSINFO_EHDR resolves) + the Linux
        // initial stack (argc/argv/envp/auxv). `build_for_image` adds the
        // trampoline / page-tables / sentinel vectors. Matches the boot chain in
        // `run_elf_real_dispatch`. Per-ISA vDSO bytes come from the engine's
        // GuestArch; the x86_64 lanes now materialize the shared x86 clock vDSO
        // as well, so execve children do not fall back to real clock syscalls.
        #[cfg(all(
            target_os = "linux",
            feature = "platform-linux",
            target_arch = "aarch64"
        ))]
        let image = {
            type KvmArch = <carrick_vmm_kvm::KvmAarch64Engine as carrick_hal::ThreadedEngine>::Arch;
            let linux_page_size = dispatcher.linux_page_size();
            match super::with_vmm_vdso_for_dispatcher::<KvmArch>(
                raw,
                dispatcher,
                requires_syscall_traps,
            )
            .and_then(|a| a.with_linux_initial_stack_page_size(argv, env, linux_page_size))
            {
                Ok(image) => image,
                Err(err) => {
                    trace_execve(&path, format_args!("image-build path={path} err={err:?}"));
                    return Err(LINUX_ENOENT);
                }
            }
        };
        #[cfg(target_arch = "x86_64")]
        let image =
            {
                let linux_page_size = dispatcher.linux_page_size();
                match super::with_vmm_vdso_for_dispatcher::<
                carrick_hal::x8664_arch::X8664GuestArch,
            >(raw, dispatcher, requires_syscall_traps)
                .and_then(|a| a.with_linux_initial_stack_page_size(argv, env, linux_page_size))
            {
                Ok(image) => image,
                Err(err) => {
                    trace_execve(&path, format_args!("image-build path={path} err={err:?}"));
                    return Err(LINUX_ENOENT);
                }
            }
            };
        #[cfg(all(
            not(target_arch = "x86_64"),
            not(all(
                target_os = "linux",
                feature = "platform-linux",
                target_arch = "aarch64"
            ))
        ))]
        let image = raw
            .with_vdso_auxv(false)
            .with_linux_initial_stack_page_size(argv, env, dispatcher.linux_page_size())
            .map_err(|_| LINUX_ENOENT)?;
        Ok(image)
    }

    // The 5 forked-child/signal-stop helpers and the shebang pair are now in the
    // cross-platform `exec_helpers` module. Re-export them here under `pub(super)`
    // so the `use macos_helper_stubs::{…}` import at the bottom of this module
    // (line ~281) continues to resolve without change.
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
    pub(super) use carrick_kernel::exec_helpers::{forked_child_die_by_signal, stop_by_signal};

    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
    pub(super) fn hardware_tso_for_debug(_requested: bool) -> bool {
        unreachable!("Apple-Silicon hardware TSO toggle is HVF-only; KVM has no Rosetta TSO")
    }
}
#[cfg(any(
    feature = "platform-linux",
    feature = "platform-freebsd",
    feature = "platform-netbsd"
))]
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
use macos_helper_stubs::{forked_child_die_by_signal, hardware_tso_for_debug, stop_by_signal};

// ===================================================================
// Ownership-aligned submodules (Task A2). Each concern owns a disjoint file so
// the THREAD / SIGNAL / MEM / PROC agents do not collide. These are pure code
// moves: the `impl ThreadRuntimeState` methods and free fns below live in the
// submodules, re-exported here so every external `crate::vcpu_loop::X` path keeps
// resolving unchanged.
// ===================================================================
pub(crate) mod exec;
pub(crate) use exec::{
    AuthenticatedExecCompletionOrigin, ExecCompletionOrigin, PendingExecCompletionOwnership,
    SyscallCompletionOwnership,
};
pub(crate) mod quiesce;
mod signal;
mod signal_ingress_producer;
mod threads;
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) use threads::enroll_persistent_process_member;
pub(crate) use threads::{
    PersistentProcessMemberPublication, VcpuThreadHandle, VcpuThreadRegistry,
};

// The threaded loop owns its backend-specific fault resolution. Native Darwin
// reuses the architecture lowering and Linux signal-frame half below.
pub(crate) use signal::signal_progress_count;
use signal::{
    SignalRestartContext, deliver_fault_signal, deliver_pending_signal_with_restart,
    deliver_reserved_signal_with_restart, lower_el0_fault,
};
pub(crate) use signal::{
    reset_signal_progress_for_executor_boundary, signal_progress_is_zero_for_executor_boundary,
};
// Test-only consumer since the DSR translator (the lib-side caller) moved to
// the arch crate; the ESR decode itself lives in carrick_aarch64::esr and
// signal.rs re-exports it.
#[cfg(test)]
use signal::el0_debug_signal;

pub(crate) mod wait_wake;
pub(crate) use wait_wake::{
    ContainerJobReservation, HvpatchRuntimeDirectory, HvpatchTaskWaker, ProcessPhysicalRetirement,
};

pub(crate) mod terminal;
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) use terminal::ForkCloseAttempt;
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) use terminal::ProcessExitClaim;
pub(crate) use terminal::{
    CloneAdmissionChangeSubscription, CloneAdmissionGate, CloneAdmissionPermit, CloneEnrollment,
    ExecCloneAdmission, ExecTerminalHandoff, FatalSignalAuthority, FatalSignalRecord,
    ForkCloneAdmission, ProcessExitClaimReceipt, VcpuLoopOutcome, core_note_resume_pair,
    guest_visible_resume_pc, try_claim_persistent_process_exit_with,
};

pub(crate) mod outcome;
pub(crate) use outcome::{
    HvpatchExternalTerminalSettlement, HvpatchLoopResult, KernelAbortRecord, LIVENESS_CONFIRM,
    LIVENESS_POLL, ProcessGraphLiveness, assemble_run_result,
};
#[cfg(test)]
pub(crate) use outcome::{HvpatchLoopPoll, HvpatchLoopSuspension};

pub(crate) mod crash;
#[cfg(test)]
use crash::CrashLeaseDrainBudget;
pub(crate) mod lifecycle;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use lifecycle::ProcessChildBootstrap;
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) use lifecycle::bootstrap_hvpatch_process_child;
#[cfg(test)]
pub(crate) use lifecycle::install_hvpatch_process_failpoint;
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(in crate::vcpu_loop) use lifecycle::{
    HvpatchCloneBackendOps, HvpatchCloneThreadRequest, PersistentHvpatchCloneAttempt,
};
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) use lifecycle::{HvpatchProcessBackendOps, HvpatchProcessInventoryPreparation};

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) use lifecycle::{HvpatchProcessFailpoint, check_hvpatch_process_failpoint};

pub(crate) use crash::{CoreCaptureAttempt, CoreCaptureError, PreparedCorePublication};

/// Shared kernel-half state for the threaded loop: the syscall dispatcher, the
/// compat reporter, and the start-only signal-pump controller (held object-safe
/// so this is cross-platform).
pub(crate) struct KernelState {
    pub(crate) dispatcher: SyscallDispatcher,
    pub(crate) reporter: CompatReporter,
    pub(crate) signal_pump: Arc<dyn SignalPumpControl>,
    /// Per-backend signal ARRIVAL / wake mechanism (kicker+futex on KVM, the
    /// kqueue pump / self-pipe / xsig ring on HVF). The neutral pending STORE is
    /// carrick-signal-core; this is only how an async signal physically wakes a
    /// waiter. Held object-safe so the loop never names the concrete impl.
    pub(crate) signal_arrival: Arc<dyn carrick_hal::SignalArrival>,
    /// Present only for hvpatch: binds this kernel/dispatcher to one Linux
    /// process in the shared in-process process table.
    pub(crate) hvpatch_process: Option<crate::hvpatch::ProcessContext>,
    /// Process-local terminal teardown latch.  Unlike the legacy exec/fork
    /// globals, each hvpatch child owns a distinct `KernelState`, so this can
    /// stop clone admission without disturbing another process in the VM.
    process_exiting: std::sync::atomic::AtomicBool,
    /// Per-Linux-process fork pause for the shared-VM backend. The legacy
    /// barrier is host-process-global because it assumed one process per VM.
    process_fork_barrier: Option<Arc<crate::fork_quiesce::QuiesceBarrier>>,
    /// Issues crash-capture generations and broadcasts the one currently
    /// collecting. Sibling loops read it at their quiesce safe point.
    crash_capture: Option<Arc<carrick_kernel::kernel::CrashCaptureAuthority>>,
    /// Cross-layer thread-clone admission spans Kernel reservation through
    /// runtime registration, handle visibility, and child start.
    clone_admission: Arc<CloneAdmissionGate>,
    /// Runtime-only task-generation to wake-endpoint directory shared by every
    /// Linux process multiplexed in one HVPatch host process.
    hvpatch_runtime: Option<Arc<HvpatchRuntimeDirectory>>,
    /// Terminal result published by whichever HVPatch thread owns process
    /// teardown. The main loop consumes it after sibling-driven exit_group.
    process_terminal: Mutex<Option<Result<RunResult, String>>>,
    process_terminal_ready: Condvar,
    /// Exact physical completions for every logical thread enrolled when
    /// terminal clone admission closed. Outer process owners wait this receipt
    /// after logical publication, never from a persistent executor worker.
    process_physical_retirement: ProcessPhysicalRetirement,
    fatal_signal: FatalSignalAuthority,
    control_exec: Mutex<Option<carrick_kernel::kernel::control::ExecRuntime>>,
    external_exec: Mutex<Option<carrick_kernel::kernel::control::ExecWork>>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    native_exec_service: Mutex<NativeExecServiceState>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    native_exec_service_ready: Condvar,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
enum NativeExecServiceState {
    Pending(Result<Arc<crate::runtime::exec::NativeExecCapability>, crate::linux_abi::LinuxErrno>),
    Installing,
    Installed(carrick_vmm_hvf::metadata_grant::NativeExecServiceRegistration),
    Retired,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) enum NativeExecServiceAdmission<'a> {
    Install(NativeExecServiceInstaller<'a>),
    AlreadyInstalled,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) struct NativeExecServiceInstaller<'a> {
    kernel: &'a KernelState,
    capability: Arc<crate::runtime::exec::NativeExecCapability>,
    settled: bool,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl NativeExecServiceInstaller<'_> {
    pub(crate) fn capability(&self) -> Arc<crate::runtime::exec::NativeExecCapability> {
        Arc::clone(&self.capability)
    }

    pub(crate) fn complete(
        mut self,
        registration: carrick_vmm_hvf::metadata_grant::NativeExecServiceRegistration,
    ) -> Result<(), RuntimeError> {
        let mut state = self.kernel.native_exec_service.lock();
        if !matches!(*state, NativeExecServiceState::Installing) {
            return Err(RuntimeError::Configuration(
                "native exec service registration completed outside admission".to_owned(),
            ));
        }
        *state = NativeExecServiceState::Installed(registration);
        self.settled = true;
        self.kernel.native_exec_service_ready.notify_all();
        Ok(())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl Drop for NativeExecServiceInstaller<'_> {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let mut state = self.kernel.native_exec_service.lock();
        if matches!(*state, NativeExecServiceState::Installing) {
            *state = NativeExecServiceState::Retired;
        }
        self.kernel.native_exec_service_ready.notify_all();
    }
}

impl KernelState {
    pub(crate) fn new(
        dispatcher: SyscallDispatcher,
        signal_pump: Arc<dyn SignalPumpControl>,
        signal_arrival: Arc<dyn carrick_hal::SignalArrival>,
        hvpatch_process: Option<crate::hvpatch::ProcessContext>,
        inherited_hvpatch_runtime: Option<Arc<HvpatchRuntimeDirectory>>,
    ) -> Self {
        let process_fork_barrier = hvpatch_process.as_ref().map(|_| dispatcher.fork_quiesce());
        let crash_capture = hvpatch_process
            .as_ref()
            .map(|_| Arc::new(carrick_kernel::kernel::CrashCaptureAuthority::default()));
        let hvpatch_runtime = hvpatch_process.as_ref().map(|_| {
            inherited_hvpatch_runtime
                .unwrap_or_else(|| Arc::new(HvpatchRuntimeDirectory::default()))
        });
        if let Some(ref hvpatch_rt) = hvpatch_runtime {
            if let Some(scope) = dispatcher.work_scope() {
                hvpatch_rt.set_work_scope(scope);
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let native_exec_service = match hvpatch_process.as_ref() {
            Some(_) => NativeExecServiceState::Pending(
                crate::runtime::exec::capture_native_exec_capability(&dispatcher).map(Arc::new),
            ),
            None => NativeExecServiceState::Retired,
        };
        Self {
            dispatcher,
            reporter: CompatReporter::default(),
            signal_pump,
            signal_arrival,
            hvpatch_process,
            process_exiting: std::sync::atomic::AtomicBool::new(false),
            process_fork_barrier,
            crash_capture,
            clone_admission: Arc::new(CloneAdmissionGate::default()),
            hvpatch_runtime,
            process_terminal: Mutex::new(None),
            process_terminal_ready: Condvar::new(),
            process_physical_retirement: ProcessPhysicalRetirement::default(),
            fatal_signal: FatalSignalAuthority::default(),
            control_exec: Mutex::new(None),
            external_exec: Mutex::new(None),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            native_exec_service: Mutex::new(native_exec_service),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            native_exec_service_ready: Condvar::new(),
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn begin_native_exec_service_admission(
        &self,
    ) -> Result<NativeExecServiceAdmission<'_>, crate::linux_abi::LinuxErrno> {
        let mut state = self.native_exec_service.lock();
        loop {
            match std::mem::replace(&mut *state, NativeExecServiceState::Installing) {
                NativeExecServiceState::Pending(Ok(capability)) => {
                    return Ok(NativeExecServiceAdmission::Install(
                        NativeExecServiceInstaller {
                            kernel: self,
                            capability,
                            settled: false,
                        },
                    ));
                }
                NativeExecServiceState::Pending(Err(error)) => {
                    *state = NativeExecServiceState::Retired;
                    self.native_exec_service_ready.notify_all();
                    return Err(error);
                }
                installed @ NativeExecServiceState::Installed(_) => {
                    *state = installed;
                    return Ok(NativeExecServiceAdmission::AlreadyInstalled);
                }
                NativeExecServiceState::Installing => {
                    *state = NativeExecServiceState::Installing;
                    self.native_exec_service_ready.wait(&mut state);
                }
                NativeExecServiceState::Retired => {
                    *state = NativeExecServiceState::Retired;
                    return Err(crate::linux_abi::LINUX_ESRCH);
                }
            }
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn retire_native_exec_registration(&self) -> Result<(), RuntimeError> {
        let mut state = self.native_exec_service.lock();
        let prior = std::mem::replace(&mut *state, NativeExecServiceState::Retired);
        self.native_exec_service_ready.notify_all();
        let NativeExecServiceState::Installed(registration) = prior else {
            return Ok(());
        };
        drop(state);
        registration.retire().map_err(|error| {
            RuntimeError::Configuration(format!(
                "native exec service registration retirement failed: {error:?}"
            ))
        })
    }

    pub(crate) fn pt_quiesce(&self) -> Arc<carrick_thread::fork_quiesce::PtQuiesce> {
        self.dispatcher.pt_quiesce()
    }

    pub(crate) fn fork_quiesce(&self) -> Arc<carrick_thread::fork_quiesce::ForkQuiesce> {
        self.dispatcher.fork_quiesce()
    }

    pub(crate) fn install_control_exec_runtime(
        &self,
        runtime: carrick_kernel::kernel::control::ExecRuntime,
    ) -> Result<(), RuntimeError> {
        let mut installed = self.control_exec.lock();
        if installed.is_some() {
            return Err(RuntimeError::Configuration(
                "carrier logical exec runtime already installed".to_owned(),
            ));
        }
        *installed = Some(runtime);
        Ok(())
    }

    pub(crate) fn install_control_exec_waker(
        &self,
        runtime: &carrick_kernel::kernel::control::ExecRuntime,
        linux_tid: carrick_kernel::kernel::LinuxTid,
    ) -> Result<(), RuntimeError> {
        let process = self.hvpatch_process.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "carrier logical exec wake route has no HVPatch process".to_owned(),
            )
        })?;
        let directory = self.hvpatch_runtime.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "carrier logical exec wake route has no runtime directory".to_owned(),
            )
        })?;
        let context = self
            .dispatcher
            .capture_kernel_context(linux_tid)
            .map_err(|error| {
                RuntimeError::Configuration(format!(
                    "capture carrier logical exec wake target: {error}"
                ))
            })?;
        let thread = context.thread().key();
        let scheduler = directory.continuation_services(process.kernel_graph()).0;
        runtime
            .install_waker(Arc::new(move || {
                let _ = scheduler.wake_control(thread);
            }))
            .map_err(|error| {
                RuntimeError::Configuration(format!(
                    "install carrier logical exec wake route: {error}"
                ))
            })
    }

    fn try_take_control_exec(&self) -> Option<carrick_kernel::kernel::control::ExecWork> {
        self.control_exec.lock().as_ref()?.try_take()
    }

    fn install_external_exec_work(
        &self,
        work: carrick_kernel::kernel::control::ExecWork,
    ) -> Result<(), RuntimeError> {
        let mut installed = self.external_exec.lock();
        if installed.is_some() {
            return Err(RuntimeError::Configuration(
                "logical process already has external exec work".to_owned(),
            ));
        }
        *installed = Some(work);
        Ok(())
    }

    fn take_external_exec_work(&self) -> Option<carrick_kernel::kernel::control::ExecWork> {
        self.external_exec.lock().take()
    }

    fn admit_external_exec(
        &self,
        task: carrick_kernel::kernel::TaskKey,
    ) -> Result<(), RuntimeError> {
        let mut external = self.external_exec.lock();
        let Some(work) = external.as_mut() else {
            return Ok(());
        };
        if work.admit(task.into()) {
            Ok(())
        } else {
            Err(RuntimeError::Configuration(
                "logical exec request expired before exact task admission".to_owned(),
            ))
        }
    }

    fn record_fatal_signal(&self, record: FatalSignalRecord) {
        let _ = self.fatal_signal.record(record);
    }

    pub(crate) fn register_hvpatch_runtime_endpoint(
        self: &Arc<Self>,
        kicker: Arc<dyn VcpuRegistry>,
        platform_futex: Arc<dyn PlatformFutex>,
    ) {
        let (Some(process), Some(directory)) =
            (self.hvpatch_process.as_ref(), self.hvpatch_runtime.as_ref())
        else {
            return;
        };
        let binding = process.task_binding();
        let leader = carrick_kernel::kernel::LinuxTid::for_task_leader(binding.task_id());
        let signal_context = binding.capture(leader).unwrap_or_else(|error| {
            tracing::error!(%error, "cannot retain HVPatch runtime endpoint context");
            carrick_fatal!(
                "kernel::runtime_binding",
                "cannot retain HVPatch runtime endpoint context: {error}"
            );
        });
        // The kernel wakes a task through this; cross-process signal delivery
        // reaches a PARKED guest only because of it.
        signal_context.task().set_waker(Arc::new(HvpatchTaskWaker {
            task: Arc::downgrade(signal_context.task()),
            kicker,
            platform_futex,
            signal_pump: Arc::clone(&self.signal_pump),
            signal_arrival: Arc::clone(&self.signal_arrival),
        }));
        directory.register_endpoint(process.task_key(), Arc::downgrade(self), binding);
        // Give the signal pump's process-directed reconcile a route to parked
        // continuations: the ONE shared directory enumerates live tasks at
        // invocation time, so first-install-wins semantics are correct across
        // per-process endpoint registrations.
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let weak_directory = Arc::downgrade(directory);
            carrick_vmm_hvf::host_signal::set_process_signal_wake_hook(Box::new(move || {
                if let Some(directory) = weak_directory.upgrade() {
                    directory.wake_all_tasks_for_process_signal();
                }
            }));
        }
    }

    fn reserve_hvpatch_persistent_process_job(
        &self,
    ) -> Result<ContainerJobReservation, RuntimeError> {
        let process = self.hvpatch_process.as_ref().ok_or_else(|| {
            RuntimeError::CarrierFailed(
                "cannot reserve HVPatch process job without process identity".to_owned(),
            )
        })?;
        let runtime = self.hvpatch_runtime.as_ref().ok_or_else(|| {
            RuntimeError::CarrierFailed(
                "cannot reserve HVPatch process job without runtime directory".to_owned(),
            )
        })?;
        let container_id = process.container_id();
        runtime.container_job_group(container_id).reserve()
    }

    pub(crate) fn join_hvpatch_process_threads(&self) -> Result<(), RuntimeError> {
        let (Some(process), Some(directory)) =
            (self.hvpatch_process.as_ref(), self.hvpatch_runtime.as_ref())
        else {
            return Ok(());
        };
        let container_id = process.container_id();
        directory
            .container_job_group(container_id)
            .join()
            .map(|_| ())
    }

    fn notify_hvpatch_parent_exit(&self, parent: Option<carrick_kernel::kernel::TaskKey>) {
        match (
            parent,
            self.hvpatch_runtime.as_ref(),
            self.hvpatch_process.as_ref(),
        ) {
            (Some(parent), Some(directory), Some(process)) => {
                directory.notify_child_exit(parent, process.task_binding().kernel());
            }
            (Some(parent), _, _) => tracing::error!(
                parent = ?parent,
                "child exit notification dropped: no HVPatch runtime directory"
            ),
            (None, _, _) => {}
        }
    }

    fn unregister_hvpatch_runtime_endpoint(&self) {
        if let (Some(process), Some(directory)) =
            (self.hvpatch_process.as_ref(), self.hvpatch_runtime.as_ref())
        {
            directory.remove(process.task_key());
        }
    }

    fn begin_process_exit(&self) {
        self.process_exiting
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.process_physical_retirement.begin_process_exit();
    }

    fn try_claim_persistent_process_exit(
        &self,
        owner: ThreadId,
    ) -> Result<ProcessExitClaimReceipt, RuntimeError> {
        try_claim_persistent_process_exit_with(&self.clone_admission, owner)
    }

    pub(crate) fn process_exiting(&self) -> bool {
        self.process_exiting
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn enroll_thread_clone(&self) -> CloneEnrollment {
        self.clone_admission.enroll_thread_clone()
    }

    fn close_clone_admission_for_exec(
        &self,
        owner: ThreadId,
    ) -> Result<ExecCloneAdmission, RuntimeError> {
        self.clone_admission.close_for_exec(owner)
    }

    fn publish_process_terminal(&self, terminal: Result<RunResult, String>) {
        let mut published = self.process_terminal.lock();
        if published.is_none() {
            *published = Some(terminal);
            self.process_terminal_ready.notify_all();
        }
    }

    pub(crate) fn take_process_terminal(
        &self,
    ) -> Result<Option<Result<RunResult, String>>, RuntimeError> {
        let mut published = self.process_terminal.lock();
        if published.is_none() && self.process_exiting() {
            let wait = self
                .process_terminal_ready
                .wait_for(&mut published, std::time::Duration::from_secs(5));
            if wait.timed_out() && published.is_none() {
                return Err(RuntimeError::Unsupported(
                    "HVPatch terminal owner did not complete teardown".to_owned(),
                ));
            }
        }
        Ok(published.take())
    }
}

pub(crate) type Kernel = Arc<KernelState>;

/// Consecutive identical resolved COW faults that prove a refault livelock.
const COW_REFAULT_LIMIT: u32 = 4;

/// One "successfully resolved" COW fault as the refault detector sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CowRefaultKey {
    far: u64,
    syndrome: u64,
    translation: Option<u64>,
    arm_generation: carrick_hal::CowArmGeneration,
}

/// The last resolved COW fault and how many times in a row it recurred.
#[derive(Debug, Clone, Copy)]
pub(super) struct CowRefaultWatch {
    fault: CowRefaultKey,
    count: u32,
}

/// Count `fault` against the previous resolved fault; returns the run length.
fn cow_refault_watch_note(watch: &mut Option<CowRefaultWatch>, fault: CowRefaultKey) -> u32 {
    match watch {
        Some(last) if last.fault == fault => {
            last.count = last.count.saturating_add(1);
            last.count
        }
        _ => {
            *watch = Some(CowRefaultWatch { fault, count: 1 });
            1
        }
    }
}

/// Rows 2–6 of the stamped carrier record at the ARM runtime's forward
/// boundary (HVF and KVM ARM): a call the record refuses completes with
/// counted `ENOSYS` before its mechanism (fork, image replacement, a timer or
/// a handler install) runs, and the guest continues. The record is stamped
/// from the backend's `CarrierProfile`, so the constant the backend
/// declares is the one this branches on. No record (a carrier with no EL1
/// zone) leaves the call to ordinary dispatch.
fn refuse_by_carrier_record(
    record: Option<carrick_core_abi::carrier_capabilities::CarrierCapabilities>,
    request: &carrick_kernel::dispatch::SyscallRequest,
    reporter: &CompatReporter,
    memory: &impl carrick_kernel::dispatch::CurrentMmMemory,
) -> Option<DispatchOutcome> {
    let record = record?;
    let refusal = carrick_kernel::dispatch::classify_capability_refusal(
        &record,
        request.number,
        &request.args.0,
        |addr| {
            let bytes = memory.read_bytes(addr, 8).ok()?;
            Some(u64::from_le_bytes(
                <[u8; 8]>::try_from(bytes.as_slice()).ok()?,
            ))
        },
    )?;
    let name = carrick_abi::syscall::lookup_aarch64(request.number.raw())
        .map_or("unknown", |syscall| syscall.name);
    reporter.record(
        carrick_observability::compat::CompatEvent::unhandled_syscall(
            request.number.raw(),
            name,
            request.args,
        ),
    );
    Some(DispatchOutcome::Errno {
        errno: refusal.errno(),
    })
}

fn thread_should_finish_for_exec_replacement(registry: &ThreadRegistry, tid: ThreadId) -> bool {
    // `exec_replacing_other_thread` is transient. A sibling that reclaimed its
    // vCPU can still be waking from a host wait after the execing thread has
    // removed it from the registry and cleared the flag; the registry removal is
    // the durable signal that it must not recreate a vCPU in the replaced VM.
    crate::fork_quiesce::exec_replacing_other_thread(tid) || !registry.is_live(tid)
}

fn trace_hvpatch_thread_teardown(kernel: &Kernel, tid: ThreadId, phase: i32) {
    if let Some(process) = kernel.hvpatch_process.as_ref() {
        carrick_kernel::event_ring::rec_hvpatch_thread_teardown(process.pid(), tid.raw(), phase);
    }
}

// ===================================================================
// Cross-platform syscall-dispatch backstops + image proc-state stamps.
// (Moved from runtime.rs; the macOS single-threaded loop now calls these
// same generic fns.)
// ===================================================================

pub(crate) fn dispatch_with_panic_backstop(
    syscall_nr: u64,
    tid: ThreadId,
    run: impl FnOnce() -> Result<DispatchOutcome, DispatchError>,
) -> Result<DispatchOutcome, DispatchError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(result) => result,
        Err(_) => {
            eprintln!(
                "carrick: FATAL — panic in syscall {syscall_nr} handler on vCPU tid {tid}; \
                 aborting guest (subsystem state may be torn, cannot safely resume)"
            );
            carrick_fatal!(
                "vcpu_loop::panic_backstop",
                "panic in syscall handler on vCPU: subsystem state may be torn"
            );
        }
    }
}
// ===================================================================
// Per-thread vCPU runtime state, generic over the engine.
// ===================================================================

/// Builds a `PlatformFutex` over a given concrete private-futex table. Lets the
/// generic loop rebuild the child-side futex pair (concrete table + matching
/// `PlatformFutex`) without naming the backend's concrete `HvfFutex`.
pub(crate) type PlatformFutexFactory =
    Arc<dyn Fn(Arc<FutexTable>) -> Arc<dyn PlatformFutex> + Send + Sync>;

pub(crate) mod binding;
mod zone;

pub(crate) use binding::{
    ExecutionLeaseCell, HvpatchBlockInput, HvpatchContinuationInput, HvpatchSyscallServiceGuard,
    launch_persistent_hvpatch_job,
};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use binding::{HvpatchLogicalJobInput, prepare_hvpatch_logical_job};

#[cfg(test)]
pub(in crate::vcpu_loop) use binding::{
    HvpatchLoopJob, HvpatchProductionPhase, ScriptedHvpatchLoopEngine,
};
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(in crate::vcpu_loop) use binding::{
    PersistentTerminalRuntimeState, ProductionHvpatchLoopJob, ProductionHvpatchLoopPoll,
};

pub(crate) struct ThreadRuntimeState<E: ThreadedEngine> {
    pub(super) registry: Arc<ThreadRegistry>,
    /// The CONCRETE process-private futex table — used UNCHANGED by
    /// `dispatch_threaded` + `complete_futex_wait` (the generation-snapshot
    /// lost-wake protocol stays byte-identical). Do NOT abstract this.
    pub(super) futex: Arc<FutexTable>,
    /// The object-safe platform futex — used ONLY for SHARED-futex ops +
    /// signal-pending notifications. On HVF this wraps the SAME `FutexTable`.
    pub(super) platform_futex: Arc<dyn PlatformFutex>,
    /// Rebuilds a `PlatformFutex` over a FRESH concrete `FutexTable` for the
    /// CHILD side of a guest `fork(2)` (`libc::fork` replicated only this thread,
    /// so the child drops the parent's table + waiters and starts over). Built
    /// ONCE by the macOS setup wrapper (where naming the concrete `HvfFutex` is
    /// fine) and threaded through, so the loop keeps `self.futex` and
    /// `self.platform_futex` wrapping the SAME table without ever naming the
    /// backend — see `handle_fork`'s Child arm.
    pub(super) platform_futex_factory: PlatformFutexFactory,
    /// `Some` only for a process multiplexed in the shared HvPatch VM.
    pub(super) process_fork_barrier: Option<Arc<crate::fork_quiesce::QuiesceBarrier>>,
    pub(super) crash_capture: Option<Arc<carrick_kernel::kernel::CrashCaptureAuthority>>,
    #[cfg(test)]
    pub(super) crash_lease_drain_budget: CrashLeaseDrainBudget,
    pub(super) kernel_thread: Option<carrick_kernel::kernel::ThreadRef>,
    pub(super) guest_execution: Option<carrick_kernel::dispatch::MmExecutorParticipation>,
    /// Exact Task 1 execution authority while this logical thread is running.
    /// Empty only before its first reclaim snapshot and while blocked.
    pub(super) execution_lease: ExecutionLeaseCell,
    pub(super) pending_exec_replacement: Option<executor::PendingExecReplacement>,
    /// Refreshes the process birth recipe from the concrete loaded engine after exec.
    pub(super) rebind_thread_births: Option<thread_adoption::RebindThreadBirths<E>>,
    /// Authoritative Linux TGID for a task multiplexed by HVPatch. `None` on
    /// the one-host-process-per-task native/VMM lanes.
    pub(super) hvpatch_task_pid: Option<i32>,
    /// Guest-visible identity allocated in the kernel namespace. It is never
    /// inferred from the backend-local thread registry key.
    pub(super) linux_tid: carrick_kernel::kernel::LinuxTid,
    /// Image generation that owns fatal-signal publication for this loop. It
    /// changes only after a successful exec has crossed every fallible edge.
    pub(super) fatal_image_generation: u64,
    /// Exact authority captured at the current syscall boundary. Lifecycle
    /// outcomes consume it rather than recapturing a newer registry generation.
    pub(super) service_kernel_context: Option<carrick_kernel::kernel::KernelContext>,
    /// Retains the exact external event while shared ingress has no capacity.
    pub(super) external_signals: signal_ingress_producer::HostSignalIngressProducer,
    /// The zone key (address-space id) of the task this job has loaded,
    /// when the carrier runs the in-guest zone; refreshed from the loaded
    /// task binding at every poll ([`zone`]). It keys this job's IPC and
    /// owner-memory zone waits and its slot address-space checks. It never
    /// selects a futex queue: that is the mm's own
    /// [`carrick_kernel::el1_zone::FutexQueueAuthority`] (#685), since this
    /// cache is `None` before the job's first refresh.
    pub(super) zone_mm: Option<u64>,
    /// An IPC operation this boundary's handback left waiting: the syscall
    /// service parks the thread on its object queue ([`zone`]).
    pub(super) pending_ipc_park: Option<zone::IpcPark>,
    pub(super) pending_ipc_owner:
        Option<carrick_kernel::kernel::continuation::ipc::RetainedIpcOperation>,
    /// A resumed in-zone IPC call returns at EL0, without a host trap frame.
    pub(super) ipc_user_return: Option<SyscallRequest>,
    #[cfg(test)]
    pub(in crate::vcpu_loop) exec_terminal_context_failpoint:
        Option<exec::ExecTerminalContextFailpoint>,
    #[cfg(test)]
    pub(super) committed_exec_context_for_test: Option<carrick_kernel::kernel::KernelContext>,
    pub(super) syscall_completion: SyscallCompletionOwnership,
    /// Committed prefix of one suspended scalar owner-file read. The saved
    /// syscall still owns its single terminal return; redispatch uses only
    /// the remaining destination/count (and positioned source offset).
    pub(super) owner_read_progress: carrick_kernel::dispatch::OwnerReadProgress,
    pub(super) continuation_restart: Option<carrick_kernel::kernel::continuation::RestartDecision>,
    pub(super) native_restart_eligible: Option<bool>,
    /// The last EL1 exit was `ServedBoundary::RerunAfterWork`: already resumed
    /// onto its syscall instruction without restart eligibility or a published
    /// syscall return.
    pub(super) pending_rerun_after_work: bool,
    /// Consecutive identical (FAR, ESR) COW faults "successfully" resolved.
    /// A resolution that does not change the faulting translation refaults
    /// forever inside one quantum, starving this executor's command channel
    /// and wedging every peer waiting in `consume_invalidation_acks` — seen
    /// live on `futexforkrequeue` (core: ffr-livelock-76407). Fail closed
    /// with a named clause instead of spinning.
    pub(super) cow_refault_watch: Option<CowRefaultWatch>,
    pub(super) reserved_signal: Option<carrick_kernel::kernel::continuation::ReservedSignal>,
    pub(super) this_tid: ThreadId,
    pub(super) threads: VcpuThreadRegistry,
    /// The object-safe vCPU registry (the kicker). The shared loop never names
    /// the concrete `VcpuKicker`.
    pub(super) kicker: Arc<dyn VcpuRegistry>,
    /// This guest thread's ONE "currently in `next_syscall`" flag, created when
    /// the guest thread is born and held for its whole life, so a
    /// page-table-edit coordinator can tell whether this thread is walking
    /// guest memory. Set true around `next_syscall`, false otherwise. Every
    /// (re-)registration of this thread hands the kicker THIS flag — see
    /// [`carrick_hal::InGuestFlag`], whose whole point is that the two halves
    /// of a registration cannot drift apart.
    pub(super) in_guest: carrick_hal::InGuestFlag,
    pub(super) max_traps: usize,
    pub(super) trace: bool,
    /// Set on a vfork (`CLONE_VM|CLONE_VFORK`) CHILD: the write end of the pipe
    /// whose read end the suspended PARENT blocks on. `None` on the parent and on
    /// ordinary (non-vfork) children.
    pub(super) vfork_release_fd: Option<i32>,
    /// The one-shot runtime-withdrawal memo for
    /// `handle_persistent_thread_exit` Busy retries (see
    /// `PersistentThreadExitDisposition`).
    pub(super) thread_exit_withdrawn: bool,
    pub(super) child_tid_clear: Option<threads::PendingChildTidClear>,
    pub(super) drained_child_tid_clears: Option<Vec<threads::PendingChildTidClear>>,
    /// Live reservation-change subscription while a thread exit is parked
    /// on `PersistentThreadExitDisposition::Busy`; dropped when the retry
    /// runs.
    pub(super) thread_exit_retry_subscription:
        Option<carrick_kernel::kernel::ReservationChangeSubscription>,
    /// The engine is passed as `&mut E` to each method, so no field owns it; this
    /// pins the generic parameter to the struct.
    pub(super) _engine: std::marker::PhantomData<fn() -> E>,
}

/// The host wait's mask was temporary, but native delivery owns the handler
/// and sigreturn. Carry the saved persistent mask into that one checkpoint.
fn arm_native_forwarded_wait_mask(
    control: &carrick_personality_linux::abi::thread::ThreadControlSlot,
    masks: carrick_kernel::kernel::continuation::SignalMaskContinuationState,
) {
    let Some(temporary) = masks.temporary() else {
        return;
    };
    let effective = match temporary {
        carrick_abi::WaitSigMask::Additive(extra) => masks.persistent().union(extra),
        carrick_abi::WaitSigMask::Replace(replacement) => replacement,
    };
    let original = masks.restore_after_signal().unwrap_or(masks.persistent());
    control.arm_forwarded_wait_mask(
        carrick_personality_linux::abi::thread::BlockedMask(effective.raw()),
        carrick_personality_linux::abi::thread::BlockedMask(original.raw()),
    );
}

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>
where
    E::SiblingSpec: 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        registry: Arc<ThreadRegistry>,
        futex: Arc<FutexTable>,
        platform_futex: Arc<dyn PlatformFutex>,
        platform_futex_factory: PlatformFutexFactory,
        process_fork_barrier: Option<Arc<crate::fork_quiesce::QuiesceBarrier>>,
        crash_capture: Option<Arc<carrick_kernel::kernel::CrashCaptureAuthority>>,
        kernel_thread: Option<carrick_kernel::kernel::ThreadRef>,
        hvpatch_task_pid: Option<i32>,
        linux_tid: carrick_kernel::kernel::LinuxTid,
        fatal_image_generation: u64,
        this_tid: ThreadId,
        threads: impl Into<VcpuThreadRegistry>,
        kicker: Arc<dyn VcpuRegistry>,
        in_guest: carrick_hal::InGuestFlag,
        max_traps: usize,
    ) -> Self {
        Self {
            registry,
            futex,
            platform_futex,
            platform_futex_factory,
            process_fork_barrier,
            crash_capture,
            kernel_thread,
            guest_execution: None,
            execution_lease: ExecutionLeaseCell::owned(),
            pending_exec_replacement: None,
            rebind_thread_births: None,
            hvpatch_task_pid,
            linux_tid,
            fatal_image_generation,
            service_kernel_context: None,
            external_signals: signal_ingress_producer::HostSignalIngressProducer::new(),
            zone_mm: None,
            pending_ipc_park: None,
            pending_ipc_owner: None,
            ipc_user_return: None,
            #[cfg(test)]
            exec_terminal_context_failpoint: None,
            #[cfg(test)]
            committed_exec_context_for_test: None,
            syscall_completion: SyscallCompletionOwnership::Idle,
            owner_read_progress: carrick_kernel::dispatch::OwnerReadProgress::new(),
            continuation_restart: None,
            native_restart_eligible: None,
            pending_rerun_after_work: false,
            cow_refault_watch: None,
            reserved_signal: None,
            this_tid,
            threads: threads.into(),
            kicker,
            in_guest,
            max_traps,
            trace: std::env::var_os("CARRICK_TRACE_TRAPS").is_some(),
            #[cfg(test)]
            crash_lease_drain_budget: CrashLeaseDrainBudget::DEFAULT,
            vfork_release_fd: None,
            thread_exit_withdrawn: false,
            child_tid_clear: None,
            drained_child_tid_clears: None,
            thread_exit_retry_subscription: None,
            _engine: std::marker::PhantomData,
        }
    }

    fn publish_external_ingress(&mut self, kernel: &KernelState) -> Result<(), RuntimeError> {
        signal_ingress_producer::publish_loaded_ingress(
            &mut self.external_signals,
            self.service_kernel_context.as_ref(),
            kernel.dispatcher.host_signal.as_ref(),
        )
    }

    #[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
    fn install_exec_terminal_context_failpoint_for_test(
        &mut self,
        point: exec::ExecTerminalContextFailpoint,
    ) {
        self.exec_terminal_context_failpoint = Some(point);
        self.committed_exec_context_for_test = None;
    }

    #[cfg(test)]
    fn fail_exec_terminal_context_for_test(
        &self,
        point: exec::ExecTerminalContextFailpoint,
    ) -> Result<(), RuntimeError> {
        if self.exec_terminal_context_failpoint == Some(point) {
            return Err(RuntimeError::Configuration(format!(
                "injected exec terminal context failure at {point:?}"
            )));
        }
        Ok(())
    }

    /// Publish this runtime thread's process-visible state without confusing
    /// HVPatch's shared Darwin pid for the Linux task id.
    fn publish_process_run_state(&self, state: carrick_kernel::run_state::RunState) {
        if let Some(task_pid) = self.hvpatch_task_pid {
            carrick_kernel::run_state::publish_task_thread(task_pid, self.linux_tid.raw(), state);
        } else {
            carrick_kernel::run_state::publish(state);
        }
    }

    /// Mark this thread's guest as BLOCKED for as long as the guard lives, and
    /// restore `Running` when it drops.
    ///
    /// The run-loop top publishes `Running` on EVERY iteration, so a guest that
    /// blocks keeps reading `R` unless the blocking site says otherwise. That
    /// used to be hand-written at each site, and it was missing from most of
    /// them: `grep RunState::Blocked` found exactly two non-test publishers in
    /// the whole runtime, both futex paths, so `read` on a pipe, `nanosleep`,
    /// `poll` and `wait4` all reported `R` while genuinely parked. Measured
    /// against the Docker oracle, all four read `S` there and `R` here.
    ///
    /// That is not cosmetic. LTP's `TST_PROCESS_STATE_WAIT(pid,'S',0)` polls
    /// this character every 1 ms with NO timeout, so a parent waiting for a
    /// child to sleep waits forever — the mechanism behind
    /// `ltp-futex_cmp_requeue01`'s 989 diverging rows.
    ///
    /// The run-loop comment claimed a `block_guard` already did this "for the
    /// duration of the park". No such thing existed; the identifier appeared
    /// only in that comment. This is it, made RAII so a blocking site cannot
    /// return early or `?` out and silently leave the guest marked runnable.
    /// Publish both process-visible and per-thread state at the points that
    /// already maintain the thread registry on mature lanes.
    /// Record one "successfully resolved" COW fault and fail closed if the
    /// IDENTICAL (FAR, ESR, resolved-translation, arm-generation) fault keeps
    /// recurring: a correct resolution must change the faulting translation
    /// or be undone by a later fork arm, so a repeat with neither proves the
    /// resolver made no progress, and the historical behaviour was a silent
    /// 100% CPU refault loop that also starved `InvalidateAsid` servicing.
    /// (FAR, ESR) alone is NOT evidence: a fork loop legitimately re-COWs the
    /// same VA once per iteration — fork re-arms the parent's span and the
    /// wait loop rewrites the same stack slot (waitexitstorm, futexwakeexact
    /// and forkstackstorm all tripped the old pair-keyed detector at ~4 forks
    /// per run). Nor is the translation: when the child is gone before the
    /// parent writes, the parent is the frame's sole owner and the write
    /// reuses it in place, so every iteration resolves to the SAME output
    /// (forkstackstorm tripped the translation-keyed detector on its first
    /// run with sole-owner reuse). The fork's re-arm is what separates them.
    /// The threshold of 4 is pure paranoia headroom over "impossible twice".
    pub(super) fn note_cow_resolution(
        &mut self,
        far: u64,
        syndrome: u64,
        translation: Option<u64>,
        arm_generation: carrick_hal::CowArmGeneration,
    ) -> Result<(), RuntimeError> {
        let fault = CowRefaultKey {
            far,
            syndrome,
            translation,
            arm_generation,
        };
        let count = cow_refault_watch_note(&mut self.cow_refault_watch, fault);
        if count >= COW_REFAULT_LIMIT {
            return Err(RuntimeError::Configuration(format!(
                "HVPatch COW resolution did not satisfy the faulting access: \
                 identical fault recurred {count} times with unchanged resolution \
                 (far={far:#x} esr={syndrome:#x} translation={translation:?} \
                 arm_generation={} tid={}) — refault livelock",
                arm_generation.raw(),
                self.this_tid
            )));
        }
        Ok(())
    }

    fn publish_thread_run_state(&self, state: carrick_kernel::run_state::RunState, stat: char) {
        self.publish_process_run_state(state);
        // This hot path already owns the exact per-process registry. Using it
        // directly avoids a carrier endpoint-directory lock on every
        // block/wake transition.
        self.registry.set_thread_state(self.this_tid, stat);
        if self.hvpatch_task_pid.is_none() {
            carrick_kernel::run_state::publish_guest_tid(self.this_tid.raw(), state);
        }
    }

    pub(super) fn trace_syscall(&self, traps: usize, frame: carrick_hal::RawSyscall) {
        if !self.trace {
            return;
        }
        // The frame carries the RAW per-ISA number, so the name comes from this
        // engine's per-ISA table (Phase 1 T8), not the canonical aarch64 table.
        let name = <<E::Arch as carrick_hal::GuestArch>::Table as carrick_hal::SyscallTable>::name(
            frame.number.raw(),
        )
        .unwrap_or("<unknown>");
        let a = frame.args;
        eprintln!(
            "tid#{} trap#{}: nr={} ({name}) a0={:#x} a1={:#x} a2={:#x} a3={:#x} a4={:#x}",
            self.this_tid,
            traps,
            frame.number.raw(),
            a[0],
            a[1],
            a[2],
            a[3],
            a[4]
        );
    }

    pub(super) fn trace_hvpatch_thread_terminal(
        &self,
        reason: carrick_observability::probes::HvpatchThreadTerminalReason,
        detail: i32,
    ) {
        let Some(pid) = self.hvpatch_task_pid else {
            return;
        };
        crate::probes::hvpatch_thread_terminal(
            pid,
            self.linux_tid.raw(),
            self.this_tid.raw(),
            reason,
            detail,
        );
    }

    /// Return-side companion to [`Self::trace_syscall`].
    pub(super) fn trace_syscall_return(&self, traps: usize, ret: Option<i64>) {
        if !self.trace {
            return;
        }
        let Some(ret) = ret else { return };
        if let Some(e) = LinuxErrno::from_guest_retval(ret) {
            let ename = crate::linux_abi::errno_name(e).unwrap_or("?");
            let e = e.get();
            eprintln!(
                "tid#{} trap#{traps}:   -> errno={e} ({ename})",
                self.this_tid
            );
        } else {
            eprintln!(
                "tid#{} trap#{traps}:   -> ret={ret:#x} ({ret})",
                self.this_tid
            );
        }
    }

    fn prepare_hvpatch_continuation(
        &self,
        kernel: &Kernel,
        lease: &carrick_kernel::kernel::objects::ThreadExecutionLease,
        request: SyscallRequest,
        input: HvpatchContinuationInput,
    ) -> Result<carrick_kernel::kernel::continuation::BlockedContinuation, RuntimeError> {
        let directory = kernel.hvpatch_runtime.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "HVPatch blocking continuation has no shared runtime directory".to_owned(),
            )
        })?;
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "HVPatch blocking continuation lost syscall Kernel context".to_owned(),
            )
        })?;
        let (_scheduler, _service) = directory.continuation_services(context.kernel());

        // Shared continuation preparation delegates to prepare_blocked_continuation:
        // - ContinuationCapture::from_lease
        // - BlockedContinuation::from_dispatch_outcome
        // - BlockedContinuation::from_vfork_parent
        // - install_temporary_signal_mask
        // - continuation.install_temporary_signal_mask(context)
        let blocked_input = match input {
            HvpatchContinuationInput::Dispatch(outcome) => {
                carrick_kernel::kernel::continuation::BlockedContinuationInput::Dispatch(outcome)
            }
            HvpatchContinuationInput::Vfork { child, wait } => {
                carrick_kernel::kernel::continuation::BlockedContinuationInput::Vfork {
                    child,
                    wait,
                }
            }
        };
        carrick_kernel::kernel::continuation::prepare_blocked_continuation(
            context,
            lease,
            request,
            blocked_input,
            Some(&self.futex),
        )
        .map_err(|error| RuntimeError::Configuration(error.to_string()))
    }

    pub(super) fn persistent_block_exit(
        &self,
        kernel: &Kernel,
        lease: &carrick_kernel::kernel::objects::ThreadExecutionLease,
        request: SyscallRequest,
        input: HvpatchBlockInput,
    ) -> Result<executor::ExecutorExit, RuntimeError> {
        let native_syscall_number = request.native_number.raw();
        let block_args = [
            request.arg(0),
            request.arg(1),
            request.arg(2),
            request.arg(3),
        ];
        let (continuation_input, vfork_activation) = match input {
            HvpatchBlockInput::Dispatch(outcome) => {
                (HvpatchContinuationInput::Dispatch(outcome), None)
            }
            HvpatchBlockInput::Vfork {
                child,
                wait,
                activation,
            } => (
                HvpatchContinuationInput::Vfork { child, wait },
                Some(activation),
            ),
        };
        let continuation =
            self.prepare_hvpatch_continuation(kernel, lease, request, continuation_input)?;
        if let Some(pid) = self.hvpatch_task_pid
            && pid == self.linux_tid.raw()
        {
            carrick_kernel::event_ring::rec_hvpatch_blocked_continuation(
                pid,
                self.linux_tid.raw(),
                native_syscall_number,
                continuation.family().event_code(),
                block_args,
            );
        }
        Ok(executor::ExecutorExit::BlockedContinuation {
            continuation: Box::new(continuation),
            vfork_activation,
        })
    }

    pub(super) fn resume_persistent_continuation(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        lease: &mut carrick_kernel::kernel::objects::ThreadExecutionLease,
    ) -> Result<Option<DispatchOutcome>, RuntimeError> {
        let event = lease
            .blocked_continuation()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "persistent resume lost its Kernel-owned continuation".to_owned(),
                )
            })?
            .ready_event()
            .map_err(|error| {
                RuntimeError::Configuration(format!("continuation event: {error:?}"))
            })?;
        let forwarded_masks = matches!(
            event,
            carrick_kernel::kernel::continuation::ContinuationEvent::Signal
        )
        .then(|| {
            lease
                .blocked_continuation()
                .map(|pending| pending.signal_masks())
        })
        .flatten();
        self.native_restart_eligible = matches!(
            event,
            carrick_kernel::kernel::continuation::ContinuationEvent::Signal
        )
        .then(|| {
            lease
                .blocked_continuation()
                .is_some_and(|pending| pending.native_restart_eligible())
        });
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "persistent continuation resume lost exact Kernel context".to_owned(),
            )
        })?;
        let fresh = context
            .task_binding()
            .capture(self.linux_tid)
            .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
        let mut result =
            match carrick_kernel::kernel::continuation::resume_continuation(lease, event, &fresh) {
                Ok(result) => result,
                Err(
                    carrick_kernel::kernel::continuation::ContinuationResumeError::StaleFileSlot,
                ) => {
                    return Ok(Some(DispatchOutcome::Errno {
                        errno: crate::linux_abi::LINUX_EBADF,
                    }));
                }
                Err(error) => {
                    return Err(RuntimeError::Configuration(format!(
                        "resume persistent continuation: {error:?}"
                    )));
                }
            };
        let effects = result.take_resume_effects();
        self.continuation_restart = effects.restart;
        self.reserved_signal = effects.reserved_signal;
        if matches!(
            &result.completion,
            carrick_kernel::kernel::continuation::ContinuationCompletion::Errno(errno)
                if *errno == carrick_syscall_abi::LINUX_EINTR
        ) && context.thread().control_slot().native_signal_owner()
            && let Some(masks) = forwarded_masks
        {
            arm_native_forwarded_wait_mask(context.thread().control_slot(), masks);
        }

        carrick_kernel::kernel::continuation::fold_continuation_completion(
            result.completion,
            &kernel.dispatcher,
            context,
            engine,
            lease.task_state_authority().map_err(|_| {
                RuntimeError::Dispatch(
                    carrick_kernel::dispatch::DispatchError::CompletionInvariant(
                        carrick_kernel::kernel::continuation::CompletionFoldError::ExecutionAuthority,
                    ),
                )
            })?,
        )
        .map_err(|error| {
            RuntimeError::Dispatch(
                carrick_kernel::dispatch::DispatchError::CompletionInvariant(error),
            )
        })
    }

    fn with_mm_mutation_authority<T>(
        &mut self,
        kernel: &Kernel,
        run: impl FnOnce(&mut carrick_kernel::dispatch::mm_mutation::MmMutationGuard<'_>) -> T,
    ) -> Result<T, RuntimeError> {
        let mut executor = self.guest_execution.take().ok_or_else(|| {
            RuntimeError::Configuration("MM mutation lacks executor participation".to_owned())
        })?;
        let result = self.with_mm_mutation_authority_for_executor(kernel, &mut executor, run);
        self.guest_execution = Some(executor);
        result
    }

    fn with_mm_mutation_authority_for_executor<T>(
        &mut self,
        _kernel: &Kernel,
        executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
        run: impl FnOnce(&mut carrick_kernel::dispatch::mm_mutation::MmMutationGuard<'_>) -> T,
    ) -> Result<T, RuntimeError> {
        let mut mutation =
            carrick_kernel::dispatch::mm_mutation::from_executor(executor).map_err(|error| {
                RuntimeError::Configuration(format!(
                    "fault page-table pause failed before mutation: {error:?}"
                ))
            })?;
        Ok(run(&mut mutation))
    }

    fn service_threaded_syscall(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        frame: carrick_hal::RawSyscall,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let mut executor = self.guest_execution.take().ok_or_else(|| {
            RuntimeError::Configuration(
                "syscall service lacks MM executor participation".to_owned(),
            )
        })?;
        let result = self.service_threaded_syscall_for_executor(
            kernel,
            engine,
            frame,
            &mut executor,
            host_wait,
        );
        self.guest_execution = Some(executor);
        result
    }

    fn service_threaded_syscall_for_executor(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        frame: carrick_hal::RawSyscall,
        mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        signal::settle_guest_work_before_host_copy(&kernel.dispatcher, engine, mm_executor)?;
        if !crate::el1_census::enabled() {
            return self.service_threaded_syscall_for_executor_inner(
                kernel,
                engine,
                frame,
                mm_executor,
                host_wait,
            );
        }
        let nr = frame.number.raw();
        let start = crate::el1_census::thread_cpu_ns();
        CENSUS_EL1_BOUNDARY.with(|flag| flag.set(false));
        CENSUS_IN_SERVICE.with(|flag| flag.set(true));
        let result = self.service_threaded_syscall_for_executor_inner(
            kernel,
            engine,
            frame,
            mm_executor,
            host_wait,
        );
        CENSUS_IN_SERVICE.with(|flag| flag.set(false));
        if CENSUS_EL1_BOUNDARY.with(std::cell::Cell::get) {
            crate::el1_census::record_el1_boundary(nr);
        } else {
            crate::el1_census::record_host_service(nr, start);
        }
        result
    }

    fn service_threaded_syscall_for_executor_inner(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        frame: carrick_hal::RawSyscall,
        mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        // Retain the admitted member's exact context until recapture succeeds.
        // A racing exit_group can remove it from the graph before recapture;
        // its executor-failure settlement still owns host withdrawal and the
        // retirement receipt. Dispatch below always uses a fresh capture.
        if !self.syscall_completion.is_idle() {
            return Err(RuntimeError::Configuration(
                "new syscall trapped while a completion token is still live".to_owned(),
            ));
        }
        if let Some(scope) = kernel.dispatcher.work_scope() {
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::KernelDispatches,
                1,
            );
        }
        // Settle lifecycle and owed wakes before resolving the thread that
        // trapped. An in-zone birth may not yet be in the host task graph.
        let served_boundary = engine.mailbox_slot().and_then(|slot| {
            carrick_kernel::el1_delegation::settle_el1_boundary_for(slot, &kernel.dispatcher)
        });
        let kernel_context = kernel
            .dispatcher
            .capture_kernel_context(self.linux_tid)
            .map_err(|error| {
                RuntimeError::Configuration(format!(
                    "capture mandatory syscall kernel context: {error}"
                ))
            })?;
        if let Some(slot) = engine.mailbox_slot() {
            carrick_kernel::kernel::continuation::ipc::publish_file_table(&kernel_context);
            carrick_kernel::el1_delegation::revalidate_current_task(
                slot,
                carrick_kernel::el1_delegation::El1TaskId::from_linux_tid(self.linux_tid.raw()),
                kernel_context.resources().files().id().raw(),
            );
        }
        self.service_kernel_context = Some(kernel_context.retain_exact());
        let mut request = SyscallRequest::from_raw(frame)
            .with_guest_abi(<E::Arch as carrick_hal::GuestArch>::linux_guest_abi())
            .with_guest_sp_fallback(|| engine.get_reg(carrick_hal::Reg::Sp).ok());
        // An EL1 IPC handback: the original call (restored into `request`)
        // completes, restarts on the host path, or parks with its owned
        // operation; it is never replayed from its numeric fd.
        let mut ipc_prepared = None;
        if request.number.raw() == carrick_el1_abi::ipc::IPC_HANDBACK_NR {
            match zone::ipc_handback_route(
                &kernel.dispatcher,
                &kernel_context,
                self.this_tid,
                engine,
                self.zone_mm,
                &mut request,
                &mut self.external_signals,
            )? {
                zone::IpcHandbackRoute::Complete(outcome) => ipc_prepared = Some(outcome.into()),
                zone::IpcHandbackRoute::OwnerMemory { pending, action } => {
                    self.pending_ipc_owner = Some(pending);
                    ipc_prepared = Some(action.into_dispatch_outcome());
                }
                zone::IpcHandbackRoute::Cancelled {
                    pending,
                    cancellation,
                } => {
                    self.pending_ipc_owner = Some(pending);
                    ipc_prepared = Some(DispatchOutcome::OwnerCancelled(cancellation));
                }
                zone::IpcHandbackRoute::Restart => {}
                zone::IpcHandbackRoute::Park(park) => {
                    self.pending_ipc_park = Some(park);
                    // Placeholder: the service parks instead of completing.
                    ipc_prepared = Some(DispatchOutcome::Returned { value: 0 });
                }
            }
        }

        let served_with_work = served_boundary.is_some();
        if served_with_work {
            CENSUS_EL1_BOUNDARY.with(|flag| flag.set(true));
        }
        if let Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0 }) = served_boundary {
            // EL1 already rewound ELR onto `svc #0` with `x0` restored.
            // Publish any pending host signal, resume with no restart (so an
            // argument like `wait4(-4)` is never misread as `EINTR`), and do
            // not publish a syscall return that never happened.
            self.publish_external_ingress(kernel)?;
            engine.complete_native_signal_return(x0 as i64, false)?;
            self.pending_rerun_after_work = true;
            return Ok(DispatchOutcome::Returned { value: x0 as i64 });
        }

        let (syscall, prepared_outcome) = if let Some(outcome) = ipc_prepared {
            let syscall = PreparedSyscall {
                original_args: request.args,
                request,
            };
            (syscall, Some(outcome))
        } else if served_with_work {
            let mut original_args = request.args;
            if let Some(slot) = engine.mailbox_slot() {
                original_args.0[0] = carrick_kernel::el1_delegation::get_orig_arg0(slot);
            }
            let mut request = request;
            request.args = original_args;
            let syscall = PreparedSyscall {
                original_args,
                request,
            };
            // EL1 has already made the resident private-anonymous munmap
            // (or, when the VMA journal was full, the permission narrowing of an
            // mprotect) guest-visible by
            // editing its exact live terminals. The syscall
            // still crosses this one typed boundary so the ordinary
            // exact-context mutation route authenticates the original request,
            // retires stage-2/frame-inventory backing in bulk, and commits VMA
            // metadata. Reapplying retirement there is idempotent and remains
            // temporary until mmap-family policy itself moves into EL1.
            if matches!(
                served_boundary,
                Some(
                    carrick_el1_abi::ServedBoundary::ReplayOriginal { .. }
                        | carrick_el1_abi::ServedBoundary::ForwardOriginal { .. }
                )
            ) {
                (syscall, None)
            } else {
                let val = frame.args[0] as i64;
                let outcome = if let Some(errno) = LinuxErrno::from_guest_retval(val) {
                    DispatchOutcome::Errno { errno }
                } else {
                    DispatchOutcome::Returned { value: val }
                };
                (syscall, Some(outcome))
            }
        } else {
            match kernel
                .dispatcher
                .prepare_syscall(&kernel_context, request, &kernel.reporter)?
            {
                PreparedDispatch::Invoke(syscall) => (syscall, None),
                PreparedDispatch::Complete { syscall, outcome } => (syscall, Some(outcome)),
            }
        };
        // Every call left to invoke (a plain forward or an EL1
        // `ForwardOriginal`/`ReplayOriginal` boundary) meets the carrier
        // record before its mechanism runs.
        let prepared_outcome = prepared_outcome.or_else(|| {
            refuse_by_carrier_record(
                carrick_el1_abi::zone_tables()
                    .and_then(carrick_el1_abi::ZoneTables::carrier_capabilities),
                &syscall.request,
                &kernel.reporter,
                engine,
            )
        });
        self.syscall_completion = SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
            syscall,
            kernel_context.retain_exact(),
            kernel.dispatcher.observers().cloned(),
        ));
        if let Some(outcome) = prepared_outcome {
            return Ok(outcome);
        }
        self.redispatch_threaded_syscall_for_executor(
            kernel,
            engine,
            syscall,
            mm_executor,
            host_wait,
        )
    }

    fn redispatch_threaded_syscall(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let mut syscall = self
            .syscall_completion
            .guest("syscall redispatch lost completion token")?
            .syscall();
        self.owner_read_progress
            .adjust_redispatch_request(&mut syscall.request)?;
        let mut executor = self.guest_execution.take().ok_or_else(|| {
            RuntimeError::Configuration(
                "syscall redispatch lacks MM executor participation".to_owned(),
            )
        })?;
        let result = self.redispatch_threaded_syscall_for_executor(
            kernel,
            engine,
            syscall,
            &mut executor,
            host_wait,
        );
        self.guest_execution = Some(executor);
        result
    }

    fn resume_owned_io(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        pending: binding::OwnedIoResume,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let request = self
            .syscall_completion
            .guest("owned I/O lost syscall completion")?
            .syscall()
            .request;
        let nr = request.number.raw();
        let census_start =
            if crate::el1_census::enabled() && !CENSUS_IN_SERVICE.with(std::cell::Cell::get) {
                Some(crate::el1_census::thread_cpu_ns())
            } else {
                None
            };
        if let Some(scope) = kernel.dispatcher.work_scope() {
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::KernelRedispatches,
                1,
            );
        }
        let _syscall_guard = kernel.hvpatch_process.as_ref().and_then(|proc| {
            HvpatchSyscallServiceGuard::begin(
                || proc.syscall_trace_identity(),
                self.linux_tid.raw(),
                nr,
                request.args.0,
            )
        });
        let context = self
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| RuntimeError::Configuration("owned I/O lost context".to_owned()))?
            .retain_exact();
        let mut executor = self
            .guest_execution
            .take()
            .ok_or_else(|| RuntimeError::Configuration("owned I/O lost MM executor".to_owned()))?;
        let lease_guard = self.execution_lease.lock();
        let lease = lease_guard.as_ref();
        let work_scope = kernel.dispatcher.work_scope();
        let thread = ThreadCtx::new(self.this_tid, &self.registry, &self.futex);
        let thread = if let Some(ref scope) = work_scope {
            thread.with_work_scope(scope)
        } else {
            thread
        };
        let route = OrdinaryDispatchRoute {
            host_wait,
            lease,
            mm_executor: Some(&mut executor),
        };
        let result = match pending {
            binding::OwnedIoResume::PreparedWrite(pending) => {
                kernel.dispatcher.resume_owned_write_copy_in(
                    &context,
                    request,
                    pending,
                    engine,
                    &kernel.reporter,
                    Some(thread),
                    route,
                )
            }
            binding::OwnedIoResume::PipeRead(pending) => pending.resume(&context, engine),
        };
        self.guest_execution = Some(executor);
        if let Some(start) = census_start {
            crate::el1_census::record_redispatch(nr, start);
        }
        Ok(result?)
    }

    fn resume_owned_syscall(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        resume: binding::OwnedSyscallResume,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        match resume {
            binding::OwnedSyscallResume::Output(pending) => {
                use carrick_kernel::kernel::continuation::CompletionFoldError;
                let context =
                    self.service_kernel_context
                        .as_ref()
                        .ok_or(RuntimeError::Dispatch(
                            carrick_kernel::dispatch::DispatchError::CompletionInvariant(
                                CompletionFoldError::ExecutionAuthority,
                            ),
                        ))?;
                let lease_guard = self.execution_lease.lock();
                let lease = lease_guard.as_ref().ok_or(RuntimeError::Dispatch(
                    carrick_kernel::dispatch::DispatchError::CompletionInvariant(
                        CompletionFoldError::ExecutionAuthority,
                    ),
                ))?;
                owner_wait::resume_retained_output(
                    context,
                    lease,
                    engine,
                    pending,
                    &kernel.dispatcher,
                )
            }
            binding::OwnedSyscallResume::CopyoutRedispatch => {
                self.redispatch_threaded_syscall(kernel, engine, host_wait)
            }
            binding::OwnedSyscallResume::Io(pending) => {
                self.resume_owned_io(kernel, engine, pending, host_wait)
            }
            binding::OwnedSyscallResume::Sleep(pending) => Ok(pending.resume(engine)),
            binding::OwnedSyscallResume::Ipc(pending) => {
                self.resume_ipc_copyout(kernel, engine, pending)
            }
            binding::OwnedSyscallResume::IpcLock(pending) => {
                self.resume_ipc_lock_operation(kernel, engine, *pending, host_wait)
            }
        }
    }

    /// Rerun a host IPC operation retained across another party's held IPC
    /// lock, after that lock's release handed its record back (#1845). The
    /// prepared syscall completion still owns the result; the operation
    /// continues from its retained progress and may park again.
    fn resume_ipc_lock_operation(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        pending: carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let request = self
            .syscall_completion
            .guest("IPC lock continuation lost syscall completion")?
            .syscall()
            .request;
        if let Some(scope) = kernel.dispatcher.work_scope() {
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::KernelRedispatches,
                1,
            );
        }
        let context = self
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration("IPC lock continuation lost context".to_owned())
            })?
            .retain_exact();
        let mut executor = self.guest_execution.take().ok_or_else(|| {
            RuntimeError::Configuration("IPC lock continuation lost MM executor".to_owned())
        })?;
        let lease_guard = self.execution_lease.lock();
        let lease = lease_guard.as_ref();
        let thread = ThreadCtx::new(self.this_tid, &self.registry, &self.futex);
        let route = OrdinaryDispatchRoute {
            host_wait,
            lease,
            mm_executor: Some(&mut executor),
        };
        let result = kernel.dispatcher.resume_ipc_lock_operation(
            &context,
            request,
            pending,
            engine,
            &kernel.reporter,
            Some(thread),
            route,
        );
        drop(lease_guard);
        self.guest_execution = Some(executor);
        Ok(result?)
    }

    fn redispatch_threaded_syscall_for_executor(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        syscall: PreparedSyscall,
        mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<DispatchOutcome, RuntimeError> {
        // The first dispatch runs inside the host service and is counted
        // there; only a continuation resumption counts as a redispatch.
        if !crate::el1_census::enabled() || CENSUS_IN_SERVICE.with(std::cell::Cell::get) {
            return self
                .redispatch_threaded_syscall_for_executor_inner(
                    kernel,
                    engine,
                    syscall,
                    mm_executor,
                    host_wait,
                )
                .map(BlockingDispatchSplit::into_outcome);
        }
        let nr = syscall.request.number.raw();
        let start = crate::el1_census::thread_cpu_ns();
        let result = self
            .redispatch_threaded_syscall_for_executor_inner(
                kernel,
                engine,
                syscall,
                mm_executor,
                host_wait,
            )
            .map(BlockingDispatchSplit::into_outcome);
        crate::el1_census::record_redispatch(nr, start);
        result
    }

    fn redispatch_threaded_syscall_for_executor_inner(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        syscall: PreparedSyscall,
        mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
        host_wait: Option<carrick_kernel::dispatch::HostWaitContext<'_>>,
    ) -> Result<BlockingDispatchSplit, RuntimeError> {
        let kernel_context = self
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "syscall redispatch lost exact Kernel context".to_owned(),
                )
            })?
            .retain_exact();
        if let Some(scope) = kernel.dispatcher.work_scope() {
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::KernelRedispatches,
                1,
            );
        }
        let request = syscall.request;
        let _syscall_guard = kernel.hvpatch_process.as_ref().and_then(|proc| {
            HvpatchSyscallServiceGuard::begin(
                || proc.syscall_trace_identity(),
                self.linux_tid.raw(),
                request.number.raw(),
                request.args.0,
            )
        });
        // Stage-1 page-table editors — munmap(215), mremap(216), mmap(222),
        // mprotect(226) — mutate the shared guest descriptors from the host.
        // With sibling vCPUs live, Pause-Modify-Resume them so none walks a
        // half-edited descriptor tree.
        //
        // `MADV_DONTNEED` madvise(233) joins them, and the reason is a LOCK
        // ORDER, not a descriptor edit of its own. Two process-wide serializers
        // are in play: this page-table pause (P) and the dispatcher's
        // `HostAliasTransactions` phase (A, `dispatch/mod.rs`). The four
        // editors above take P here and A inside their handler. `madvise`
        // takes A in its handler (`begin_host_alias_dispatch`) and then reaches
        // P lazily and cross-thread, because `MADV_DONTNEED` calls
        // `zero_backing` -> `ensure_frame_cow_write` ->
        // `materialize_sparse_mmap_extent` -> `FrameCowAuthority::quiesce`.
        // That is A-then-P against the editors' P-then-A: a live ABBA. Captured
        // in a core of a wedged carrier (`bt all` + `PtQuiesce` bytes
        // `coordinator=1 quiescing=1` with NO thread in the drain): a munmap
        // thread held P and slept in `begin_dispatch` for A while a madvise
        // thread held A and slept in `acquire_pt_pause`'s coordinator election
        // for P. Every other guest thread then parked at the run-loop top on
        // `quiescing`, so the whole guest stopped at ~0% CPU.
        //
        // Taking P here makes the order uniformly P-then-A. The nested
        // acquisition inside the backend then borrows this pause for free —
        // `KernelFrameCowAuthority::quiesce` short-circuits on
        // `current_thread_holds_pt_pause()` — so the only new cost is a pause
        // on a `MADV_DONTNEED` whose backing needed no COW. The advice check
        // keeps it off every other advice, which never reaches `zero_backing`.
        // The population this decision needs is the vCPUs running the MM
        // (address-space occupancy), NOT current vCPU lease publication.
        // Registration can be transiently absent while an admitted loop
        // acquires or rebinds its lease, so slot occupancy is published
        // first. A sibling suspended in `epoll_wait` has vacated its slot and
        // is absent from this page-table RAISE population; fork/crash use
        // durable task membership for their distinct barriers.
        // Claim stage-1 exclusivity for the whole dispatch of any syscall that
        // edits stage-1 descriptors. Both arms below are exclusive, for
        // different reasons, and the backend page-table manager needs to know
        // that so it can reclaim the spare sub-tables an alias teardown empties
        // (`carrick_hal::stage1_exclusive` documents what leaks when it cannot).
        enum SyscallMmPhase<'executor> {
            Ordinary(&'executor mut carrick_kernel::dispatch::MmExecutorParticipation),
            Mutation(carrick_kernel::dispatch::mm_mutation::MmMutationGuard<'executor>),
        }

        let edits_stage1 = syscall_edits_stage1(request.number.raw(), request.args.0[2]);
        let mut mm_phase = if edits_stage1 {
            let guard = match carrick_kernel::dispatch::mm_mutation::from_executor(mm_executor) {
                Ok(guard) => guard,
                Err(carrick_kernel::dispatch::mm_quiesce::PtPauseError::TimedOut) => {
                    return Ok(
                        carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
                            DispatchOutcome::errno(crate::linux_abi::LINUX_ENOMEM),
                        ),
                    );
                }
            };
            SyscallMmPhase::Mutation(guard)
        } else {
            SyscallMmPhase::Ordinary(mm_executor)
        };
        if let SyscallMmPhase::Mutation(ref guard) = mm_phase {
            match signal::reconcile_guest_frame_commits(&kernel.dispatcher, engine, guard) {
                Ok(()) => {}
                Err(DispatchError::ReservationBusy(busy)) => {
                    return Ok(
                        carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(
                            DispatchOutcome::OwnerMemoryWait {
                                wait: busy.wait,
                                committed: 0,
                            },
                        ),
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
        // The parked-slice, sleep/poll deadline and child-wait trace state that
        // used to live here belonged to the in-loop compatibility wait arms.
        // Every blocking outcome now escapes to the executor's continuation
        // before the match, so this function owns no wait state at all.
        let sync_shared_file_aliases = engine.needs_shared_file_alias_sync();
        'service: {
            if sync_shared_file_aliases && !matches!(request.number.raw(), 260 | 95) {
                engine.sync_shared_file_aliases()?;
            }
            let outcome =
                dispatch_with_panic_backstop(request.number.raw(), self.this_tid, || {
                    let work_scope = kernel.dispatcher.work_scope();
                    let make_thread_ctx = || {
                        let ctx = ThreadCtx::new(self.this_tid, &self.registry, &self.futex);
                        let ctx = if let Ok(completion) =
                            self.syscall_completion.guest("relative futex completion")
                        {
                            ctx.with_relative_futex_wait(completion.relative_futex_wait())
                        } else {
                            ctx
                        };
                        if let Some(ref scope) = work_scope {
                            ctx.with_work_scope(scope)
                        } else {
                            ctx
                        }
                    };
                    let lease_guard = if carrick_kernel::dispatch::syscall_requires_execution_lease(
                        request.number.raw(),
                        request.args,
                    ) {
                        Some(self.execution_lease.lock())
                    } else {
                        None
                    };
                    let lease = lease_guard.as_deref().and_then(|g| g.as_ref());
                    if carrick_kernel::dispatch::syscall_requires_mm_mutation(
                        request.number.raw(),
                        request.args,
                    ) {
                        let mutation = match &mut mm_phase {
                            SyscallMmPhase::Mutation(guard) => guard,
                            SyscallMmPhase::Ordinary(_) => {
                                tracing::error!("mutation dispatch lacks outer stage-1 authority");
                                carrick_fatal!(
                                    "vcpu_loop::mm_stage1_authority",
                                    "mutation dispatch lacks outer stage-1 authority"
                                )
                            }
                        };
                        kernel
                            .dispatcher
                            .dispatch_threaded_prepared_mutation_with_lease(
                                &kernel_context,
                                syscall,
                                engine,
                                &kernel.reporter,
                                make_thread_ctx(),
                                MutationDispatchRoute {
                                    guard: mutation,
                                    lease,
                                },
                            )
                    } else {
                        let mm_executor = match &mut mm_phase {
                            SyscallMmPhase::Ordinary(executor) => &mut **executor,
                            SyscallMmPhase::Mutation(_) => {
                                tracing::error!(
                                    "ordinary dispatch unexpectedly owns stage-1 authority"
                                );
                                carrick_fatal!(
                                    "vcpu_loop::mm_stage1_authority",
                                    "ordinary dispatch unexpectedly owns stage-1 authority"
                                )
                            }
                        };
                        kernel
                            .dispatcher
                            .dispatch_threaded_prepared_with_mm_executor_and_lease(
                                &kernel_context,
                                syscall,
                                engine,
                                &kernel.reporter,
                                make_thread_ctx(),
                                OrdinaryDispatchRoute {
                                    host_wait,
                                    lease,
                                    mm_executor: Some(mm_executor),
                                },
                            )
                    }
                })?;
            let non_blocking: NonBlockingDispatchOutcome =
                match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(outcome)
                {
                    blocking @ BlockingDispatchSplit::Blocking(_) => {
                        // The persistent executor converts this exact owned
                        // outcome into a continuation at its quantum boundary.
                        // This is the ONLY exit for a blocking outcome: the
                        // tail below accepts only `NonBlockingDispatchOutcome`,
                        // whose inner value is sealed to `continuation`.
                        return Ok(blocking);
                    }
                    BlockingDispatchSplit::NonBlocking(non_blocking) => non_blocking,
                };
            let Some(process) = kernel.hvpatch_process.as_ref() else {
                break 'service Ok(BlockingDispatchSplit::NonBlocking(non_blocking));
            };
            let alias = match executor::carrier::forward::HostAliasForward::split_outcome(
                non_blocking.into_outcome(),
            ) {
                executor::carrier::forward::HostAliasSplit::HostAlias(alias) => alias,
                executor::carrier::forward::HostAliasSplit::Other(other) => {
                    break 'service require_non_blocking_split(
                        other,
                        "blocking dispatch outcome reached the syscall service tail",
                    );
                }
            };
            let mutation = match &mut mm_phase {
                SyscallMmPhase::Mutation(guard) => guard,
                SyscallMmPhase::Ordinary(_) => {
                    tracing::error!("host-alias install lacks outer stage-1 authority");
                    carrick_fatal!(
                        "vcpu_loop::mm_stage1_authority",
                        "host-alias install lacks outer stage-1 authority"
                    )
                }
            };
            let permit = mutation.host_alias_permit();
            let installed = self.install_hvpatch_host_alias(
                kernel,
                &kernel_context,
                process,
                engine,
                &permit,
                alias,
            )?;
            break 'service require_non_blocking_split(
                installed,
                "host-alias install produced a blocking outcome",
            );
        }
    }

    fn install_hvpatch_host_alias(
        &mut self,
        kernel: &Kernel,
        kernel_context: &KernelContext,
        process: &crate::hvpatch::ProcessContext,
        engine: &mut E,
        permit: &carrick_kernel::dispatch::mm_mutation::HostAliasPermit<'_>,
        alias: executor::carrier::forward::HostAliasForward,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let executor::carrier::forward::HostAliasForward {
            transaction,
            va,
            ipa,
            len,
            success_retval,
            payload,
            backing,
            prot,
            prot_none,
        } = alias;
        let shared = backing.is_shared();
        let Some(install) = transaction.claim(permit) else {
            drop(backing);
            return Ok(DispatchOutcome::Returned {
                value: crate::linux_abi::LINUX_ENOMEM.guest_retval(),
            });
        };

        // The dispatch transaction is exclusively claimed, but no
        // backend mutation has started. Allocate every ID and event
        // slot before arming the backend's topology-locked staging.
        let capacity = carrick_hal::FrameEventCapacity::for_event_count(2)
            .map_err(carrick_kernel::kernel::FrameInventoryReserveError::from)?;
        let reservation = kernel_context
            .kernel()
            .reserve_frame_inventory(1, 1, capacity)?;
        let inventory_transaction = reservation.transaction();
        let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
            carrick_observability::probes::HvpatchTopologyOperation::AliasMap,
            process.pid(),
            kernel_context.task().key().id.raw(),
        );
        // The lane decides who applies the staged alias
        // inventory: this arm on the host lane; the backend,
        // before its EL1 `MapAlias`, on the guest-owned lane
        // (the leaf carries the applied inventory revision).
        // The lane is fixed per MM and never demoted.
        let guest_lane =
            engine.live_descriptor_owner() == carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest;
        if let Err(error) = engine.begin_alias_inventory(reservation) {
            let abandoned = kernel_context
                .kernel()
                .frame_inventory()
                .abandon(inventory_transaction);
            debug_assert!(abandoned);
            return Err(error.into());
        }

        let leaf_access = match engine.map_host_alias(va, ipa, len, &payload, backing) {
            Ok(leaf_access) => leaf_access,
            Err(error) => {
                // A failed alias install is guest-argument-reachable
                // (an oversized/awkwardly-placed mmap can exhaust the
                // global frame IPA arena or fail hv_vm_map), so it must
                // lower to a guest errno, never abort the VM carrier —
                // one Linux process's bad mmap would otherwise kill
                // EVERY process multiplexed into this carrier.
                //
                // Stage-1/stage-2 unwind is the backend's own (RAII host
                // mappings and global-frame IPA leases); this arm rolls
                // back the two publications it armed itself: the
                // backend's alias staging — without which the NEXT guest
                // mmap fails as an "overlapping HVPatch alias inventory
                // transaction" — and the kernel's frame-inventory
                // transaction. `install` is dropped unclaimed, which
                // aborts the dispatcher's pending VMA commit and wakes
                // blocked sibling mapping syscalls.
                engine.abandon_alias_inventory();
                let abandoned = kernel_context
                    .kernel()
                    .frame_inventory()
                    .abandon(inventory_transaction);
                // A guest-lane backend that had applied the batch
                // rolled it back itself; its reservation is spent.
                debug_assert!(abandoned || guest_lane);
                drop(registry);
                drop(install);
                tracing::error!(
                    va = format_args!("{:#x}", va.raw()),
                    len = format_args!("{len:#x}"),
                    shared,
                    %error,
                    "HVPatch alias install failed; guest mmap lowered to ENOMEM"
                );
                return Ok(DispatchOutcome::Returned {
                    value: crate::linux_abi::LINUX_ENOMEM.guest_retval(),
                });
            }
        };
        use carrick_kernel::kernel::debug::HvpatchAliasInstallSite as Site;
        let guest_pid = process.pid();
        let guest_tid = self.this_tid.raw();
        let refuse = |site: Site, error: String, frame| {
            refuse_alias_install(
                kernel,
                kernel_context,
                RefuseAliasInstallSpec {
                    site,
                    guest_pid,
                    guest_tid,
                    va: va.raw(),
                    len,
                    prot,
                    shared,
                    prot_none,
                    error,
                    frame,
                },
            )
        };
        let commit = match (engine.take_alias_inventory(), guest_lane) {
            (Some(commit), false) => Some(commit),
            // Applied by the backend before publication.
            (None, true) => None,
            (None, false) => {
                return Err(refuse(
                    Site::InventoryCommitMissing,
                    "backend staged no alias inventory commit".to_owned(),
                    None,
                ));
            }
            (Some(_), true) => {
                return Err(refuse(
                    Site::InventoryPublish,
                    "guest-lane backend published an alias without applying its inventory"
                        .to_owned(),
                    None,
                ));
            }
        };
        // Publish to the kernel frame-inventory authority BEFORE
        // releasing the registry guard. Staging above made a fresh
        // shared-file frame visible to every later installer of the
        // same file through the backend's shared-frame registry
        // (`stage_mapping_in`: `frames.shared.entry(backing)`), and
        // a reuser's batch names that frame WITHOUT reserving it —
        // the authority accepts it only if the frame is already
        // live. Publishing after the release (d913972c2) let a
        // sibling stage its reuse and publish first, and its apply
        // was refused with `UnreservedFrame`: the silent rc=134
        // carrier abort of 2026-09-08 (go-build reducer, and the
        // MAP_SHARED two-process reducer 4/4). Holding the
        // guard across the apply makes publication order equal to
        // staging order, as the registry reuse relies on. Lock order
        // is unchanged: the authority mutex is a leaf
        // (`frame_inventory.rs` never calls out while holding it).
        let published = commit.map_or(Ok(()), |commit| {
            apply_hvpatch_alias_frame_inventory(kernel_context, commit, &registry)
        });
        drop(registry);
        if let Err(error) = published {
            return Err(refuse(
                Site::InventoryPublish,
                error.to_string(),
                error.frame(),
            ));
        }

        carrick_kernel::dispatch::carrier_loop::finish_host_alias_stage1_install(
            engine,
            &kernel.dispatcher,
            install,
            leaf_access,
            va,
            len,
            prot,
            prot_none,
            shared,
            success_retval,
        )
        .map_err(|failure| refuse(failure.site, failure.message, None))
    }

    pub(super) fn complete_returned(
        &mut self,
        engine: &mut E,
        kernel: &KernelState,
        value: i64,
    ) -> Result<i64, RuntimeError> {
        if self.ipc_user_return.take().is_some() {
            // This operation was loaded at its original SVC from an IPC
            // wait record, rather than forwarded through an EL1 trap frame.
            let pc = engine.current_pc()?;
            engine
                .set_reg(carrick_hal::Reg::X(0), value as u64)
                .map_err(|error| RuntimeError::Configuration(format!("IPC return x0: {error}")))?;
            engine
                .set_reg(carrick_hal::Reg::Pc, pc.wrapping_add(4))
                .map_err(|error| RuntimeError::Configuration(format!("IPC return pc: {error}")))?;
            return Ok(value);
        }
        if !matches!(
            self.syscall_completion,
            SyscallCompletionOwnership::Guest(_)
        ) {
            return Err(RuntimeError::Configuration(
                "threaded syscall completed without guest completion ownership".to_owned(),
            ));
        }
        if self.service_kernel_context.as_ref().is_some_and(|context| {
            context.thread().control_slot().native_signal_owner()
                && carrick_el1_abi::Lifecycle::gate(&*context.lifecycle_page()).serves_ring()
        }) {
            // A synchronous host wait can observe the bridge after the poll
            // boundary. Publish its event before the native return checkpoint.
            self.publish_external_ingress(kernel)?;
            engine.complete_native_signal_return(
                value,
                self.native_restart_eligible.take().unwrap_or(true),
            )?;
        } else {
            self.native_restart_eligible = None;
            engine.complete_syscall(value)?;
        }
        let SyscallCompletionOwnership::Guest(completion) = std::mem::replace(
            &mut self.syscall_completion,
            SyscallCompletionOwnership::Idle,
        ) else {
            unreachable!("guest completion ownership checked before engine completion")
        };
        completion.publish_return(&kernel.reporter, value);
        Ok(value)
    }

    pub(super) fn complete_errno(
        &mut self,
        engine: &mut E,
        kernel: &KernelState,
        errno: LinuxErrno,
    ) -> Result<i64, RuntimeError> {
        self.complete_returned(engine, kernel, errno.guest_retval())
    }

    pub(super) fn owner_wait_origin(
        &self,
    ) -> Result<carrick_hal::threaded::NativeOwnerWaitOrigin, RuntimeError> {
        use carrick_hal::threaded::NativeOwnerWaitOrigin;
        if self.ipc_user_return.is_some() {
            if !self.syscall_completion.is_idle() {
                return Err(RuntimeError::Configuration(
                    "EL0 owner wait has conflicting guest completion ownership".into(),
                ));
            }
            Ok(NativeOwnerWaitOrigin::HostEl0)
        } else {
            self.syscall_completion
                .guest("trap owner wait lost guest completion ownership")?;
            Ok(NativeOwnerWaitOrigin::HostTrap)
        }
    }

    pub(super) fn retire_owner_wait(
        &mut self,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ) -> Result<(), RuntimeError> {
        if self.owner_wait_origin()? != origin {
            return Err(RuntimeError::Configuration(
                "owner cancellation changed completion origin".into(),
            ));
        }
        match origin {
            carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap => self.retire_syscall(),
            carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0 => {
                self.ipc_user_return = None;
                self.owner_read_progress.reset();
                Ok(())
            }
        }
    }

    pub(super) fn retire_syscall(&mut self) -> Result<(), RuntimeError> {
        self.owner_read_progress.reset();
        match std::mem::replace(
            &mut self.syscall_completion,
            SyscallCompletionOwnership::Idle,
        ) {
            SyscallCompletionOwnership::Guest(_) => Ok(()),
            other => {
                self.syscall_completion = other;
                Err(RuntimeError::Configuration(
                    "threaded syscall retired without guest completion ownership".to_owned(),
                ))
            }
        }
    }

    fn complete_precompleted_child(
        &mut self,
        reporter: &CompatReporter,
        value: i64,
    ) -> Result<(), RuntimeError> {
        let completion = match std::mem::replace(
            &mut self.syscall_completion,
            SyscallCompletionOwnership::Idle,
        ) {
            SyscallCompletionOwnership::Guest(completion) => completion,
            other => {
                self.syscall_completion = other;
                return Err(RuntimeError::Configuration(
                    "child syscall completion lacks guest ownership".to_owned(),
                ));
            }
        };
        completion.publish_return(reporter, value);
        Ok(())
    }
}

fn require_non_blocking_split(
    outcome: DispatchOutcome,
    context: &str,
) -> Result<BlockingDispatchSplit, RuntimeError> {
    match carrick_kernel::kernel::continuation::split_blocking_dispatch_outcome(outcome) {
        non_blocking @ BlockingDispatchSplit::NonBlocking(_) => Ok(non_blocking),
        BlockingDispatchSplit::Blocking(blocking) => Err(RuntimeError::Configuration(format!(
            "{context}: {blocking:?}"
        ))),
    }
}

/// Publish a backend-staged HVPatch alias [`carrick_hal::FrameInventoryCommit`]
/// while proving by type that the caller holds a live
/// [`crate::fork_quiesce::FrameRegistryGuard`].
///
/// Releasing the registry guard before publication is a compile error (`E0382`).
fn apply_hvpatch_alias_frame_inventory(
    context: &KernelContext,
    commit: carrick_hal::FrameInventoryCommit<()>,
    _registry: &crate::fork_quiesce::FrameRegistryGuard<'_>,
) -> Result<(), carrick_kernel::kernel::FrameInventoryError> {
    apply_alias_frame_inventory(context, commit)
}

pub(crate) struct PendingSignalAction {
    pub(crate) term_signal: Option<i32>,
    pub(crate) stop_signal: Option<i32>,
    pub(crate) stop_generation:
        Option<carrick_kernel::kernel::JobControlStopInvalidationGeneration>,
}

impl PendingSignalAction {
    pub(super) fn ignored() -> Self {
        Self {
            term_signal: None,
            stop_signal: None,
            stop_generation: None,
        }
    }

    pub(super) fn terminate(signum: i32) -> Self {
        Self {
            term_signal: Some(signum),
            stop_signal: None,
            stop_generation: None,
        }
    }

    pub(super) fn stop(
        signum: i32,
        generation: Option<carrick_kernel::kernel::JobControlStopInvalidationGeneration>,
    ) -> Self {
        Self {
            term_signal: None,
            stop_signal: Some(signum),
            stop_generation: generation,
        }
    }
}

/// Syscall restart policies are defined in `carrick_kernel`.
pub(super) use carrick_kernel::kernel::continuation::is_restartable_syscall;

/// Run signal delivery for one iteration of the multi-threaded vCPU loop. Returns
/// `Some(outcome)` when a default-action (terminate) signal fires and the process
/// should end; `None` to keep running.
fn carrier_signal_selection_permitted(native_signal_owner: bool) -> bool {
    !native_signal_owner
}

#[allow(clippy::too_many_arguments)]
pub(super) fn service_signals_threaded<E: ThreadedEngine>(
    kernel: &Kernel,
    context: &carrick_kernel::kernel::KernelContext,
    engine: &mut E,
    this_tid: ThreadId,
    fatal_image_generation: u64,
    last_syscall_retval: Option<i64>,
    interrupted_pc: Option<u64>,
    continuation_restart: Option<carrick_kernel::kernel::continuation::RestartDecision>,
    reserved_signal: Option<carrick_kernel::kernel::continuation::ReservedSignal>,
    traps: usize,
) -> Result<Option<VcpuLoopOutcome>, RuntimeError> {
    if !carrier_signal_selection_permitted(context.thread().control_slot().native_signal_owner()) {
        // Native bindings have one retained signal owner. A reserved carrier
        // signal cannot silently be consumed by that owner's old selector.
        if reserved_signal.is_some() {
            return Err(RuntimeError::Configuration(
                "reserved carrier signal reached a native signal binding".to_owned(),
            ));
        }
        return Ok(None);
    }
    {
        let restart = continuation_restart.map(|decision| {
            decision == carrick_kernel::kernel::continuation::RestartDecision::Restart
        });
        let restart_ctx = SignalRestartContext {
            last_syscall_retval,
            interrupted_pc,
            continuation_restart: restart,
        };
        let action = match reserved_signal {
            Some(reserved) => deliver_reserved_signal_with_restart(
                engine,
                &kernel.dispatcher,
                context,
                restart_ctx,
                this_tid,
                reserved,
            )?,
            None => deliver_pending_signal_with_restart(
                engine,
                &kernel.dispatcher,
                context,
                restart_ctx,
                this_tid,
            )?,
        };
        if let Some(action) = action {
            if let Some(signum) = action.stop_signal {
                if kernel.hvpatch_process.is_some() {
                    let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(signum)
                        .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
                    if !context.kernel().stop_task_for_job_control(
                        context.task().key().id,
                        signal,
                        action.stop_generation,
                    ) {
                        return Err(RuntimeError::Configuration(format!(
                            "HVPatch default-stop lost live task {}",
                            context.task().key().id.raw()
                        )));
                    }
                } else {
                    stop_by_signal(&*kernel.dispatcher.host_signal, signum);
                }
                return Ok(None);
            }
            if let Some(signum) = action.term_signal {
                if requires_no_unwind_host_exit(kernel, engine.is_forked_child()) {
                    // Destroy a name-bound child VM (bhyve) before _exit — KVM/HVF
                    // is a no-op (fd-lifetime-bound VM). Fail before terminal
                    // publication if copied shared-file writeback is incomplete.
                    engine.process_exit_cleanup()?;
                    let out = kernel.dispatcher.stdout();
                    let err = kernel.dispatcher.stderr();
                    forked_child_die_by_signal(&*kernel.dispatcher.host_signal, signum, &out, &err);
                }
                kernel.record_fatal_signal(FatalSignalRecord {
                    image_generation: fatal_image_generation,
                    tid: context.thread().key().tid,
                    signo: signum,
                    code: 0,
                    addr: 0,
                });
                let result = assemble_run_result(kernel, 128 + signum, Some(signum), traps, false);
                return Ok(Some(VcpuLoopOutcome::ProcessExit(Box::new(result))));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod cow_refault_watch_tests {
    use super::*;

    fn fault(translation: u64, arm_generation: carrick_hal::CowArmGeneration) -> CowRefaultKey {
        CowRefaultKey {
            far: 0x6000_c229_30,
            syndrome: 0x9200_004f,
            translation: Some(translation),
            arm_generation,
        }
    }

    /// forkstackstorm with sole-owner reuse: each fork re-arms the parent's
    /// stack, the child is gone before the parent's write, and the write
    /// reuses the SAME frame in place. Every resolution names the same
    /// output, and none of them is a livelock.
    #[test]
    fn a_fork_loop_reusing_the_same_frame_is_not_a_refault_livelock() {
        let mut watch = None;
        let mut generation = carrick_hal::CowArmGeneration::UNARMED;
        for _ in 0..64 {
            generation = generation.next();
            let run = cow_refault_watch_note(&mut watch, fault(0x9b_00c2_2930, generation));
            assert!(
                run < COW_REFAULT_LIMIT,
                "fork-loop reuse counted as a livelock"
            );
        }
    }

    /// A resolver that leaves the leaf non-writable with no arm in between
    /// still fails closed at the limit.
    #[test]
    fn an_unchanged_resolution_under_one_arm_is_a_refault_livelock() {
        let mut watch = None;
        let generation = carrick_hal::CowArmGeneration::UNARMED.next();
        let runs: Vec<u32> = (0..COW_REFAULT_LIMIT)
            .map(|_| cow_refault_watch_note(&mut watch, fault(0x9b_00c2_2930, generation)))
            .collect();
        assert_eq!(runs.last(), Some(&COW_REFAULT_LIMIT));
    }

    /// A fresh frame per iteration (the copy route) resets the run, as before.
    #[test]
    fn a_fork_loop_copying_to_fresh_frames_is_not_a_refault_livelock() {
        let mut watch = None;
        let generation = carrick_hal::CowArmGeneration::UNARMED.next();
        for frame in 0..64_u64 {
            let run = cow_refault_watch_note(
                &mut watch,
                fault(0x9b_0000_0000 + frame * 0x4000, generation),
            );
            assert_eq!(run, 1);
        }
    }
}

#[cfg(test)]
#[path = "ipc_lock_park_tests.rs"]
mod ipc_lock_park_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::binding::*;
    use super::signal::lower_el0_fault;
    use super::*;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use carrick_guest_mem::GuestMemory;
    use std::time::{Duration, Instant};

    struct ContinueInterceptor;

    impl carrick_kernel::observe::SyscallInterceptor for ContinueInterceptor {
        fn intercept(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::InterceptedSyscall<'_>,
        ) -> carrick_kernel::observe::InterceptAction {
            carrick_kernel::observe::InterceptAction::Continue
        }
    }

    pub(super) fn synthetic_elf(machine: u16) -> Vec<u8> {
        const ET_EXEC: u16 = 2;
        const PT_LOAD: u32 = 1;
        let mut elf = vec![0_u8; 0x1000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x400000_u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&5_u32.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&0x400000_u64.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&0x400000_u64.to_le_bytes());
        let len = elf.len() as u64;
        elf[ph + 32..ph + 40].copy_from_slice(&len.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&len.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000_u64.to_le_bytes());
        elf
    }

    fn production_shaped_image(machine: u16) -> AddressSpace {
        AddressSpace::load_elf_bytes_with_reader_for(&synthetic_elf(machine), &|_| None, machine)
            .expect("production-shaped ELF image")
    }

    fn serialize_auxv(image: AddressSpace) -> AddressSpace {
        image
            .with_linux_initial_stack_page_size(
                [b"/fixture".as_slice()],
                std::iter::empty::<&[u8]>(),
                carrick_kernel::page_profile::DEFAULT_LINUX_PAGE_SIZE,
            )
            .expect("serialize production-shaped auxv")
    }

    fn advertises_vdso(image: &AddressSpace) -> bool {
        image.linux_auxv_image().chunks_exact(16).any(|entry| {
            u64::from_le_bytes(entry[..8].try_into().expect("auxv type word"))
                == carrick_abi::LINUX_AT_SYSINFO_EHDR
        })
    }

    fn maps_vdso(image: &AddressSpace) -> bool {
        image
            .regions()
            .iter()
            .any(|region| region.start == carrick_mem::vdso::LINUX_VDSO_BASE)
    }

    #[test]
    fn vmm_image_policy_restricts_aarch64_and_x8664_fastpaths_production_shaped_vmm_vdso_auxv_coherence()
     {
        use carrick_hal::GuestArch as _;
        use carrick_hal::aarch64_arch::Aarch64GuestArch;
        use carrick_hal::x8664_arch::X8664GuestArch;

        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_interceptor(Arc::new(ContinueInterceptor));

        let aarch64_disabled =
            carrick_kernel::vdso_policy::with_optional_vdso_for_clock_at_with_mode::<
                Aarch64GuestArch,
            >(
                production_shaped_image(Aarch64GuestArch::elf_machine()),
                dispatcher.container().clock(),
                carrick_mem::vdso::LINUX_VVAR_BASE,
                carrick_mem::vdso::LINUX_VDSO_BASE,
                false,
                carrick_kernel::vdso_policy::VdsoDebugMode::Disabled,
            )
            .expect("disabled aarch64 VMM image");
        let aarch64_disabled = serialize_auxv(aarch64_disabled);
        assert!(!maps_vdso(&aarch64_disabled));
        assert!(!advertises_vdso(&aarch64_disabled));

        let aarch64_restricted = with_vmm_vdso_for_dispatcher::<Aarch64GuestArch>(
            production_shaped_image(Aarch64GuestArch::elf_machine()),
            &dispatcher,
            false,
        )
        .expect("restricted aarch64 VMM image");
        let vdso = aarch64_restricted
            .regions()
            .iter()
            .find(|region| region.start == carrick_mem::vdso::LINUX_VDSO_BASE)
            .expect("aarch64 no-fastpaths vDSO")
            .bytes();
        let no_fastpaths = carrick_mem::vdso::vdso_image_bytes_without_fastpaths();
        assert_eq!(&vdso[..no_fastpaths.len()], no_fastpaths.as_slice());
        let aarch64_restricted = serialize_auxv(aarch64_restricted);
        assert!(maps_vdso(&aarch64_restricted));
        assert!(advertises_vdso(&aarch64_restricted));

        let x8664_restricted = with_vmm_vdso_for_dispatcher::<X8664GuestArch>(
            production_shaped_image(X8664GuestArch::elf_machine()),
            &dispatcher,
            false,
        )
        .expect("restricted x86_64 VMM image");
        let x8664_restricted = serialize_auxv(x8664_restricted);
        assert!(!maps_vdso(&x8664_restricted));
        assert!(!advertises_vdso(&x8664_restricted));

        let unrestricted = with_vmm_vdso_for_dispatcher::<Aarch64GuestArch>(
            production_shaped_image(Aarch64GuestArch::elf_machine()),
            &SyscallDispatcher::new(),
            false,
        )
        .expect("unrestricted aarch64 VMM image");
        let unrestricted = serialize_auxv(unrestricted);
        assert!(maps_vdso(&unrestricted));
        assert!(advertises_vdso(&unrestricted));
    }

    #[test]
    fn non_macos_exec_loader_accepts_visibility_contract() {
        type Loader = fn(
            &SyscallDispatcher,
            &str,
            Vec<Vec<u8>>,
            Vec<Vec<u8>>,
            bool,
        ) -> Result<AddressSpace, crate::linux_abi::LinuxErrno>;

        let loader: Loader = macos_helper_stubs::load_execve_image;
        let _ = loader;
    }

    #[test]
    fn portable_exec_loader_distinguishes_existing_et_rel_from_missing_file() {
        let directory = tempfile::tempdir().expect("fixture directory");
        let path = directory.path().join("relocatable");
        let mut bytes = vec![0; 64];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&1_u16.to_le_bytes()); // ET_REL
        let machine: u16 = if cfg!(target_arch = "x86_64") {
            62
        } else {
            183
        };
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        std::fs::write(&path, bytes).expect("write existing ET_REL");
        let dispatcher = SyscallDispatcher::new();
        let load = || {
            macos_helper_stubs::load_execve_image(
                &dispatcher,
                path.to_str().expect("UTF-8 fixture path"),
                vec![],
                vec![],
                false,
            )
        };
        let existing = load().expect_err("ET_REL is not executable");
        std::fs::remove_file(&path).expect("remove fixture");
        assert_eq!(
            load().expect_err("missing file"),
            crate::linux_abi::LINUX_ENOENT
        );
        assert_eq!(existing, crate::linux_abi::LINUX_ENOEXEC);
    }

    /// `SA_RESTART` must resume the calls `signal(7)` says it resumes, and must
    /// NOT resume the ones it says always fail with `EINTR`.
    ///
    /// The set used to be just `waitid`/`wait4`, so every other blocking call
    /// surfaced `EINTR` to a guest that had explicitly asked not to see it —
    /// libuv's `eintr_handling` failed because a synchronous `read(2)` on a
    /// pipe, interrupted by a `SA_RESTART` SIGUSR1, returned `-EINTR` instead
    /// of the 13 bytes. The negative half matters just as much: restarting
    /// `poll` or `nanosleep` would be its own divergence, silently turning a
    /// guest's interruptible wait into an uninterruptible one.
    #[test]
    fn sa_restart_restarts_exactly_the_documented_syscalls() {
        // Restarted (signal(7)): slow-device I/O, blocking open, file locks,
        // POSIX mqueues, getrandom, waits.
        for (nr, name) in [
            (63u64, "read"),
            (64, "write"),
            (65, "readv"),
            (66, "writev"),
            (67, "pread64"),
            (68, "pwrite64"),
            (69, "preadv"),
            (70, "pwritev"),
            (286, "preadv2"),
            (287, "pwritev2"),
            (29, "ioctl"),
            (56, "openat"),
            (32, "flock"),
            (25, "fcntl"),
            (182, "mq_timedsend"),
            (183, "mq_timedreceive"),
            (278, "getrandom"),
            (95, "waitid"),
            (260, "wait4"),
        ] {
            assert!(
                is_restartable_syscall(nr),
                "{name} ({nr}) is restarted under SA_RESTART"
            );
        }

        // NEVER restarted, regardless of SA_RESTART (signal(7)).
        for (nr, name) in [
            (73u64, "ppoll"),
            (72, "pselect6"),
            (22, "epoll_pwait"),
            (101, "nanosleep"),
            (115, "clock_nanosleep"),
            (188, "msgrcv"),
            (189, "msgsnd"),
            (193, "semop"),
            (192, "semtimedop"),
            (133, "rt_sigsuspend"),
            (137, "rt_sigtimedwait"),
            (4, "io_getevents"),
        ] {
            assert!(
                !is_restartable_syscall(nr),
                "{name} ({nr}) always fails with EINTR, even under SA_RESTART"
            );
        }
    }

    pub(crate) struct EndpointTestSignalPump;

    impl SignalPumpControl for EndpointTestSignalPump {
        fn start_signal_pump(
            &self,
            _registry: &Arc<dyn VcpuRegistry>,
            _futex: &Arc<dyn PlatformFutex>,
        ) {
        }
    }

    pub(crate) struct EndpointTestSignalArrival;

    impl carrick_hal::SignalArrival for EndpointTestSignalArrival {
        fn wake_all_waiters(&self) {}
    }

    #[derive(Debug, Default)]
    pub(crate) struct EndpointRecordingWaker(pub(crate) std::sync::atomic::AtomicUsize);

    impl carrick_kernel::kernel::TaskWaker for EndpointRecordingWaker {
        fn wake_task(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[derive(Default)]
    pub(crate) struct Memory(std::collections::BTreeMap<u64, Vec<u8>>);

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl carrick_guest_mem::GuestMemory for Memory {
        fn read_bytes_raw(
            &self,
            address: u64,
            length: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            self.0
                .get(&address)
                .filter(|bytes| bytes.len() == length)
                .cloned()
                .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length })
        }

        fn write_bytes_raw(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            self.0.insert(address, bytes.to_vec());
            Ok(())
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl CurrentMmMemory for Memory {}

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl threads::CloneTidMemory for Memory {
        fn read_clone_tid_bytes(
            &self,
            address: u64,
            len: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            self.read_bytes_raw(address, len)
        }

        fn write_clone_tid_bytes(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            self.write_bytes_raw(address, bytes)
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) struct DynamicCloneBackendOps;

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl HvpatchCloneBackendOps<Memory> for DynamicCloneBackendOps {
        type Prepared = (u64, u64);
        type Backend = ();

        fn prepare(
            &mut self,
            _memory: &Memory,
            _identity: carrick_aarch64::task_only::CarrierTaskIdentity,
            _entry: carrick_hal::GuestEntryRegs,
            mm_generation: u64,
            asid_generation: u64,
        ) -> Result<(Self::Prepared, carrick_hal::threaded::GuestCpuState), RuntimeError> {
            Ok((
                (mm_generation, asid_generation),
                carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                    carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                        gprs: [0; 31],
                        pc: 0x1000,
                        pstate: 0,
                        trap_pc: 0,
                        trap_pstate: 0,
                        sp_el0: 0x8000,
                        elr_el1: 0,
                        spsr_el1: 0,
                        ttbr0: 0,
                        ttbr1: 0,
                        tcr: 0,
                        sctlr_el1: 0,
                        mair_el1: 0,
                        vbar_el1: 0,
                        cpacr_el1: 0,
                        cntkctl_el1: 0,
                        tpidr_el1: 0,
                        actlr_el1: 0,
                        tpidr_el0: 0,
                        tpidrro_el0: 0,
                        contextidr_el1: 0,
                        vregs: [0; 32],
                        fpsr: 0,
                        fpcr: 0,
                        pending_resume_pc: None,
                        last_syscall_nr: None,
                        last_syscall_orig_x0: 0,
                        last_fault_esr: 0,
                        last_exit_class: 0,
                        is_forked_child: false,
                        syscall_continuation: None,
                        mm_generation,
                        asid_generation,
                    },
                ),
            ))
        }

        fn abort(&mut self, _prepared: Self::Prepared) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn commit(
            &mut self,
            _prepared: Self::Prepared,
            _directory: Arc<carrick_vmm_hvf::hvf_aarch64_engine::HvpatchCarrierTaskStateDirectory>,
        ) -> Result<Self::Backend, RuntimeError> {
            Ok(())
        }

        fn bind_child_kernel(
            &mut self,
            _backend: &mut Self::Backend,
            _token: carrick_vmm_hvf::hvf_aarch64_engine::HvpatchChildKernelBinding,
        ) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn frame_cow_owner_inventory(
            &self,
            _backend: &Self::Backend,
        ) -> Arc<dyn carrick_hal::FrameCowOwnerInventory> {
            fixed_frame_cow_owner_inventory_for_test(
                carrick_hal::ForeignOwnerGeneration::from_backend_counter(
                    std::num::NonZeroU64::new(1).unwrap(),
                ),
            )
        }

        fn activate_child(&mut self, _backend: &mut Self::Backend) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn make_binding_state(
            &mut self,
            _backend: Self::Backend,
        ) -> executor::HvpatchTaskEngineBindingState<HvfPersistentCarrier> {
            executor::HvpatchTaskEngineBindingState::<HvfPersistentCarrier>::test_only()
        }
    }

    #[derive(Default)]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) struct FakeBackendOps {
        parent_commits: usize,
        parent_rollbacks: usize,
        backend_prepare_rollbacks: usize,
        aborts: usize,
        fail_stops: usize,
        child_kernel_bound: bool,
        copied_preparations: usize,
        shared_preparations: usize,
        inventory_applies: usize,
        prepare_fails: bool,
        abort_fails: bool,
        on_prepare: Option<Arc<dyn Fn() + Send + Sync>>,
        request_parent_mm: Option<u64>,
        request_child_mm: Option<u64>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl<E: ThreadedEngine> HvpatchProcessBackendOps<E, Memory> for FakeBackendOps {
        type Prepared = ();
        type Backend = ();

        fn prepare(
            &mut self,
            _memory: &mut Memory,
            inventory: HvpatchProcessInventoryPreparation<'_>,
            request: carrick_hal::ProcessForkRequest,
            _identity: carrick_aarch64::task_only::CarrierTaskIdentity,
            mm_generation: u64,
            asid_generation: u64,
        ) -> Result<
            (
                Self::Prepared,
                carrick_hal::threaded::GuestCpuState,
                Arc<dyn VcpuRegistry>,
            ),
            RuntimeError,
        > {
            self.request_parent_mm = Some(request.plan.parent_mm());
            self.request_child_mm = Some(request.plan.child_mm());
            if self.prepare_fails {
                self.backend_prepare_rollbacks += 1;
                return Err(RuntimeError::Trap(
                    carrick_vmm_hvf::trap::TrapError::Hypervisor(
                        "simulated backend prepare error".to_owned(),
                    ),
                ));
            }
            if let Some(hook) = &self.on_prepare {
                hook();
            }
            match inventory {
                HvpatchProcessInventoryPreparation::Copied(_) => {
                    self.copied_preparations += 1;
                }
                HvpatchProcessInventoryPreparation::SharedMm { .. } => {
                    self.shared_preparations += 1;
                }
            }
            Ok((
                (),
                carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                    carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                        gprs: [0; 31],
                        pc: 0x1000,
                        pstate: 0,
                        trap_pc: 0,
                        trap_pstate: 0,
                        sp_el0: 0x8000,
                        elr_el1: 0,
                        spsr_el1: 0,
                        ttbr0: 0,
                        ttbr1: 0,
                        tcr: 0,
                        sctlr_el1: 0,
                        mair_el1: 0,
                        vbar_el1: 0,
                        cpacr_el1: 0,
                        cntkctl_el1: 0,
                        tpidr_el1: 0,
                        actlr_el1: 0,
                        tpidr_el0: 0,
                        tpidrro_el0: 0,
                        contextidr_el1: 0,
                        vregs: [0; 32],
                        fpsr: 0,
                        fpcr: 0,
                        pending_resume_pc: None,
                        last_syscall_nr: None,
                        last_syscall_orig_x0: 0,
                        last_fault_esr: 0,
                        last_exit_class: 0,
                        is_forked_child: true,
                        syscall_continuation: None,
                        mm_generation,
                        asid_generation,
                    },
                ),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            ))
        }

        fn abort(&mut self, _prepared: Self::Prepared) -> Result<(), RuntimeError> {
            self.aborts += 1;
            if self.abort_fails {
                return Err(RuntimeError::Configuration(
                    "simulated backend abort failure".to_owned(),
                ));
            }
            Ok(())
        }

        fn commit_parent(&mut self, _memory: &mut Memory) -> Result<(), RuntimeError> {
            self.parent_commits += 1;
            Ok(())
        }

        fn rollback_parent(&mut self, _memory: &mut Memory) -> Result<(), RuntimeError> {
            self.parent_rollbacks += 1;
            Ok(())
        }

        fn commit(
            &mut self,
            _prepared: Self::Prepared,
            _directory: Arc<carrick_vmm_hvf::hvf_aarch64_engine::HvpatchCarrierTaskStateDirectory>,
        ) -> Result<Self::Backend, RuntimeError> {
            Ok(())
        }

        fn apply_inventory(
            &mut self,
            _backend: &Self::Backend,
            _kernel: &Arc<carrick_kernel::kernel::Kernel>,
            _mm: carrick_kernel::kernel::MmId,
        ) -> Result<(), RuntimeError> {
            assert!(
                self.child_kernel_bound,
                "inventory must follow exact child Kernel/MM binding"
            );
            self.inventory_applies += 1;
            Ok(())
        }

        fn bind_child_kernel(
            &mut self,
            _backend: &mut Self::Backend,
            _token: carrick_vmm_hvf::hvf_aarch64_engine::HvpatchChildKernelBinding,
        ) -> Result<(), RuntimeError> {
            self.child_kernel_bound = true;
            Ok(())
        }

        fn frame_cow_owner_inventory(
            &self,
            _backend: &Self::Backend,
        ) -> Arc<dyn carrick_hal::FrameCowOwnerInventory> {
            fixed_frame_cow_owner_inventory_for_test(
                carrick_hal::ForeignOwnerGeneration::from_backend_counter(
                    std::num::NonZeroU64::new(1).unwrap(),
                ),
            )
        }

        fn activate_child(&mut self, _backend: &mut Self::Backend) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn make_binding_state(
            &mut self,
            _backend: Self::Backend,
        ) -> executor::HvpatchTaskEngineBindingState<HvfPersistentCarrier> {
            executor::HvpatchTaskEngineBindingState::<HvfPersistentCarrier>::test_only()
        }

        fn guest_sp(&self, _memory: &Memory) -> Option<u64> {
            Some(0x8000)
        }

        fn fail_stop(&mut self, error: RuntimeError) -> RuntimeError {
            self.fail_stops += 1;
            error
        }
    }

    pub(crate) struct NoopPlatformFutex;
    impl PlatformFutex for NoopPlatformFutex {
        fn private_wait(
            &self,
            _addr: u64,
            _val: u32,
            _tid: ThreadId,
            _timeout: Option<Duration>,
            _interrupted: &dyn Fn() -> bool,
        ) -> carrick_hal::FutexOutcome {
            carrick_hal::FutexOutcome::Interrupted
        }
        fn private_wake(&self, _addr: u64, _n: u32) -> u32 {
            0
        }
        fn shared_wait(
            &self,
            _location: carrick_guest_mem::SharedFutexLocation,
            _val: u32,
            _tid: ThreadId,
            _timeout: Option<Duration>,
            _interrupted: &dyn Fn() -> bool,
            _wait_enrolled: &dyn Fn(),
        ) -> i64 {
            -1
        }
        fn shared_wake(
            &self,
            _location: carrick_guest_mem::SharedFutexLocation,
            _waiter_key: usize,
            _n: u32,
        ) -> i64 {
            0
        }
        fn requeue(&self, _from: u64, _to: u64, _wake: u32, _requeue: u32) -> (u32, u32) {
            (0, 0)
        }
        fn notify_signal_pending(&self) {}
        fn notify_signal_pending_for(&self, _tid: ThreadId) {}
    }

    struct RegistrationTestKick;

    impl carrick_hal::VcpuKickDyn for RegistrationTestKick {
        fn kick(&self) {}
    }

    pub(crate) fn registration_test_handle() -> Box<dyn carrick_hal::VcpuKickDyn> {
        Box::new(RegistrationTestKick)
    }

    #[derive(Debug, Default)]
    pub(crate) struct RuntimeTestExecutorKick(
        Mutex<Option<carrick_kernel::kernel::ExecutorBinding>>,
    );

    impl carrick_kernel::kernel::ExecutorKick for RuntimeTestExecutorKick {
        fn try_bind(&self, binding: carrick_kernel::kernel::ExecutorBinding) -> bool {
            let mut current = self.0.lock();
            if current.is_some() {
                return false;
            }
            *current = Some(binding);
            true
        }

        fn unbind(&self, binding: carrick_kernel::kernel::ExecutorBinding) {
            let mut current = self.0.lock();
            if *current == Some(binding) {
                *current = None;
            }
        }

        fn rebind_exact_with(
            &self,
            predecessor: carrick_kernel::kernel::ExecutorBinding,
            successor: carrick_kernel::kernel::ExecutorBinding,
            publish: &mut dyn FnMut() -> bool,
        ) -> bool {
            let mut current = self.0.lock();
            if *current != Some(predecessor) || !publish() {
                return false;
            }
            *current = Some(successor);
            true
        }

        fn deliver_exact(&self, token: carrick_kernel::kernel::ExecutorKickToken) -> bool {
            self.0.lock().is_some_and(|binding| {
                binding.executor() == token.executor()
                    && binding.executor_epoch() == token.executor_epoch()
                    && binding.thread() == token.thread()
                    && binding.generation() == token.generation()
            })
        }

        fn current_binding(&self) -> Option<carrick_kernel::kernel::ExecutorBinding> {
            *self.0.lock()
        }
    }

    #[derive(Clone)]
    pub(crate) struct CrashCaptureTestKick;

    impl carrick_hal::VcpuKick for CrashCaptureTestKick {
        fn kick(&self) {}
    }

    pub(crate) type CrashReadTracker = Arc<Mutex<Vec<(u64, usize)>>>;

    #[derive(Clone, Copy)]
    pub(crate) struct CopyoutOwnerProbe {
        wait: carrick_el1_abi::PortalOwnerWait,
        zone: usize,
    }

    impl CopyoutOwnerProbe {
        pub(crate) fn new(
            wait: carrick_el1_abi::PortalOwnerWait,
            zone: &carrick_el1_abi::ZoneTables,
        ) -> Self {
            Self {
                wait,
                zone: zone as *const _ as usize,
            }
        }
        fn wait_if_busy(self) -> Option<carrick_el1_abi::PortalOwnerWait> {
            // SAFETY: the VM-free fixture retains the exact carrier region
            // until the test has completed every prepare and resume.
            let zone = unsafe { &*(self.zone as *const carrick_el1_abi::ZoneTables) };
            let entry =
                zone.space_entry(std::num::NonZeroU64::new(self.wait.handle().mm().raw())?)?;
            let source = entry.notifications(self.wait.handle().incarnation()).ok()?;
            if self.wait.cause() == carrick_el1_abi::PortalWaitCause::Gate
                && zone
                    .spaces
                    .gate(zone.spaces.find(self.wait.handle().mm().raw())?)
                    == 0
            {
                return None;
            }
            (source
                .observe(match self.wait.cause() {
                    carrick_el1_abi::PortalWaitCause::Gate => {
                        carrick_sched_core::spaces::notification::SpaceWaitCause::Gate
                    }
                    _ => carrick_sched_core::spaces::notification::SpaceWaitCause::Editor,
                })
                .revision()
                == self.wait.revision())
            .then_some(self.wait)
        }

        /// The owner portal's answer while the MM's gate is raised by
        /// anyone: refuse on `Gate` at the gate producer's live revision,
        /// exactly as an owner transfer step that needs an editor slot does.
        fn live_gate_wait(self) -> Option<carrick_el1_abi::PortalOwnerWait> {
            // SAFETY: the VM-free fixture retains the exact carrier region
            // until the test has completed every read and release.
            let zone = unsafe { &*(self.zone as *const carrick_el1_abi::ZoneTables) };
            let handle = self.wait.handle();
            let mm = std::num::NonZeroU64::new(handle.mm().raw())?;
            if zone.spaces.gate(zone.spaces.find(mm.get())?) == 0 {
                return None;
            }
            let revision = zone
                .space_entry(mm)?
                .notifications(handle.incarnation())
                .ok()?
                .observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Gate)
                .revision();
            // SAFETY: `revision` was sampled from this exact admitted owner's
            // Gate producer while its gate is raised.
            Some(unsafe {
                carrick_el1_abi::PortalOwnerWait::from_owner(
                    handle,
                    carrick_el1_abi::PortalWaitCause::Gate,
                    revision,
                )
            })
        }
    }

    type AtomicWordLoad = Box<dyn Fn(u64) -> Result<u32, carrick_guest_mem::MemoryError> + Send>;

    #[derive(Default)]
    pub(crate) struct CrashCaptureTestEngine {
        pub(crate) next_syscall: Option<carrick_hal::RawSyscall>,
        pub(crate) next_syscall_error: Option<TrapError>,
        /// What EL1 does on this vCPU before the next stop.
        pub(crate) while_in_guest: Option<Box<dyn FnOnce() + Send>>,
        pub(crate) native_owner: Option<Arc<carrick_el1_linux::native_process_runtime::host_test_support::NativeOwnerSignalFixture>>,
        pub(crate) native_owner_cancellations: usize,
        pub(crate) cancel_native_owner_wait_observer: Option<Box<dyn FnMut() + Send>>,
        pub(crate) completed_syscalls: Vec<i64>,
        pub(crate) native_signal_returns: Vec<(i64, bool)>,
        pub(crate) written_registers: Vec<(carrick_hal::Reg, u64)>,
        pub(crate) completion_events: Option<Arc<Mutex<Vec<&'static str>>>>,
        pub(crate) execve_installs: usize,
        pub(crate) exec_inventory_arms: usize,
        pub(crate) retirement_inventory: Option<carrick_hal::FrameInventoryReservation>,
        pub(crate) exec_inventory: Option<(
            Option<carrick_hal::FrameInventoryReservation>,
            carrick_hal::FrameInventoryReservation,
        )>,
        pub(crate) exec_support: bool,
        pub(crate) alias_support: bool,
        pub(crate) alias_guest_lane: bool,
        pub(crate) alias_flip_lane_during_map: bool,
        pub(crate) alias_drop_commit: bool,
        pub(crate) alias_fail_map: Option<String>,
        pub(crate) alias_inventory: Option<carrick_hal::FrameInventoryReservation>,
        pub(crate) alias_claimed_frame: Option<carrick_hal::FrameId>,
        pub(crate) alias_last_reservation:
            Option<(carrick_hal::KernelTransactionId, carrick_hal::FrameId)>,
        pub(crate) alias_reservation_kernel: Option<Arc<carrick_kernel::kernel::Kernel>>,
        pub(crate) alias_reservation_live_during_failed_map: bool,
        pub(crate) alias_inventory_arms: usize,
        pub(crate) alias_inventory_abandons: usize,
        pub(crate) alias_event_log: std::cell::RefCell<Vec<&'static str>>,
        pub(crate) alias_map_calls: Vec<(
            carrick_guest_mem::GuestVa,
            carrick_guest_mem::Gpa,
            u64,
            Vec<u8>,
            bool,
        )>,
        pub(crate) alias_guest_lane_context: Option<carrick_kernel::kernel::KernelContext>,
        pub(crate) snapshot_cpu: Option<carrick_hal::threaded::GuestCpuState>,
        pub(crate) frame_cow_owner_inventory: Option<Arc<dyn carrick_hal::FrameCowOwnerInventory>>,
        pub(crate) installed_table_arena_sources: usize,
        pub(crate) guest_memory: std::collections::BTreeMap<u64, Vec<u8>>,
        pub(crate) read_tracker: Option<CrashReadTracker>,
        pub(crate) fail_read_at: Option<u64>,
        /// A page whose live leaf a move holds staged (#3232).
        pub(crate) staged_page: Option<u64>,
        pub(crate) atomic_word: Option<AtomicWordLoad>,
        pub(crate) fail_execve_into: Option<String>,
        pub(crate) terminal_continuation_discards: usize,
        pub(crate) mailbox_slot: Option<usize>,
        pub(crate) owner_file_fault_outcome: Option<carrick_hal::OwnerFileFaultOutcome>,
        pub(crate) owner_file_fault_services: usize,
        pub(crate) copyout_prepare: Option<Box<dyn FnMut() -> Option<carrick_guest_mem::OwnedMemoryWait> + Send>>,
        pub(crate) prepare_dependency: Option<carrick_guest_mem::OwnedMemoryWait>,
        pub(crate) prepared_write_context: Option<carrick_kernel::kernel::KernelContext>,
        pub(crate) prepared_cancels: usize,
        pub(crate) prepared_commits: usize,
        pub(crate) prepared_attempts: usize,
        pub(crate) copyout_owner_probe: Option<CopyoutOwnerProbe>,
        // An admitted owner MM whose portal reads refuse on its live gate.
        pub(crate) live_owner_gate: Option<CopyoutOwnerProbe>,
        // The admitted owner MM core capture reads through its exclusion;
        // `None` keeps the host-owned ordinary read.
        pub(crate) core_owner: Option<u64>,
        // Backing pages whose read depends on another holder's gate.
        pub(crate) backing_owner_waits: std::collections::BTreeMap<u64, CopyoutOwnerProbe>,
        // Every page the excluded backing read served, in order.
        pub(crate) backing_reads: Option<CrashReadTracker>,
        // A backing page another holder's retained reader pins until ready.
        pub(crate) backing_physical: Option<(u64, carrick_guest_mem::OwnedMemoryWait)>,
        // A real MM gate transition at the first unprepared output boundary.
        pub(crate) close_gate_after_write: Option<(usize, u64)>,
        // Independent payload mapping used by the recvfrom metadata fixture.
        pub(crate) uncontended_payload: Option<u64>,
        pub(crate) uncontended_reads: bool,
        // Frame result, result already completed when injected, restart flag.
        pub(crate) injected_signals: Vec<(Option<i64>, Option<i64>, bool)>,
        // The frame-COW resolver (the HVF one refills the EL1 grant chain).
        pub(crate) frame_cow_fault: Option<FrameCowFault>,
        pub(crate) in_process_fork: bool,
        pub(crate) owner_fork_wait_once: Option<carrick_el1_abi::PortalOwnerWait>,
        pub(crate) write_bytes_supply_once: Option<carrick_guest_mem::MemorySupplyRequest>,
        pub(crate) supply_memory_outcomes: std::sync::Mutex<
            std::collections::VecDeque<Result<bool, carrick_guest_mem::MemoryError>>,
        >,
        pub(crate) supply_memory_calls: std::sync::atomic::AtomicUsize,
    }

    pub(crate) type FrameCowFault =
        Box<dyn FnMut(u64, u64) -> carrick_hal::CowFaultResolution + Send>;

    struct TestPreparedClear<'a> {
        engine: &'a mut CrashCaptureTestEngine,
        address: u64,
        committed: bool,
    }
    impl carrick_guest_mem::PreparedGuestWrite for TestPreparedClear<'_> {
        fn commit(mut self: Box<Self>, outputs: &[&[u8]]) {
            let context = self.engine.prepared_write_context.as_ref().unwrap();
            assert!(
                !context.kernel().task_key_is_live(context.task().key())
                    || !context.exact_thread_is_live(),
                "prepared clear committed before exact signal-visible retirement"
            );
            assert_eq!(outputs, &[&[0_u8; 4][..]]);
            self.engine
                .guest_memory
                .insert(self.address, outputs[0].to_vec());
            self.engine.prepared_commits += 1;
            self.committed = true;
        }
    }
    impl Drop for TestPreparedClear<'_> {
        fn drop(&mut self) {
            if !self.committed {
                self.engine.prepared_cancels += 1;
            }
        }
    }

    struct TestPreparedCopyout<'a> {
        engine: &'a mut CrashCaptureTestEngine,
        addresses: Vec<u64>,
        committed: bool,
    }
    impl carrick_guest_mem::PreparedGuestWrite for TestPreparedCopyout<'_> {
        fn commit(mut self: Box<Self>, outputs: &[&[u8]]) {
            assert_eq!(outputs.len(), self.addresses.len());
            for (address, bytes) in self.addresses.iter().zip(outputs) {
                self.engine.guest_memory.insert(*address, bytes.to_vec());
            }
            self.engine.prepared_commits += 1;
            self.committed = true;
        }
    }
    impl Drop for TestPreparedCopyout<'_> {
        fn drop(&mut self) {
            if !self.committed {
                self.engine.prepared_cancels += 1;
            }
        }
    }

    impl carrick_guest_mem::GuestMemory for CrashCaptureTestEngine {
        fn atomic_load_user_u32(
            &self,
            address: u64,
        ) -> Result<u32, carrick_guest_mem::MemoryError> {
            if let Some(load) = &self.atomic_word {
                return load(address);
            }
            let bytes = self.read_bytes_raw(address, 4)?;
            Ok(u32::from_ne_bytes(bytes.try_into().unwrap()))
        }

        fn user_memory_venue(&self) -> carrick_guest_mem::UserMemoryVenue {
            if self.prepare_dependency.is_some()
                || self.copyout_owner_probe.is_some()
                || self.copyout_prepare.is_some()
                || self.write_bytes_supply_once.is_some()
            {
                carrick_guest_mem::UserMemoryVenue::Owner
            } else {
                carrick_guest_mem::UserMemoryVenue::Legacy
            }
        }
        fn prepare_write(
            &mut self,
            ranges: &[carrick_guest_mem::GuestWriteRange],
        ) -> Result<
            Box<dyn carrick_guest_mem::PreparedGuestWrite + '_>,
            carrick_guest_mem::MemoryPrepareError,
        > {
            self.prepared_attempts += 1;
            if let Some(request) = self.write_bytes_supply_once.take() {
                return Err(carrick_guest_mem::MemoryPrepareError::Supply(request));
            }
            if ranges.len() == 1 && self.uncontended_payload == Some(ranges[0].address().raw()) {
                return Ok(Box::new(TestPreparedCopyout {
                    addresses: ranges.iter().map(|range| range.address().raw()).collect(),
                    engine: self,
                    committed: false,
                }));
            }
            if let Some(wait) = &self.prepare_dependency
                && !wait.0.is_ready()
            {
                return Err(carrick_guest_mem::MemoryPrepareError::Physical(
                    wait.clone(),
                ));
            }
            if let Some(prepare) = &mut self.copyout_prepare {
                if let Some(wait) = prepare() {
                    return Err(carrick_guest_mem::MemoryPrepareError::Physical(wait));
                }
                return Ok(Box::new(TestPreparedCopyout {
                    addresses: ranges.iter().map(|range| range.address().raw()).collect(),
                    engine: self,
                    committed: false,
                }));
            }
            if let Some(probe) = self.copyout_owner_probe {
                if let Some(wait) = probe.wait_if_busy() {
                    return Err(carrick_guest_mem::MemoryPrepareError::OwnerWait(wait));
                }
                return Ok(Box::new(TestPreparedCopyout {
                    addresses: ranges.iter().map(|range| range.address().raw()).collect(),
                    engine: self,
                    committed: false,
                }));
            }
            let wait = self.prepare_dependency.as_ref().unwrap();
            if !wait.0.is_ready() {
                return Err(carrick_guest_mem::MemoryPrepareError::Physical(
                    wait.clone(),
                ));
            }
            assert_eq!(ranges.len(), 1);
            assert_eq!(ranges[0].len(), 4);
            Ok(Box::new(TestPreparedClear {
                engine: self,
                address: ranges[0].address().raw(),
                committed: false,
            }))
        }

        fn read_bytes_raw(
            &self,
            address: u64,
            length: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            if let Some(wait) = self
                .live_owner_gate
                .and_then(CopyoutOwnerProbe::live_gate_wait)
                .or_else(|| {
                    self.copyout_owner_probe
                        .filter(|_| !self.uncontended_reads)
                        .and_then(CopyoutOwnerProbe::wait_if_busy)
                })
            {
                return Err(carrick_guest_mem::MemoryError::ReadSuspended(Box::new(
                    carrick_guest_mem::MemoryReadSuspension {
                        wait: carrick_guest_mem::MemoryReadWait::Owner(wait),
                        continuation: carrick_guest_mem::OwnedReadContinuation::new((
                            address, length,
                        )),
                    },
                )));
            }
            if self.fail_read_at == Some(address) {
                return Err(carrick_guest_mem::MemoryError::OutOfBounds { address, length });
            }
            if let Some(tracker) = &self.read_tracker {
                tracker.lock().push((address, length));
            }
            Ok(self
                .guest_memory
                .get(&address)
                .filter(|bytes| bytes.len() == length)
                .cloned()
                .unwrap_or_else(|| vec![0; length]))
        }

        fn resume_read(
            &self,
            continuation: carrick_guest_mem::OwnedReadContinuation,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            let (address, length) = continuation.take::<(u64, usize)>().unwrap();
            self.read_bytes_raw(address, length)
        }

        fn supply_memory(
            &self,
            _request: carrick_guest_mem::MemorySupplyRequest,
        ) -> Result<bool, carrick_guest_mem::MemoryError> {
            self.supply_memory_calls
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.supply_memory_outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(true))
        }

        fn write_bytes_raw(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), carrick_guest_mem::MemoryError> {
            if let Some(request) = self.write_bytes_supply_once.take() {
                return Err(carrick_guest_mem::MemoryError::Supply(Box::new(request)));
            }
            if let Some(probe) = self.copyout_owner_probe
                && let Some(wait) = probe.wait_if_busy()
            {
                return Err(carrick_guest_mem::MemoryError::OwnerWait(wait));
            }
            self.guest_memory.insert(address, bytes.to_vec());
            if let Some((zone, mm)) = self.close_gate_after_write.take() {
                // SAFETY: the scoped test retains this aligned zone throughout.
                let zone = unsafe { &*(zone as *const carrick_el1_abi::ZoneTables) };
                zone.spaces.raise(zone.spaces.find(mm).unwrap());
            }
            Ok(())
        }
    }

    impl carrick_guest_mem::CurrentMmMemory for CrashCaptureTestEngine {}

    /// Identity stage-1; the backing read never consults the owner portal
    /// (`read_bytes_raw`), only another holder's gate where one is armed.
    impl carrick_hal::core_read::CoreMemorySource for CrashCaptureTestEngine {
        fn core_memory_mm(&self) -> Option<u64> {
            self.core_owner
        }

        fn core_stage1_output(
            &self,
            va: carrick_guest_mem::GuestVa,
        ) -> Result<
            carrick_guest_arch::LeafRead<Option<carrick_guest_mem::Gpa>>,
            carrick_guest_mem::MemoryError,
        > {
            if self.staged_page == Some(va.raw() & !0xfff) {
                return Ok(carrick_guest_arch::LeafRead::InFlight);
            }
            Ok(carrick_guest_arch::LeafRead::Settled(Some(
                carrick_guest_mem::Gpa::new(va.raw()),
            )))
        }

        fn read_core_backing(
            &self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
            va: carrick_guest_mem::GuestVa,
            _output: carrick_guest_mem::Gpa,
            length: usize,
        ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
            assert_eq!(Some(excluded.key()), self.core_owner);
            if let Some(probe) = self.live_owner_gate {
                assert!(
                    probe.live_gate_wait().is_some(),
                    "a core backing read runs while capture holds the MM's gate"
                );
            }
            let address = va.raw();
            if let Some(wait) = self
                .backing_owner_waits
                .get(&address)
                .and_then(|probe| probe.live_gate_wait())
            {
                return Err(carrick_guest_mem::MemoryError::ReadSuspended(Box::new(
                    carrick_guest_mem::MemoryReadSuspension {
                        wait: carrick_guest_mem::MemoryReadWait::Owner(wait),
                        continuation: carrick_guest_mem::OwnedReadContinuation::new((
                            address, length,
                        )),
                    },
                )));
            }
            if let Some((_, wait)) = self
                .backing_physical
                .as_ref()
                .filter(|(page, wait)| *page == address && !wait.0.is_ready())
            {
                return Err(carrick_guest_mem::MemoryError::Physical(wait.clone()));
            }
            if self.fail_read_at == Some(address) {
                return Err(carrick_guest_mem::MemoryError::OutOfBounds { address, length });
            }
            if let Some(tracker) = &self.backing_reads {
                tracker.lock().push((address, length));
            }
            Ok(self
                .guest_memory
                .get(&address)
                .filter(|bytes| bytes.len() == length)
                .cloned()
                .unwrap_or_else(|| vec![0; length]))
        }
    }

    impl carrick_hal::RegAccess for CrashCaptureTestEngine {
        fn get_reg(&self, _register: carrick_hal::Reg) -> Result<u64, carrick_hal::OsError> {
            Ok(0)
        }

        fn set_reg(
            &mut self,
            register: carrick_hal::Reg,
            value: u64,
        ) -> Result<(), carrick_hal::OsError> {
            self.written_registers.push((register, value));
            Ok(())
        }

        fn get_sys_reg(&self, _register: carrick_hal::SysReg) -> Result<u64, carrick_hal::OsError> {
            Ok(0)
        }

        fn set_sys_reg(
            &mut self,
            _register: carrick_hal::SysReg,
            _value: u64,
        ) -> Result<(), carrick_hal::OsError> {
            Ok(())
        }

        fn get_vreg(&self, _register: u32) -> Result<u128, carrick_hal::OsError> {
            Ok(0)
        }

        fn set_vreg(&mut self, _register: u32, _value: u128) -> Result<(), carrick_hal::OsError> {
            Ok(())
        }

        fn get_fpcr(&self) -> Result<u64, carrick_hal::OsError> {
            Ok(0)
        }

        fn set_fpcr(&mut self, _value: u64) -> Result<(), carrick_hal::OsError> {
            Ok(())
        }

        fn get_fpsr(&self) -> Result<u64, carrick_hal::OsError> {
            Ok(0)
        }

        fn set_fpsr(&mut self, _value: u64) -> Result<(), carrick_hal::OsError> {
            Ok(())
        }
    }

    impl carrick_hal::SyscallTrap for CrashCaptureTestEngine {
        fn next_syscall(&mut self) -> Result<Option<carrick_hal::RawSyscall>, TrapError> {
            if let Some(guest) = self.while_in_guest.take() {
                guest();
            }
            if let Some(error) = self.next_syscall_error.take() {
                return Err(error);
            }
            Ok(self.next_syscall.take())
        }

        fn current_pc(&self) -> Result<u64, TrapError> {
            Ok(match &self.snapshot_cpu {
                Some(carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu)) => cpu.pc,
                _ => 0,
            })
        }

        fn complete_syscall(&mut self, return_value: i64) -> Result<(), TrapError> {
            self.completed_syscalls.push(return_value);
            if let Some(events) = &self.completion_events {
                events.lock().push("engine");
            }
            Ok(())
        }

        fn execve_into(&mut self, _new_image: &AddressSpace) -> Result<(), TrapError> {
            self.execve_installs += 1;
            if let Some(reason) = &self.fail_execve_into {
                return Err(TrapError::Hypervisor(reason.clone()));
            }
            Ok(())
        }

        fn begin_alias_inventory(
            &mut self,
            mut reservation: carrick_hal::FrameInventoryReservation,
        ) -> Result<(), TrapError> {
            self.alias_event_log
                .borrow_mut()
                .push("begin_alias_inventory");
            if !self.alias_support {
                drop(reservation);
                return Err(TrapError::Hypervisor(
                    "backend does not expose alias frame inventory".to_owned(),
                ));
            }
            self.alias_inventory_arms += 1;
            let tx = reservation.transaction();
            let frame = reservation
                .claim_frame()
                .expect("test alias reservation has frame candidate");
            self.alias_last_reservation = Some((tx, frame));
            self.alias_claimed_frame = Some(frame);
            if self.alias_inventory.replace(reservation).is_some() {
                return Err(TrapError::Hypervisor(
                    "overlapping test alias inventory transaction".to_owned(),
                ));
            }
            Ok(())
        }

        fn take_alias_inventory(&mut self) -> Option<carrick_hal::FrameInventoryCommit<()>> {
            self.alias_event_log
                .borrow_mut()
                .push("take_alias_inventory");
            let mut reservation = self.alias_inventory.take()?;
            let frame = self
                .alias_claimed_frame
                .take()
                .unwrap_or_else(|| reservation.claim_frame().expect("test alias frame"));
            if self.alias_drop_commit {
                if self.alias_guest_lane
                    && let Some(context) = &self.alias_guest_lane_context
                {
                    let transaction = reservation.transaction();
                    let mapping = reservation.claim_mapping().expect("test alias mapping");
                    let generation = carrick_hal::MappingGeneration::from_backend_counter(
                        std::num::NonZeroU64::new(1).unwrap(),
                    );
                    reservation
                        .push(carrick_hal::FrameInventoryEvent::PrepareMapping {
                            transaction,
                            frame,
                            mapping,
                            generation,
                            gpa: carrick_guest_mem::Gpa::new(0x8000),
                            length: carrick_hal::FrameLength::from_mapping_extent(
                                std::num::NonZeroU64::new(0x4000).unwrap(),
                            ),
                            permissions: carrick_hal::MemPerms {
                                read: true,
                                write: true,
                                exec: false,
                            },
                        })
                        .expect("test alias prepare");
                    reservation
                        .push(carrick_hal::FrameInventoryEvent::PublishMapping {
                            transaction,
                            mapping,
                            generation,
                        })
                        .expect("test alias publish");
                    let commit = reservation.commit(());
                    apply_alias_frame_inventory(context, commit)
                        .expect("guest-lane backend applies alias inventory");
                }
                return None;
            }
            let transaction = reservation.transaction();
            let mapping = reservation.claim_mapping().expect("test alias mapping");
            let generation = carrick_hal::MappingGeneration::from_backend_counter(
                std::num::NonZeroU64::new(1).unwrap(),
            );
            reservation
                .push(carrick_hal::FrameInventoryEvent::PrepareMapping {
                    transaction,
                    frame,
                    mapping,
                    generation,
                    gpa: carrick_guest_mem::Gpa::new(0x8000),
                    length: carrick_hal::FrameLength::from_mapping_extent(
                        std::num::NonZeroU64::new(0x4000).unwrap(),
                    ),
                    permissions: carrick_hal::MemPerms {
                        read: true,
                        write: true,
                        exec: false,
                    },
                })
                .expect("test alias prepare");
            reservation
                .push(carrick_hal::FrameInventoryEvent::PublishMapping {
                    transaction,
                    mapping,
                    generation,
                })
                .expect("test alias publish");
            Some(reservation.commit(()))
        }

        fn abandon_alias_inventory(&mut self) -> bool {
            self.alias_event_log
                .borrow_mut()
                .push("abandon_alias_inventory");
            self.alias_inventory_abandons += 1;
            self.alias_claimed_frame = None;
            self.alias_inventory.take().is_some()
        }

        fn map_host_alias(
            &mut self,
            va: carrick_guest_mem::GuestVa,
            ipa: carrick_guest_mem::Gpa,
            len: u64,
            payload: &[u8],
            backing: carrick_hal::HostAliasBacking,
        ) -> Result<carrick_hal::HostAliasLeafAccess, TrapError> {
            self.alias_event_log.borrow_mut().push("map_host_alias");
            if self.alias_flip_lane_during_map {
                self.alias_guest_lane = !self.alias_guest_lane;
            }
            self.alias_map_calls
                .push((va, ipa, len, payload.to_vec(), backing.is_shared()));
            if let Some(reason) = self.alias_fail_map.take() {
                if let (Some(kernel), Some((tx, frame))) = (
                    self.alias_reservation_kernel.as_ref(),
                    self.alias_last_reservation,
                ) {
                    self.alias_reservation_live_during_failed_map = kernel
                        .frame_inventory()
                        .pending_reservation_for_frame(frame)
                        == Some(tx);
                }
                return Err(TrapError::Hypervisor(reason));
            }
            Ok(carrick_hal::HostAliasLeafAccess::new(true, false))
        }

        fn begin_exec_inventory(
            &mut self,
            retired: Option<carrick_hal::FrameInventoryReservation>,
            replacement: carrick_hal::FrameInventoryReservation,
        ) -> Result<(), TrapError> {
            self.exec_inventory_arms += 1;
            if self.exec_support {
                self.exec_inventory = Some((retired, replacement));
            } else {
                drop((retired, replacement));
            }
            Ok(())
        }

        fn take_exec_inventory(&mut self) -> Option<carrick_hal::ExecInventoryCommits> {
            let (retired, mut replacement) = self.exec_inventory.take()?;
            drop(retired);
            let transaction = replacement.transaction();
            let frame = replacement
                .claim_frame()
                .expect("test exec frame candidate");
            let mapping = replacement
                .claim_mapping()
                .expect("test exec mapping candidate");
            let generation = carrick_hal::MappingGeneration::from_backend_counter(
                std::num::NonZeroU64::new(1).unwrap(),
            );
            replacement
                .push(carrick_hal::FrameInventoryEvent::PrepareMapping {
                    transaction,
                    frame,
                    mapping,
                    generation,
                    gpa: carrick_guest_mem::Gpa::new(0x4000),
                    length: carrick_hal::FrameLength::from_mapping_extent(
                        std::num::NonZeroU64::new(0x4000).unwrap(),
                    ),
                    permissions: carrick_hal::MemPerms {
                        read: true,
                        write: true,
                        exec: false,
                    },
                })
                .expect("test exec prepare mapping");
            replacement
                .push(carrick_hal::FrameInventoryEvent::PublishMapping {
                    transaction,
                    mapping,
                    generation,
                })
                .expect("test exec publish mapping");
            Some((None, Some(replacement.commit(()))))
        }

        fn frame_inventory_exec_extent_counts(&self, _new_image: &AddressSpace) -> (usize, usize) {
            if self.exec_support { (0, 1) } else { (0, 0) }
        }

        fn inject_signal(&mut self, signal: carrick_hal::SignalInjection) -> Result<(), TrapError> {
            self.injected_signals.push((
                signal.pending_syscall_retval,
                self.completed_syscalls.last().copied(),
                signal.restart_syscall,
            ));
            Ok(())
        }

        fn restore_from_sigframe(&mut self) -> Result<u64, TrapError> {
            Ok(0)
        }
    }

    impl ThreadedEngine for CrashCaptureTestEngine {
        fn complete_native_signal_return(
            &mut self,
            value: i64,
            restart_eligible: bool,
        ) -> Result<(), TrapError> {
            self.native_signal_returns.push((value, restart_eligible));
            Ok(())
        }
        fn cancel_native_fault_wait(&mut self) -> Result<(), TrapError> {
            if let Some(carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu)) = &self.snapshot_cpu {
                assert!(cpu.syscall_continuation.is_none());
                assert_eq!(cpu.pstate & 0xf, 0);
            }
            self.native_owner
                .as_ref()
                .expect("real native signal owner")
                .cancel_root();
            self.native_owner_cancellations += 1;
            Ok(())
        }
        fn cancel_native_owner_wait(
            &mut self,
            origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
        ) -> Result<(), TrapError> {
            if let Some(carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu)) = &self.snapshot_cpu {
                assert_eq!(
                    cpu.syscall_continuation.is_some(),
                    origin == carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap
                );
                if origin == carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0 {
                    assert_eq!(cpu.pstate & 0xf, 0);
                }
            }
            if let Some(observer) = self.cancel_native_owner_wait_observer.as_mut() {
                observer();
            }
            self.native_owner
                .as_ref()
                .expect("real native signal owner")
                .cancel_root();
            self.native_owner_cancellations += 1;
            Ok(())
        }
        type Arch = carrick_hal::Aarch64GuestArch;
        type KickHandle = CrashCaptureTestKick;
        type SiblingSpec = ();
        type ProcessSpec = ();

        fn install_stage1_table_arena_source(
            &mut self,
            _source: Box<dyn carrick_mmu_core::aarch64::TableArenaSource>,
        ) -> Result<(), TrapError> {
            self.installed_table_arena_sources += 1;
            Ok(())
        }

        fn live_descriptor_owner(&self) -> carrick_mmu_core::aarch64::LiveDescriptorOwner {
            self.alias_event_log
                .borrow_mut()
                .push("live_descriptor_owner");
            if self.alias_guest_lane {
                carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest
            } else {
                carrick_mmu_core::aarch64::LiveDescriptorOwner::Host
            }
        }

        fn supports_in_process_fork(&self) -> bool {
            self.in_process_fork
        }

        fn take_guest_run_receipt_ns(&mut self) -> u64 {
            0
        }

        fn discard_terminal_syscall_continuation(&mut self) -> Result<(), TrapError> {
            self.terminal_continuation_discards += 1;
            Ok(())
        }

        fn resolve_frame_cow_fault(
            &mut self,
            syndrome: u64,
            far: u64,
        ) -> Result<carrick_hal::CowFaultResolution, TrapError> {
            Ok(self
                .frame_cow_fault
                .as_mut()
                .map_or(carrick_hal::CowFaultResolution::NotCow, |resolve| {
                    resolve(syndrome, far)
                }))
        }

        fn mailbox_slot(&self) -> Option<usize> {
            self.mailbox_slot
        }

        fn service_owner_file_fault(
            &mut self,
            _mm_key: u64,
            _request_generation: u64,
        ) -> Result<Option<carrick_hal::OwnerFileFaultOutcome>, TrapError> {
            self.owner_file_fault_services += 1;
            Ok(self.owner_file_fault_outcome.take())
        }

        fn frame_cow_owner_inventory(
            &self,
        ) -> Option<Arc<dyn carrick_hal::FrameCowOwnerInventory>> {
            self.frame_cow_owner_inventory.as_ref().map(Arc::clone)
        }

        fn prepare_exec_address_space(
            &mut self,
            _root_slot_base: u64,
            _root_slot_size: u64,
            _asid: u16,
        ) -> Result<(), TrapError> {
            if self.exec_support {
                Ok(())
            } else {
                Err(TrapError::Hypervisor(
                    "crash timeout test does not prepare exec address spaces".to_owned(),
                ))
            }
        }

        fn bind_task_snapshot_identity(&mut self, mm_generation: u64, asid_generation: u64) {
            if let Some(carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu)) =
                self.snapshot_cpu.as_mut()
            {
                let cpu = Arc::make_mut(cpu);
                cpu.mm_generation = mm_generation;
                cpu.asid_generation = asid_generation;
            }
        }

        fn begin_retirement_inventory(
            &mut self,
            reservation: carrick_hal::FrameInventoryReservation,
        ) -> Result<(), TrapError> {
            if self.retirement_inventory.replace(reservation).is_some() {
                return Err(TrapError::Hypervisor(
                    "test engine received overlapping retirement inventory".to_owned(),
                ));
            }
            Ok(())
        }

        fn snapshot_guest_state_for_publication(
            &mut self,
        ) -> Result<carrick_hal::threaded::GuestCpuState, TrapError> {
            if self.exec_support {
                return self.snapshot_cpu.clone().ok_or_else(|| {
                    TrapError::Hypervisor(
                        "exec-capable crash test engine lost snapshot template".to_owned(),
                    )
                });
            }
            Err(TrapError::Hypervisor(
                "crash timeout test does not snapshot executor state".to_owned(),
            ))
        }

        fn aarch64_core_registers(
            &self,
        ) -> Result<Option<carrick_hal::Aarch64CoreRegisters>, TrapError> {
            Ok(Some(carrick_hal::Aarch64CoreRegisters::default()))
        }

        fn kick_handle(&self) -> Self::KickHandle {
            CrashCaptureTestKick
        }

        fn wait_for_vcpu_slot() {}

        fn build_sibling_spec(
            &self,
            _entry: carrick_hal::GuestEntryRegs,
        ) -> Result<Self::SiblingSpec, TrapError> {
            Ok(())
        }

        fn materialize_sibling(_spec: Self::SiblingSpec) -> Result<Self, TrapError> {
            Ok(Self::default())
        }

        fn program_counter(&self) -> Result<u64, TrapError> {
            Ok(0)
        }

        fn set_guest_sp_el0(&self, _sp: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn set_guest_thread_id(&self, _tid: u64) -> Result<(), TrapError> {
            Ok(())
        }

        fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
            Arc::new(carrick_hal::GenericVcpuRegistry::new())
        }
    }

    pub(super) fn suffix_failure_test_job(
        kernel: &Kernel,
        state: ThreadRuntimeState<CrashCaptureTestEngine>,
        phase: HvpatchProductionPhase,
        external_exec: Option<carrick_kernel::kernel::control::ExecWork>,
    ) -> ProductionHvpatchLoopJob<CrashCaptureTestEngine> {
        let result = HvpatchLoopResult::pending();
        let completion = continuation::LogicalJobCompletion::pending();
        ProductionHvpatchLoopJob {
            kernel: Arc::clone(kernel),
            state,
            phase,
            registration_wait: None,
            slot_wait: None,
            terminal_settlement: HvpatchExternalTerminalSettlement::new(result, completion.clone()),
            terminal_result: None,
            completion,
            traps: 0,
            budget_floor: 0,
            seen_signal_progress: signal_progress_count(),
            last_signal_progress: Instant::now(),
            terminal_runtime: PersistentTerminalRuntimeState::Resident,
            pending_terminal_retirement: None,
            pending_terminal_inventory: None,
            external_exec,
        }
    }

    macro_rules! test_carrier_graph_with_dispatcher {
        ($pid:expr, $dispatcher:expr) => {
            test_carrier_graph_with_dispatcher!($pid, $dispatcher, None)
        };
        ($pid:expr, $dispatcher:expr, $clock:expr) => {{
            let (process, root) =
                crate::hvpatch::process_context_for_tests_with_clock($pid, $clock);
            $dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
            let kernel = Arc::new(KernelState::new(
                $dispatcher,
                Arc::new(EndpointTestSignalPump),
                Arc::new(EndpointTestSignalArrival),
                Some(process.clone()),
                None,
            ));
            let runtime = Arc::clone(kernel.hvpatch_runtime.as_ref().unwrap());
            let (scheduler, _) = runtime.continuation_services(root.kernel());
            runtime
                .persistent_bindings()
                .install_scheduler(&scheduler)
                .unwrap();
            let mut root_state = executor::tests::task_state(&root, 500);
            root_state.asid_generation = process.asid_generation();
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut root_state.cpu else {
                unreachable!()
            };
            Arc::make_mut(cpu).asid_generation = process.asid_generation();
            let root_generation = root
                .thread()
                .publish_initial_task_state(root_state.clone())
                .unwrap();
            let root_binding = executor::tests::hvpatch_test_binding(&root, &root_state, 600);
            let dormant = runtime
                .persistent_bindings()
                .prepare_submission(
                    &scheduler,
                    executor::TaskSubmissionShape::Root,
                    None,
                    Arc::clone(root.thread()),
                    root_generation,
                    Arc::clone(&root_binding),
                )
                .unwrap();
            executor::tests::activate_hvpatch_test_submission(
                dormant,
                &scheduler,
                &root,
                &root_state,
                root_generation,
                root_binding.as_ref(),
            );
            (runtime, scheduler, kernel, root, process, root_generation)
        }};
    }
    pub(crate) use test_carrier_graph_with_dispatcher;

    /// Shared test fixture for an EL1 zone + admitted `MmPortal` bound to a
    /// carrier slot, reused across `vcpu_loop` unit tests (`zone.rs`,
    /// `ipc_lock_park_tests.rs`).
    pub(super) struct TestOwnerZonePortal {
        pub(super) zone: &'static carrick_el1_abi::ZoneTables,
        pub(super) region_ptr: *mut u8,
        pub(super) mm_raw: u64,
        portal: &'static carrick_el1_linux::mm_portal::MmPortal<
            'static,
            carrick_el1_linux::mm_portal::test_support::NoPin,
        >,
        handle: carrick_core_abi::El1MmHandle,
    }

    impl TestOwnerZonePortal {
        pub(super) fn new_zone_only() -> &'static carrick_el1_abi::ZoneTables {
            Box::leak(Box::new(
                carrick_el1_linux::mm_portal::test_support::Region::new(),
            ))
            .zone()
        }

        pub(super) fn new_leaked(mm_raw: u64, carrier_id: u64) -> Self {
            use carrick_el1_linux::mm_portal::{
                MmPortal,
                test_support::{ROOT, Region, admit_notified, nodes},
            };
            let carrier = std::num::NonZeroU64::new(carrier_id).expect("nonzero carrier id");
            let region = Box::leak(Box::new(Region::new()));
            let zone = region.zone();
            let mm = admit_notified(region, mm_raw, ROOT, 1, 0);
            let view = Box::leak(Box::new(nodes(region)));
            let portal = Box::leak(Box::new(
                MmPortal::new(carrier, region.table(), &zone.spaces, view)
                    .with_zone(zone)
                    .unwrap(),
            ));
            let handle = portal.admitted_handle(mm, 0).unwrap();
            assert!(region.portal_slots().bind_carrier(carrier));
            Self {
                zone,
                region_ptr: region.ptr.as_ptr(),
                mm_raw: mm.raw(),
                portal,
                handle,
            }
        }

        pub(super) fn observe_editor_wait(&self) -> carrick_core_abi::PortalOwnerWait {
            self.portal
                .observe_wait(self.handle, carrick_core_abi::PortalWaitCause::Editor)
                .unwrap()
                .unwrap()
        }

        pub(super) fn try_begin_editor(
            zone: &'static carrick_el1_abi::ZoneTables,
            space_mm: u64,
            mm_raw: u64,
            slot: u8,
            worker: u32,
        ) -> impl Drop + 'static {
            let access = carrick_el1::substrate::sched::object_wait::space_access(
                zone,
                carrick_sched_core::SlotId::new(slot),
            );
            access
                .try_begin_edit(
                    zone.spaces.find(space_mm).unwrap(),
                    mm_raw,
                    carrick_sched_core::EditorHolder::from_worker(worker).unwrap(),
                )
                .unwrap()
        }
    }

    #[test]
    fn clone_tid_pair_waits_for_live_sibling_gate_before_any_output() {
        use carrick_el1_abi::PortalWaitCause;
        use carrick_el1_linux::mm_portal::{
            MmPortal,
            test_support::{ROOT, Region, admit_notified, nodes},
        };
        use std::num::NonZeroU64;
        let dispatcher = SyscallDispatcher::new();
        let root = dispatcher.capture_one_task_context().unwrap();
        let sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    carrick_abi::LinuxCloneFlags::VM
                        | carrick_abi::LinuxCloneFlags::SIGHAND
                        | carrick_abi::LinuxCloneFlags::THREAD,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(71_109))
            .unwrap()
            .commit()
            .unwrap()
            .into_context()
            .unwrap();
        let root = root
            .kernel()
            .context(root.task().key().id, root.thread().key().tid)
            .unwrap();
        assert!(root.exact_thread_is_live() && sibling.exact_thread_is_live());
        let region = Region::new();
        let zone = region.zone();
        let mm = admit_notified(&region, root.shared().mm().id().raw(), ROOT, 1, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(
            NonZeroU64::new(711).unwrap(),
            region.table(),
            &zone.spaces,
            &view,
        )
        .with_zone(zone)
        .unwrap();
        let handle = portal.admitted_handle(mm, 0).unwrap();
        let parent = 0x6000_4000;
        let child = parent + 4096;
        let mut engine = CrashCaptureTestEngine::default();
        engine
            .guest_memory
            .insert(parent, 11i32.to_ne_bytes().to_vec());
        engine
            .guest_memory
            .insert(child, 22i32.to_ne_bytes().to_vec());
        let mut transaction =
            threads::CloneTidOutputTransaction::capture(&engine, parent, child).unwrap();
        let index = zone.spaces.find(mm.raw()).unwrap();
        zone.spaces.raise(index);
        let wait = portal
            .observe_wait(handle, PortalWaitCause::Gate)
            .unwrap()
            .unwrap();
        engine.copyout_owner_probe = Some(CopyoutOwnerProbe {
            wait,
            zone: zone as *const _ as usize,
        });
        let suspended =
            transaction.publish_outcome(&mut engine, 9, ThreadId::synthetic_for_tests(99));
        let rollback = transaction.rollback(&mut engine);
        carrick_el1_linux::sched::object_wait::space_access(
            zone,
            carrick_sched_core::SlotId::new(1),
        )
        .lower(index);
        let threads::CloneTidPublishOutcome::Owner(action) = suspended else {
            panic!("closed gate must suspend");
        };
        assert_eq!(
            *action,
            carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, committed: 0 }
        );
        rollback.unwrap();
        assert_eq!(engine.guest_memory[&parent], 11i32.to_ne_bytes());
        assert_eq!(engine.guest_memory[&child], 22i32.to_ne_bytes());
        let mut transaction =
            threads::CloneTidOutputTransaction::capture(&engine, parent, child).unwrap();
        engine.copyout_owner_probe = Some(CopyoutOwnerProbe {
            wait: portal
                .observe_wait(handle, PortalWaitCause::Gate)
                .unwrap()
                .unwrap(),
            zone: zone as *const _ as usize,
        });
        // If publication still uses two raw writes, the sibling closes the
        // gate between them and even restoration of the parent must wait.
        engine.close_gate_after_write = Some((zone as *const _ as usize, mm.raw()));
        let result = transaction.publish_outcome(&mut engine, 9, ThreadId::synthetic_for_tests(99));
        if zone.spaces.gate(index) != 0 {
            carrick_el1_linux::sched::object_wait::space_access(
                zone,
                carrick_sched_core::SlotId::new(1),
            )
            .lower(index);
        }
        assert!(
            matches!(result, threads::CloneTidPublishOutcome::Published),
            "both destinations must be secured before publishing either TID"
        );
        assert_eq!(engine.prepared_commits, 1, "one pair permit, no raw writes");
        assert_eq!(engine.guest_memory[&parent], 9i32.to_ne_bytes());
        assert_eq!(engine.guest_memory[&child], 9i32.to_ne_bytes());
    }

    #[test]
    fn serial_host_pipe2_owner_wait_redispatches_through_production_runtime_once() {
        exercise_owner_wait(carrick_abi::syscall::nr::PIPE2, None, false);
    }

    #[test]
    fn serial_host_owner_wait_defers_usr1_until_real_fstat_and_wait4_completion() {
        for nr in [
            carrick_abi::syscall::nr::FSTAT,
            carrick_abi::syscall::nr::WAIT4,
        ] {
            exercise_owner_wait(nr, Some(carrick_abi::LINUX_SIGUSR1), false);
        }
    }

    #[test]
    fn serial_host_owner_wait_sigkill_terminates_with_live_sibling_editor_held() {
        for nr in [
            carrick_abi::syscall::nr::FSTAT,
            carrick_abi::syscall::nr::WAIT4,
        ] {
            exercise_owner_wait(nr, Some(carrick_abi::LINUX_SIGKILL), false);
        }
    }

    #[test]
    fn serial_host_carrier_ipc_owner_wait_cancellation_from_el0() {
        exercise_owner_wait_schedule_at(
            carrick_abi::syscall::nr::READ,
            Some(carrick_abi::LINUX_SIGKILL),
            false,
            false,
            false,
        );
    }

    #[test]
    fn serial_host_carrier_ipc_physical_owner_wait_cancellation_from_el0() {
        exercise_owner_wait_schedule_at(
            carrick_abi::syscall::nr::READ,
            Some(carrick_abi::LINUX_SIGKILL),
            false,
            false,
            true,
        );
    }

    #[test]
    fn serial_host_native_fault_owner_wait_cancellation_without_syscall() {
        exercise_owner_wait_completion_at_fault(
            carrick_abi::syscall::nr::FSTAT,
            Some(carrick_abi::LINUX_SIGKILL),
            true,
            false,
            false,
            false,
            (None, Some(false)),
        );
    }

    #[test]
    fn serial_host_file_fault_owner_wait_parks_then_reruns_fetch() {
        exercise_owner_wait_completion_at_fault(
            carrick_abi::syscall::nr::FSTAT,
            None,
            false,
            false,
            false,
            false,
            (None, Some(false)),
        );
    }

    #[test]
    fn serial_host_native_fault_owner_wait_retired_receipt_cancels_after_wake() {
        exercise_owner_wait_completion_at_fault(
            carrick_abi::syscall::nr::FSTAT,
            Some(carrick_abi::LINUX_SIGKILL),
            true,
            false,
            false,
            false,
            (None, Some(true)),
        );
    }

    #[test]
    fn serial_host_fault_owner_wait_retired_receipt_cancels_without_signal() {
        exercise_owner_wait_completion_at_fault(
            carrick_abi::syscall::nr::FSTAT,
            None,
            false,
            false,
            false,
            false,
            (None, Some(true)),
        );
    }

    #[test]
    fn serial_host_native_ipc_owner_wait_cancellation_from_el0() {
        exercise_owner_wait_schedule_at(
            carrick_abi::syscall::nr::READ,
            Some(carrick_abi::LINUX_SIGKILL),
            true,
            false,
            false,
        );
    }

    #[test]
    fn serial_host_native_ipc_physical_owner_wait_cancellation_from_el0() {
        exercise_owner_wait_schedule_at(
            carrick_abi::syscall::nr::READ,
            Some(carrick_abi::LINUX_SIGKILL),
            true,
            false,
            true,
        );
    }

    #[test]
    fn serial_host_native_owner_wait_defers_stop_until_fstat_owner_release() {
        exercise_owner_wait(
            carrick_abi::syscall::nr::FSTAT,
            Some(carrick_abi::LINUX_SIGSTOP),
            true,
        );
    }

    #[test]
    fn serial_host_native_sibling_kill_cancels_zone_owner_wait_with_editor_held() {
        exercise_owner_wait(
            carrick_abi::syscall::nr::FSTAT,
            Some(carrick_abi::LINUX_SIGKILL),
            true,
        );
    }

    #[test]
    fn serial_host_native_owner_wait_release_wins_then_tgkill_survives_recontention() {
        exercise_owner_wait_schedule(
            carrick_abi::syscall::nr::FSTAT,
            Some(carrick_abi::LINUX_SIGKILL),
            true,
            true,
        );
    }

    #[test]
    fn serial_host_native_owner_wait_fatal_callback_budget() {
        use carrick_kernel::kernel::continuation::{NativeOwnerWaitRegistration, NativeWaitSource};
        use carrick_kernel::kernel::objects::TaskWakeEnrollment;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let mut violations = Vec::new();
        for n in [1, 8, 32, 128] {
            let (_runtime, _scheduler, _kernel, root, _process, _generation) =
                test_carrier_graph_with_dispatcher!(73_900, SyscallDispatcher::new());
            root.thread()
                .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
            let owner_portal = TestOwnerZonePortal::new_leaked(root.shared().mm().id().raw(), 713);
            let zone = owner_portal.zone;
            let _published = host_globals.publish_el1_region(owner_portal.region_ptr);
            let mut owner = native_owner_fixture(&root, zone);
            let callbacks = Arc::new(AtomicUsize::new(0));
            let mut waits = Vec::new();
            let mut subscriptions = Vec::new();
            for index in 0..n {
                let sibling = root
                    .kernel()
                    .reserve_thread_clone(
                        &root,
                        carrick_kernel::kernel::ClonePlan::from_flags(
                            carrick_abi::LinuxCloneFlags::VM
                                | carrick_abi::LinuxCloneFlags::SIGHAND
                                | carrick_abi::LinuxCloneFlags::THREAD,
                        )
                        .unwrap(),
                        None,
                    )
                    .unwrap()
                    .prepare(ThreadId::synthetic_for_tests(73_901 + index))
                    .unwrap()
                    .commit_for_el1()
                    .unwrap()
                    .into_context()
                    .unwrap();
                native_owner_add_sibling(&mut owner, &sibling);
                assert!(sibling.exact_thread_is_live());
                assert_eq!(sibling.task().key(), root.task().key());
                // These are the production physical-wait registry and persistent
                // task subscriptions. Count callback work, including redundant
                // invocations that a one-shot runnable latch would hide.
                waits.push(
                    NativeOwnerWaitRegistration::enroll(&sibling, NativeWaitSource::Cancellation)
                        .unwrap(),
                );
                let count = callbacks.clone();
                let enrollment = sibling.task().subscribe_wake(
                    sibling.task().wake_generation(),
                    Arc::new(move |_| {
                        count.fetch_add(1, Ordering::Relaxed);
                    }),
                );
                let TaskWakeEnrollment::Subscribed(subscription) = enrollment else {
                    panic!("quiet fixture must enroll without a raced wake");
                };
                subscriptions.push(subscription);
            }
            let doorbell = owner.kill_from_sibling();
            assert!(doorbell.is_some());
            callbacks.store(0, Ordering::Relaxed);
            carrick_kernel::el1_delegation::settle_host_work_boundary(
                root.kernel(),
                false,
                doorbell,
            );
            let work = callbacks.load(Ordering::Relaxed);
            if work != n as usize {
                violations.push((n, work));
            }
            drop(subscriptions);
            drop(waits);
        }
        assert!(
            violations.is_empty(),
            "one task wake must visit each subscription once: {violations:?}"
        );
    }

    pub(crate) fn native_owner_fixture(
        root: &carrick_kernel::kernel::KernelContext,
        zone: &'static carrick_el1_abi::ZoneTables,
    ) -> carrick_el1_linux::native_process_runtime::host_test_support::NativeOwnerSignalFixture
    {
        use carrick_guest_arch::{
            AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa,
        };
        // Production launch binds the kernel's identity authority to the
        // carrier zone before native admission (`PreparedRun`), so host-issued
        // tasks and threads live in the zone's shared namespace table.
        root.kernel()
            .bind_initial_birth_source(std::sync::Arc::new(
                carrick_hal::birth_serial::test_support::OwnedBirthZone::from_static(zone),
            ))
            .expect("bind fixture kernel to the test zone");
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        assert_ne!(region, 0);
        // SAFETY: this test exclusively owns the fresh aligned ABI region;
        // its native producer has not observed the ingress queue yet.
        unsafe {
            carrick_el1_abi::SharedSignalIngressQueue::initialize_at(
                (region + carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize) as *mut _,
            );
        }
        let retained = Box::leak(Box::new(root.retain_exact()));
        assert!(retained.thread().control_slot().publish_visible_tid(
            carrick_kernel::namespace::pid::ns_visible_thread_tid(root.thread()).unwrap()
        ));
        let page = Box::leak(Box::new(root.lifecycle_page()));
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(
                carrick_el1_linux::mm_portal::test_support::ROOT,
            ))
            .unwrap(),
            mm: MmGeneration::new(
                std::num::NonZeroU64::new(root.shared().mm().id().raw()).unwrap(),
            ),
            generation: ContextGeneration::new(std::num::NonZeroU64::MIN),
        };
        let binding = carrick_el1_abi::ExecutionBinding {
            task: carrick_el1_abi::EntryTaskKey::from_raw(root.thread().key().tid.raw() as u64),
            generation: carrick_el1_abi::SnapshotGeneration::from_raw(
                root.thread()
                    .execution_state()
                    .generation()
                    .map_or(1, |g| g.raw()),
            ),
            mm: carrick_el1_abi::EntryMmKey::from_raw(root.shared().mm().id().raw()),
            thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(
                root.thread().key().serial.raw(),
            ),
        };
        carrick_el1_linux::native_process_runtime::host_test_support::NativeOwnerSignalFixture::new::<
            carrick_mmu_core::owner_mmu::Aarch64Mmu,
        >(
            zone,
            binding,
            page,
            retained.thread().control_slot(),
            root.resources().files().id().raw(),
            carrick_sched_core::Aarch64ParkedContext::from_parts(
                carrick_sched_core::ThreadCtx::ZERO,
                address,
            ),
        )
    }

    pub(crate) fn native_owner_add_sibling(
        fixture: &mut carrick_el1_linux::native_process_runtime::host_test_support::NativeOwnerSignalFixture,
        sibling: &carrick_kernel::kernel::KernelContext,
    ) {
        let retained = Box::leak(Box::new(sibling.retain_exact()));
        assert!(retained.thread().control_slot().publish_visible_tid(
            carrick_kernel::namespace::pid::ns_visible_thread_tid(sibling.thread()).unwrap()
        ));
        let words = carrick_sched_core::Aarch64ParkedContext::from_register(
            carrick_sched_core::ThreadCtx::ZERO,
            carrick_el1_linux::mm_portal::test_support::ROOT,
            sibling.shared().mm().id().raw(),
            1,
        );
        fixture.add_sibling(
            carrick_el1_abi::ExecutionBinding {
                task: carrick_el1_abi::EntryTaskKey::from_raw(
                    sibling.thread().key().tid.raw() as u64
                ),
                generation: carrick_el1_abi::SnapshotGeneration::from_raw(1),
                mm: carrick_el1_abi::EntryMmKey::from_raw(sibling.shared().mm().id().raw()),
                thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(
                    sibling.thread().key().serial.raw(),
                ),
            },
            retained.thread().control_slot(),
            words,
        );
    }

    #[test]
    fn serial_host_sleep_copyin_wait_preserves_handled_signal_until_completion() {
        for nr in [
            carrick_abi::syscall::nr::NANOSLEEP,
            carrick_abi::syscall::nr::CLOCK_NANOSLEEP,
        ] {
            exercise_owner_wait(nr, Some(carrick_abi::LINUX_SIGUSR1), false);
        }
    }

    #[test]
    fn serial_host_sleep_copyin_wait_remains_killable() {
        exercise_owner_wait(
            carrick_abi::syscall::nr::NANOSLEEP,
            Some(carrick_abi::LINUX_SIGKILL),
            false,
        );
    }

    #[test]
    fn serial_host_ipc_copyout_wait_resumes_without_losing_bytes() {
        exercise_owner_wait(
            carrick_abi::syscall::nr::READ,
            Some(carrick_abi::LINUX_SIGUSR1),
            false,
        );
    }

    #[test]
    fn serial_host_ipc_copyout_wait_cancellation_releases_its_pin() {
        exercise_owner_wait(
            carrick_abi::syscall::nr::READ,
            Some(carrick_abi::LINUX_SIGKILL),
            false,
        );
    }

    fn exercise_owner_wait(nr: carrick_abi::CanonicalNr, signum: Option<i32>, native: bool) {
        exercise_owner_wait_schedule(nr, signum, native, false);
    }

    fn exercise_owner_wait_schedule(
        nr: carrick_abi::CanonicalNr,
        signum: Option<i32>,
        native: bool,
        release_wins: bool,
    ) {
        exercise_owner_wait_schedule_at(nr, signum, native, release_wins, false);
    }

    #[test]
    fn serial_host_completion_owner_wait_resumes_through_zone_and_physical() {
        for physical in [false, true] {
            exercise_owner_wait_completion(
                carrick_abi::syscall::nr::NANOSLEEP,
                None,
                false,
                false,
                physical,
                true,
                None,
            );
        }
    }

    #[test]
    fn serial_host_interrupted_sleep_completion_retains_remainder_and_eintr() {
        for immediate in [false, true] {
            for physical in [false, true] {
                exercise_owner_wait_completion(
                    carrick_abi::syscall::nr::NANOSLEEP,
                    None,
                    false,
                    false,
                    physical,
                    true,
                    Some(immediate),
                );
            }
        }
    }

    #[test]
    fn serial_host_recvfrom_address_uses_shared_owner_and_physical_resume() {
        for physical in [false, true] {
            for immediate in [false, true] {
                exercise_owner_wait_completion(
                    carrick_abi::syscall::nr::RECVFROM,
                    None,
                    false,
                    false,
                    physical,
                    false,
                    Some(immediate),
                );
            }
        }
    }

    fn exercise_owner_wait_schedule_at(
        nr: carrick_abi::CanonicalNr,
        signum: Option<i32>,
        native: bool,
        release_wins: bool,
        physical: bool,
    ) {
        exercise_owner_wait_completion(nr, signum, native, release_wins, physical, false, None);
    }

    fn exercise_owner_wait_completion(
        nr: carrick_abi::CanonicalNr,
        signum: Option<i32>,
        native: bool,
        release_wins: bool,
        physical: bool,
        completion_copyout: bool,
        saved_output_schedule: Option<bool>,
    ) {
        exercise_owner_wait_completion_at_fault(
            nr,
            signum,
            native,
            release_wins,
            physical,
            completion_copyout,
            (saved_output_schedule, None),
        );
    }

    fn exercise_owner_wait_completion_at_fault(
        nr: carrick_abi::CanonicalNr,
        signum: Option<i32>,
        native: bool,
        release_wins: bool,
        physical: bool,
        completion_copyout: bool,
        schedule: (Option<bool>, Option<bool>),
    ) {
        let (saved_output_schedule, fault_wait) = schedule;
        let retire_receipt = fault_wait == Some(true);
        let fault_wait = fault_wait.is_some();
        let production_file_fault_wait = fault_wait && signum.is_none() && !retire_receipt;
        let immediate = saved_output_schedule.unwrap_or(false);
        let recvfrom = nr == carrick_abi::syscall::nr::RECVFROM;
        let interrupted_sleep = saved_output_schedule.is_some() && !recvfrom;
        let physical_after_owner = (interrupted_sleep || recvfrom) && physical;
        let physical = physical && !(interrupted_sleep || recvfrom);
        struct UnreadyBacking {
            ready: std::sync::atomic::AtomicBool,
            ready_on_enroll: bool,
            wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        }
        impl std::fmt::Debug for UnreadyBacking {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("UnreadyBacking")
            }
        }
        impl carrick_guest_mem::PhysicalMemoryWait for UnreadyBacking {
            fn is_ready(&self) -> bool {
                self.ready.load(std::sync::atomic::Ordering::Acquire)
            }
            fn enroll(
                &self,
                wake: Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                *self.wake.lock() = Some(wake);
                if self.ready_on_enroll {
                    self.ready.store(true, std::sync::atomic::Ordering::Release);
                }
                (Box::new(()), self.is_ready())
            }
        }
        use carrick_abi::{LinuxCloneFlags, syscall::nr};
        use carrick_el1_linux::mm_portal::{
            MmPortal,
            test_support::{ROOT, Region, admit_notified, nodes},
        };
        use std::num::NonZeroU64;
        use std::sync::mpsc;
        use std::time::Duration;

        let sleep = nr == nr::NANOSLEEP || nr == nr::CLOCK_NANOSLEEP;
        let ipc_read = nr == nr::READ;
        let (process, _) = crate::hvpatch::process_context_for_tests(71_102);
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
        // A loopback connection selects the production in-zone stream path.
        // socketpair currently creates HostSocket descriptions, which do not
        // use the retained post-payload address completion under test.
        let recv_fd = if recvfrom {
            use carrick_guest_mem::GuestMemory;
            let context = dispatcher.capture_one_task_context().unwrap();
            let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x710000, vec![0; 4096]);
            let reporter = carrick_kernel::compat::CompatReporter::default();
            let mut call =
                |number: carrick_abi::CanonicalNr,
                 args: [u64; 6],
                 memory: &mut carrick_kernel::dispatch::LinearMemory| {
                    match dispatcher
                        .dispatch(
                            &context,
                            SyscallRequest::new(
                                number.raw(),
                                carrick_kernel::compat::SyscallArgs::from(args),
                            ),
                            memory,
                            &reporter,
                        )
                        .unwrap()
                    {
                        DispatchOutcome::Returned { value } => value as u64,
                        other => panic!("stream fixture {number:?}: {other:?}"),
                    }
                };
            let listener = call(nr::SOCKET, [2, 1, 0, 0, 0, 0], &mut memory);
            let mut address = [0u8; 16];
            address[..2].copy_from_slice(&2u16.to_ne_bytes());
            address[4..8].copy_from_slice(&[127, 0, 0, 1]);
            memory.write_bytes_raw(0x710100, &address).unwrap();
            assert_eq!(
                call(nr::BIND, [listener, 0x710100, 16, 0, 0, 0], &mut memory),
                0
            );
            assert_eq!(call(nr::LISTEN, [listener, 1, 0, 0, 0, 0], &mut memory), 0);
            memory
                .write_bytes_raw(0x710200, &16u32.to_ne_bytes())
                .unwrap();
            assert_eq!(
                call(
                    nr::GETSOCKNAME,
                    [listener, 0x710100, 0x710200, 0, 0, 0],
                    &mut memory
                ),
                0
            );
            let client = call(nr::SOCKET, [2, 1, 0, 0, 0, 0], &mut memory);
            assert_eq!(
                call(nr::CONNECT, [client, 0x710100, 16, 0, 0, 0], &mut memory),
                0
            );
            let server = call(nr::ACCEPT, [listener, 0, 0, 0, 0, 0], &mut memory);
            assert_eq!(call(nr::CLOSE, [listener, 0, 0, 0, 0, 0], &mut memory), 0);
            memory.write_bytes_raw(0x710010, b"data").unwrap();
            assert_eq!(
                call(nr::WRITE, [client, 0x710010, 4, 0, 0, 0], &mut memory),
                4
            );
            Some(server)
        } else {
            None
        };
        let kernel = Arc::new(KernelState::new(
            dispatcher,
            Arc::new(EndpointTestSignalPump),
            Arc::new(EndpointTestSignalArrival),
            Some(process.clone()),
            None,
        ));
        let root = kernel.dispatcher.capture_one_task_context().unwrap();
        root.thread()
            .set_affinity(carrick_hal::CpuAffinity::from_words(&[1]));
        let region = Box::leak(Box::new(Region::new()));
        let zone = region.zone();
        let mm = admit_notified(region, root.shared().mm().id().raw(), ROOT, 1, 0);
        let view = Box::leak(Box::new(nodes(region)));
        let portal = Box::leak(Box::new(
            MmPortal::new(
                NonZeroU64::new(712).unwrap(),
                region.table(),
                &zone.spaces,
                view,
            )
            .with_zone(zone)
            .unwrap(),
        ));
        let handle = portal.admitted_handle(mm, 0).unwrap();
        assert!(
            region
                .portal_slots()
                .bind_carrier(NonZeroU64::new(712).unwrap())
        );
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let _published = host_globals.publish_el1_region(region.ptr.as_ptr());
        struct ClearStopBridge(i32);
        impl Drop for ClearStopBridge {
            fn drop(&mut self) {
                for signal in [carrick_abi::LINUX_SIGSTOP, carrick_abi::LINUX_SIGCONT] {
                    carrick_signal_linux::take_pending_in_for(
                        self.0,
                        carrick_abi::SigSet::EMPTY.with(signal),
                    );
                }
            }
        }
        let _clear_stop = (native && signum == Some(carrick_abi::LINUX_SIGSTOP))
            .then_some(ClearStopBridge(root.thread().registry_id().raw()));
        let mut native_owner = native.then(|| native_owner_fixture(&root, zone));
        let prepared_sibling = root
            .kernel()
            .reserve_thread_clone(
                &root,
                carrick_kernel::kernel::ClonePlan::from_flags(
                    LinuxCloneFlags::VM | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::THREAD,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(ThreadId::synthetic_for_tests(71_103))
            .unwrap();
        let sibling = if native {
            prepared_sibling.commit_for_el1()
        } else {
            prepared_sibling.commit()
        }
        .unwrap()
        .into_context()
        .unwrap();
        if let Some(owner) = &mut native_owner {
            native_owner_add_sibling(owner, &sibling);
        }
        // A third member sends kill: the editor and signal sender cannot
        // execute concurrently as the same native execution incarnation.
        let _killer = if native && signum == Some(carrick_abi::LINUX_SIGKILL) {
            let current = root
                .kernel()
                .context(root.task().key().id, root.thread().key().tid)
                .unwrap();
            let killer = current
                .kernel()
                .reserve_thread_clone(
                    &current,
                    carrick_kernel::kernel::ClonePlan::from_flags(
                        LinuxCloneFlags::VM | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::THREAD,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap()
                .prepare(ThreadId::synthetic_for_tests(71_104))
                .unwrap()
                .commit_for_el1()
                .unwrap()
                .into_context()
                .unwrap();
            native_owner_add_sibling(native_owner.as_mut().unwrap(), &killer);
            Some(killer)
        } else {
            None
        };
        let native_owner = native_owner.map(Arc::new);
        let root = root
            .kernel()
            .context(root.task().key().id, root.thread().key().tid)
            .unwrap();
        assert!(root.exact_thread_is_live() && sibling.exact_thread_is_live());
        assert_eq!(root.shared().mm().id(), sibling.shared().mm().id());
        let mut root_state = executor::tests::task_state(&root, 501);
        root_state.asid_generation = process.asid_generation();
        let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut root_state.cpu else {
            unreachable!()
        };
        Arc::make_mut(cpu).asid_generation = process.asid_generation();
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .unwrap()
            .continuation_services(root.kernel())
            .0;
        let bindings = Arc::new(executor::TaskBindingDirectory::<
            crate::vcpu_loop::continuation::HvpatchTaskBinding,
        >::default());
        bindings.install_scheduler(&scheduler).unwrap();
        let generation = root
            .thread()
            .publish_initial_task_state(root_state.clone())
            .unwrap();
        let binding = executor::tests::hvpatch_test_binding(&root, &root_state, 601);
        let dormant = bindings
            .prepare_submission(
                &scheduler,
                executor::TaskSubmissionShape::Root,
                None,
                Arc::clone(root.thread()),
                generation,
                Arc::clone(&binding),
            )
            .unwrap();
        executor::tests::activate_hvpatch_test_submission(
            dormant,
            &scheduler,
            &root,
            &root_state,
            generation,
            binding.as_ref(),
        );

        let this_tid = ThreadId::synthetic_for_tests(71_102);
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            Arc::new(NoopPlatformFutex),
            Arc::new(|_| Arc::new(NoopPlatformFutex)),
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(parking_lot::Mutex::new(Vec::new())),
            Arc::clone(&kicker),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(root.thread())),
                    kicker,
                    this_tid,
                    test_execution_slot(),
                )
                .expect("root MM executor participation"),
        );
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: nr,
            args: if let Some(fd) = recv_fd {
                [fd as u64, 0x71_1000, 4, 0, 0x71_1040, 0x71_1020]
            } else if nr == nr::NANOSLEEP {
                [0x71_1000, 0x71_1020, 0, 0, 0, 0]
            } else if nr == nr::CLOCK_NANOSLEEP {
                [1, 0, 0x71_1000, 0x71_1020, 0, 0]
            } else if nr == nr::PIPE2 {
                [0x71_1020, 0, 0, 0, 0, 0]
            } else if nr == nr::FSTAT {
                [0, 0x71_1020, 0, 0, 0, 0]
            } else {
                [u64::MAX, 0x71_1020, 1, 0, 0, 0]
            },
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(nr.raw()),
        };

        let ipc = ipc_read.then(|| {
            use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags};
            use carrick_el1_abi::ipc::{
                End, IpcBacking, IpcHandback, IpcMmKey, IpcOpKind, IpcOperation, IpcUserVa,
                WriteProgress,
            };
            use carrick_kernel::kernel::continuation::ipc::HostIpcWait;
            let owner = root.kernel().ipc().unwrap();
            let object = owner.create_pipe(65536).unwrap();
            let region = owner.region();
            let pin = region
                .fd(HostIpcWait)
                .create_pinned(Description::new(
                    IpcBacking::Pipe {
                        object,
                        end: End::Reader,
                    }
                    .encode(),
                    AccessMode::ReadOnly,
                    StatusFlags::default(),
                ))
                .unwrap();
            let table = owner.create_table(1024, 64).unwrap();
            region
                .fd(HostIpcWait)
                .install_pin(table, Fd(3), &pin, false)
                .unwrap();
            {
                let mut guard = region.lock(object, &HostIpcWait).unwrap();
                guard.provide_ring_from_stock().unwrap();
                assert_eq!(guard.pipe().unwrap().try_write(b"retain").result, Ok(6));
            }
            let token = region
                .begin_operation(IpcOperation {
                    kind: IpcOpKind::PipeRead,
                    pin: pin.into_raw(),
                    object: object.to_raw(),
                    mm: IpcMmKey(mm.raw()),
                    buf: IpcUserVa(0x71_1020),
                    progress: WriteProgress::new(6),
                    orig_x0: 3,
                    nr: 63,
                    handback: IpcHandback::Continue,
                    ..IpcOperation::EMPTY
                })
                .unwrap()
                .into_raw();
            (owner, object, table, token)
        });

        let physical_backing = Arc::new(UnreadyBacking {
            ready: std::sync::atomic::AtomicBool::new(false),
            ready_on_enroll: physical_after_owner && immediate,
            wake: Mutex::new(None),
        });
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let mut engine = CrashCaptureTestEngine {
            native_owner: native_owner.clone(),
            ..Default::default()
        };

        if recvfrom {
            engine.uncontended_payload = Some(0x71_1000);
            engine.uncontended_reads = true;
            engine
                .guest_memory
                .insert(0x71_1020, 4u32.to_ne_bytes().to_vec());
        }

        // Admit once before the sibling takes its editor; output waits must
        // never re-enter this dispatcher or read the sleep request again.
        let mut admitted_sleep = if interrupted_sleep {
            use carrick_abi::KernelAbi;
            engine.guest_memory.insert(
                0x71_1000,
                carrick_abi::LinuxTimespec::new(30, 0).abi_bytes().to_vec(),
            );
            engine.read_tracker = Some(Arc::new(Mutex::new(Vec::new())));
            let outcome = state
                .service_threaded_syscall(&kernel, &mut engine, frame, None)
                .unwrap();
            assert!(matches!(outcome, DispatchOutcome::WaitOnSleep { .. }));
            Some(outcome)
        } else {
            None
        };

        let handback_scheduler = Arc::downgrade(&scheduler);
        let handback: carrick_kernel::el1_zone::HandbackPublisher = Arc::new(move |event| {
            if let Some(scheduler) = handback_scheduler.upgrade()
                && let carrick_kernel::el1_zone::HandbackEvent::Ready(record) = event
            {
                scheduler.publish_zone_handback(record);
            }
        });
        carrick_kernel::el1_zone::with_test_handback_publisher(handback, || {
            crate::host_globals_tests::with_test_zone(zone, || {
                std::thread::scope(|scope| {
                    struct ReleaseOnDrop<'a>(&'a mpsc::SyncSender<()>);
                    impl Drop for ReleaseOnDrop<'_> {
                        fn drop(&mut self) {
                            let _ = self.0.try_send(());
                        }
                    }
                    let _release_on_failure = ReleaseOnDrop(&release_tx);
                    let mut peer = Some(scope.spawn(move || {
                        let access = carrick_el1_linux::sched::object_wait::space_access(
                            zone,
                            carrick_sched_core::SlotId::new(1),
                        );
                        let editor = access
                            .try_begin_edit(
                                zone.spaces.find(sibling.shared().mm().id().raw()).unwrap(),
                                mm.raw(),
                                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                            )
                            .unwrap();
                        entered_tx.send(()).unwrap();
                        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        let editor = if release_wins {
                            drop(editor);
                            let editor = access
                                .try_begin_edit(
                                    zone.spaces.find(sibling.shared().mm().id().raw()).unwrap(),
                                    mm.raw(),
                                    carrick_sched_core::EditorHolder::from_worker(2).unwrap(),
                                )
                                .unwrap();
                            entered_tx.send(()).unwrap();
                            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                            editor
                        } else {
                            editor
                        };
                        if std::env::var_os("CARRICK_TEST_FORGET_OWNER_EDITOR").is_some() {
                            std::mem::forget(editor);
                        } else {
                            drop(editor);
                        }
                    }));
                    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    let wait = portal
                        .observe_wait(handle, carrick_el1_abi::PortalWaitCause::Editor)
                        .unwrap()
                        .unwrap();
                    let mut fault_owner_wait = None;
                    if production_file_fault_wait {
                        let nz = |value| NonZeroU64::new(value).unwrap();
                        let fault_va = 0x6000_a5000;
                        let request_generation = 77;
                        let mapping_incarnation =
                            carrick_el1_abi::ReservationIncarnation::new(5).unwrap();
                        let window = carrick_el1_abi::PortalGrantWindow {
                            operation: carrick_el1_abi::PortalOperation {
                                carrier: nz(712),
                                mm,
                                incarnation: handle.incarnation(),
                                sequence: nz(900),
                            },
                            mapping_incarnation,
                            range: carrick_el1_abi::ReservationRange::new(
                                fault_va,
                                fault_va + 4096,
                            )
                            .unwrap(),
                            protection: carrick_el1_abi::ReservationProtection::READ_WRITE_EXECUTE,
                            fault_page: fault_va,
                            host_backing: Some(carrick_el1_abi::HostBackingIdentity::new(
                                nz(6),
                                nz(7),
                                0,
                            )),
                            fork_sequence: None,
                        };
                        assert!(
                            region
                                .portal_slots()
                                .grant(0)
                                .unwrap()
                                .publish_fault_selection(request_generation, window)
                        );
                        let mailbox = carrick_el1_abi::frame_grant_mailbox_host_for_slot(0)
                            .expect("test region has frame mailbox zero");
                        assert!(
                            mailbox.try_publish_request(carrick_el1_abi::FrameGrantRequest {
                                mm_key: mm.raw(),
                                reservation_incarnation: mapping_incarnation,
                                request_generation,
                                fault_va,
                                requested_len: 4096,
                                access: crate::linux_abi::LINUX_PROT_EXEC,
                            })
                        );
                        engine.mailbox_slot = Some(0);
                        engine.owner_file_fault_outcome =
                            Some(carrick_hal::OwnerFileFaultOutcome::PendingOwner(wait));
                        let resolved = signal::resolve_owner_file_fault(
                            &mut engine,
                            mm.raw(),
                            fault_va,
                            Some(carrick_mmu_core::aarch64::LeafAccess::Execute),
                        )
                        .unwrap();
                        let Some(carrick_hal::OwnerFileFaultOutcome::PendingOwner(resolved_wait)) =
                            resolved
                        else {
                            panic!("file-fault contention did not retain its owner wait")
                        };
                        assert_eq!(resolved_wait, wait);
                        assert_eq!(engine.owner_file_fault_services, 1);
                        assert_eq!(
                            mailbox.state.load(std::sync::atomic::Ordering::Acquire),
                            carrick_el1_abi::FRAME_GRANT_MAILBOX_IDLE,
                            "runtime must release the mailbox before parking"
                        );
                        fault_owner_wait = Some(resolved_wait);
                    }
                    engine.copyout_owner_probe = Some(CopyoutOwnerProbe {
                        wait,
                        zone: zone as *const _ as usize,
                    });
                    if physical {
                        engine.prepare_dependency =
                            Some(carrick_guest_mem::OwnedMemoryWait(physical_backing.clone()));
                    }
                    let registration = scheduler
                        .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                        .unwrap();
                    let (first, resume) = if fault_wait {
                        state.service_kernel_context = Some(root.retain_exact());
                        (
                            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
                            Some(binding::OwnedSyscallResume::CopyoutRedispatch),
                        )
                    } else if let Some((owner, object, _, raw)) = &ipc {
                        use carrick_kernel::kernel::continuation::ipc as host_ipc;
                        let request = SyscallRequest::new(
                            63,
                            carrick_kernel::compat::SyscallArgs::from([3, 0x71_1020, 6, 0, 0, 0]),
                        );
                        state.ipc_user_return = Some(request);
                        state.service_kernel_context = Some(root.retain_exact());
                        let outcome = host_ipc::complete_handback(
                            &root,
                            &owner.region(),
                            carrick_el1_abi::ipc::IpcOpToken::from_raw(*raw),
                            carrick_el1_abi::ipc::IpcMmKey(mm.raw()),
                            &mut engine,
                            None,
                            &host_ipc::ZoneHostServices::new(root.kernel()).unwrap(),
                        )
                        .unwrap();
                        assert_eq!(
                            owner
                                .region()
                                .lock(*object, &host_ipc::HostIpcWait)
                                .unwrap()
                                .pipe()
                                .unwrap()
                                .unread_bytes(),
                            6
                        );
                        let zone::IpcHandbackRoute::OwnerMemory { pending, action } =
                            zone::ipc_route(
                                &kernel.dispatcher,
                                &root,
                                this_tid,
                                outcome,
                                None,
                                &mut state.external_signals,
                            )
                            .unwrap()
                        else {
                            panic!("read must retain its exact operation on refusal");
                        };
                        (
                            action.into_dispatch_outcome(),
                            Some(binding::OwnedSyscallResume::Ipc(pending)),
                        )
                    } else if completion_copyout {
                        use carrick_kernel::kernel::continuation::{
                            ContinuationCompletion, GuestOutputRange, fold_continuation_completion,
                        };
                        // Retain a real prepared nanosleep completion token, as
                        // the trapped timeout path does before folding output.
                        let request = SyscallRequest::from_raw(frame);
                        if !interrupted_sleep {
                            let prepared = kernel
                                .dispatcher
                                .prepare_syscall(&root, request, &kernel.reporter)
                                .unwrap();
                            let syscall = match prepared {
                                PreparedDispatch::Invoke(syscall)
                                | PreparedDispatch::Complete { syscall, .. } => syscall,
                            };
                            state.service_kernel_context = Some(root.retain_exact());
                            state.syscall_completion =
                                SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                                    syscall,
                                    root.retain_exact(),
                                    kernel.dispatcher.observers().cloned(),
                                ));
                        }
                        let first = if interrupted_sleep {
                            use carrick_kernel::kernel::continuation::{
                                BlockedContinuation, CarrierWaitService, ContinuationCapture,
                                RestartClass,
                            };
                            let mut sleeping = scheduler
                                .try_take(&registration)
                                .unwrap()
                                .expect("initial sleep executor claim");
                            assert_eq!(sleeping.thread_key(), root.thread().key());
                            let capture = ContinuationCapture::from_lease(
                                &root,
                                sleeping.lease(),
                                request,
                                RestartClass::Never,
                            )
                            .unwrap();
                            let continuation = BlockedContinuation::from_dispatch_outcome(
                                admitted_sleep.take().unwrap(),
                                capture,
                            )
                            .unwrap();
                            let service = CarrierWaitService::new(Arc::clone(&scheduler));
                            let mut wait_registration = service.prepare_registration(&continuation);
                            service.enroll(&mut wait_registration).unwrap();
                            scheduler
                                .settle_blocked_continuation(
                                    sleeping,
                                    continuation,
                                    wait_registration,
                                )
                                .unwrap();
                            let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(
                                carrick_abi::LINUX_SIGUSR1,
                            )
                            .unwrap();
                            let mut action = carrick_abi::LinuxSigaction::empty();
                            action.sa_handler = 0x5000;
                            action.sa_flags = carrick_abi::LINUX_SA_RESTART;
                            root.signal_authority().install_action(signal, action);
                            let carrick_kernel::kernel::ExactSignalTargetAuthorization::Allowed(
                                target,
                            ) = root.kernel().authorize_signal_target_exact(
                                &root,
                                root.task().key(),
                                Some(root.thread().key()),
                                Some(signal),
                            )
                            else {
                                panic!("exact sleep signal target")
                            };
                            root.kernel().post_guest_thread_signal_to_authorized_target(
                                &target, signal, None,
                            );
                            service.publish_signal_for_thread(root.thread().key());
                            sleeping = scheduler.try_take(&registration).unwrap().unwrap();
                            let mut sleep_lease = sleeping.take_lease();
                            let outcome = state
                                .resume_persistent_continuation(
                                    &kernel,
                                    &mut engine,
                                    &mut sleep_lease,
                                )
                                .unwrap()
                                .unwrap();
                            assert_eq!(state.continuation_restart,
                                Some(carrick_kernel::kernel::continuation::RestartDecision::NoRestart));
                            assert!(sleep_lease.blocked_continuation().is_none());
                            sleeping.restore_lease(sleep_lease).unwrap();
                            scheduler.settle_runnable_successor(sleeping).unwrap();
                            outcome
                        } else {
                            fold_continuation_completion(
                                ContinuationCompletion::ReturnWithGuestWrites(
                                    0,
                                    vec![
                                        GuestOutputRange::new(
                                            carrick_guest_mem::GuestVa::new(0x71_1020),
                                            16,
                                            root.shared().mm().id(),
                                            process.asid_generation(),
                                        )
                                        .unwrap(),
                                    ],
                                ),
                                &kernel.dispatcher,
                                &root,
                                &mut engine,
                                (root.shared().mm().id(), process.asid_generation()),
                            )
                            .unwrap()
                            .unwrap()
                        };
                        assert!(
                            matches!(&first, DispatchOutcome::OutputSuspended(_)),
                            "interrupted remainder must suspend, retaining errno 4: {first:?}"
                        );
                        if physical {
                            (first, None)
                        } else {
                            let (first, resume) = binding::owner_copyin_route(first);
                            (first, Some(resume.unwrap()))
                        }
                    } else {
                        let first = if recvfrom {
                            let mut running = scheduler.take(&registration).unwrap();
                            let mut authority = executor::ExecutionLeaseAuthoritySlot::new(Some(
                                running.take_lease(),
                            ));
                            let (cell, injected) = binding::ExecutionLeaseCell::injected();
                            state.execution_lease = cell;
                            let first = {
                                let _publication = injected.install(&mut authority);
                                state
                                    .service_threaded_syscall(&kernel, &mut engine, frame, None)
                                    .unwrap()
                            };
                            running
                                .restore_lease(authority.take_lease().unwrap())
                                .unwrap();
                            scheduler.settle_runnable_successor(running).unwrap();
                            assert!(
                                matches!(first, DispatchOutcome::OutputSuspended(_)),
                                "metadata completion must suspend: {first:?}"
                            );
                            first
                        } else {
                            state
                                .service_threaded_syscall(&kernel, &mut engine, frame, None)
                                .unwrap()
                        };
                        if physical && matches!(&first, DispatchOutcome::OutputSuspended(_)) {
                            (first, None)
                        } else {
                            let (first, resume) = binding::owner_copyin_route(first);
                            (
                                first,
                                Some(
                                    resume
                                        .unwrap_or(binding::OwnedSyscallResume::CopyoutRedispatch),
                                ),
                            )
                        }
                    };
                    if physical {
                        assert!(
                            matches!(&first, DispatchOutcome::OwnerPhysicalWait { .. })
                                || matches!(
                                    &first,
                                    DispatchOutcome::OutputSuspended(pending)
                                        if matches!(
                                            pending.wait(),
                                            carrick_guest_mem::MemoryReadWait::Physical(_)
                                        )
                                ),
                            "physical dependency must surface as OwnerPhysicalWait or physical OutputSuspended: {first:?}",
                        );
                    } else {
                        assert_eq!(
                            first,
                            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
                            "the production service must park on the sibling's editor, never return EFAULT",
                        );
                    }
                    assert_eq!(engine.prepared_commits, usize::from(recvfrom));
                    assert_eq!(
                        root.resources().files().slot_count(),
                        if recvfrom { 2 } else { 0 }
                    );

                    state.zone_mm = Some(mm.raw());
                    let mut snapshot = executor::tests::task_state(&root, 500).cpu;
                    let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut snapshot else {
                        unreachable!()
                    };
                    let cpu = Arc::make_mut(cpu);
                    cpu.asid_generation = process.asid_generation();
                    cpu.syscall_continuation =
                        Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                            sequence: 1,
                            state: 1,
                            trap_kind: 1,
                            response_action: 0,
                            flags: 0,
                            native_nr: nr.raw(),
                            args: frame.args,
                            x8: nr.raw(),
                            resume_pc: 0x4004,
                            spsr: 0,
                            fp: 0x7000,
                            lr: 0x4100,
                            sp: 0x7100,
                            esr: 0x15 << 26,
                            return_value: 0,
                            resume_x16: 0x1616,
                            resume_x17: 0x1717,
                        });
                    if ipc_read || fault_wait {
                        assert!(
                            state.syscall_completion.is_idle(),
                            "IPC read has no guest syscall completion"
                        );
                        cpu.syscall_continuation = None;
                        cpu.pc = 0x4000;
                        cpu.pstate = 0;
                    }
                    engine.exec_support = true;
                    engine.snapshot_cpu = Some(snapshot);
                    let mut job = suffix_failure_test_job(
                        &kernel,
                        state,
                        HvpatchProductionPhase::Resident,
                        None,
                    );
                    let mut running = if interrupted_sleep {
                        scheduler
                            .try_take(&registration)
                            .unwrap()
                            .expect("completed sleep remains claimable")
                    } else {
                        scheduler.take(&registration).unwrap()
                    };
                    if interrupted_sleep {
                        assert_eq!(running.thread_key(), root.thread().key());
                    }
                    if running.thread_key() != root.thread().key() {
                        scheduler.settle_runnable_successor(running).unwrap();
                        running = scheduler.take(&registration).unwrap();
                    }
                    if !interrupted_sleep && !recvfrom {
                        assert_eq!(running.generation(), generation);
                    }
                    let lease = running.take_lease();
                    let owner_context = job.state.service_kernel_context.as_ref().unwrap();
                    assert!(owner_context.exact_thread_is_live());
                    assert_eq!(lease.thread_key(), owner_context.thread().key());
                    assert_eq!(
                        owner_context.thread().execution_state().generation(),
                        Some(lease.generation())
                    );
                    assert_eq!(
                        lease.task_state_authority().unwrap().0,
                        owner_context.shared().mm().id()
                    );
                    let reject_descendant = |_, _| unreachable!();
                    let mut submission = executor::ExecutorSubmissionContext {
                        registration: Some(&registration),
                        scheduler: &scheduler,
                        publish_test_descendant: &reject_descendant,
                        current: None,
                        authority: executor::ExecutionLeaseAuthoritySlot::new(Some(lease)),
                        exec_replacement: None,
                    };
                    let need_resched = std::sync::atomic::AtomicBool::new(false);
                    let mut control = executor::HvpatchQuantumControl {
                        need_resched: &need_resched,
                        submission: &mut submission,
                        binding: Some(&binding),
                        cow_invalidation_observer: None,
                    };
                    let wait_service =
                        carrick_kernel::kernel::continuation::CarrierWaitService::new(Arc::clone(
                            &scheduler,
                        ));
                    if physical {
                        match resume {
                            Some(binding::OwnedSyscallResume::Ipc(pending)) => {
                                job.state.pending_ipc_owner = Some(pending);
                            }
                            None => {
                                assert!(
                                    matches!(&first, DispatchOutcome::OutputSuspended(_)),
                                    "unsplit physical route must be OutputSuspended: {first:?}"
                                );
                            }
                            _ => panic!("retained output operation"),
                        }
                        assert!(matches!(
                            job.route_outcome(&mut engine, &mut control, frame, first)
                                .unwrap(),
                            executor::ExecutorExit::Blocked(_)
                        ));
                        running
                            .restore_lease(submission.take_execution_lease().unwrap())
                            .unwrap();
                        scheduler
                            .settle_blocked(
                                running,
                                carrick_kernel::kernel::objects::BlockedReason::HostWait,
                            )
                            .unwrap();
                    } else {
                        let parked = if fault_wait {
                            if production_file_fault_wait {
                                job.park_pending_owner_file_fault(
                                    &mut engine,
                                    &mut control,
                                    Some(carrick_hal::OwnerFileFaultOutcome::PendingOwner(
                                        fault_owner_wait.expect("resolved fault wait"),
                                    )),
                                )
                                .map(|exit| exit.expect("pending owner fault routes to park"))
                            } else {
                                job.park_owner_memory_action(
                                    &mut engine,
                                    &mut control,
                                    zone::OwnerMemoryAction::Fault,
                                    wait,
                                )
                            }
                        } else {
                            job.owner_memory_park(
                                &mut engine,
                                &mut control,
                                frame,
                                wait,
                                resume.expect("non-physical route retains resume"),
                            )
                        }
                        .unwrap();
                        let executor::ExecutorExit::BlockedContinuation {
                            continuation,
                            vfork_activation: None,
                        } = parked
                        else {
                            panic!("owner wait did not return its production continuation");
                        };
                        let mut wait_registration =
                            wait_service.prepare_registration(&continuation);
                        wait_service.enroll(&mut wait_registration).unwrap();
                        running
                            .restore_lease(submission.take_execution_lease().unwrap())
                            .unwrap();
                        scheduler
                            .settle_blocked_continuation(running, *continuation, wait_registration)
                            .unwrap();
                    }

                    if release_wins {
                        release_tx.send(()).unwrap();
                        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        carrick_kernel::el1_zone::hand_back_completions();
                        assert_eq!(
                            scheduler.queued_len(),
                            1,
                            "release must win Ready before SIGKILL"
                        );
                        // The renewed editor has a new producer revision. The
                        // memory test service must return that exact refusal,
                        // rather than treating the old released receipt as busy.
                        engine.copyout_owner_probe = Some(CopyoutOwnerProbe {
                            wait: portal
                                .observe_wait(handle, carrick_el1_abi::PortalWaitCause::Editor)
                                .unwrap()
                                .unwrap(),
                            zone: zone as *const _ as usize,
                        });
                    }
                    if native && signum == Some(carrick_abi::LINUX_SIGKILL) {
                        let owner = native_owner.as_ref().unwrap();
                        let doorbell = if release_wins {
                            owner.tgkill_from_sibling()
                        } else {
                            owner.kill_from_sibling()
                        };
                        assert!(
                            doorbell.is_some(),
                            "native SIGKILL must publish an event-driven host wake"
                        );
                        carrick_kernel::el1_delegation::settle_host_work_boundary(
                            root.kernel(),
                            false,
                            doorbell,
                        );
                    } else if native && signum == Some(carrick_abi::LINUX_SIGSTOP) {
                        crate::vcpu_loop::signal_ingress_producer::publish_pending_for_under_lease(
                            &host_globals,
                            root.thread().registry_id().raw(),
                            carrick_abi::LINUX_SIGSTOP,
                        );
                        wait_service.publish_signal_for_thread(root.thread().key());
                        assert_eq!(
                            scheduler.queued_len(),
                            0,
                            "SIGSTOP must leave fstat parked while its editor is held"
                        );
                        assert!(engine.completed_syscalls.is_empty());
                        crate::vcpu_loop::signal_ingress_producer::publish_pending_for_under_lease(
                            &host_globals,
                            root.thread().registry_id().raw(),
                            carrick_abi::LINUX_SIGCONT,
                        );
                        wait_service.publish_signal_for_thread(root.thread().key());
                        assert_eq!(
                            scheduler.queued_len(),
                            0,
                            "SIGCONT must not complete the owner wait either"
                        );
                    } else if let Some(signum) = signum {
                        let signal =
                            carrick_kernel::kernel::LinuxSignal::for_signal_number(signum).unwrap();
                        if signum == carrick_abi::LINUX_SIGUSR1 {
                            let mut action = carrick_abi::LinuxSigaction::empty();
                            action.sa_handler = 0x5000;
                            root.signal_authority().install_action(signal, action);
                        }
                        let carrick_kernel::kernel::ExactSignalTargetAuthorization::Allowed(target) =
                            root.kernel().authorize_signal_target_exact(
                                &root,
                                root.task().key(),
                                Some(root.thread().key()),
                                Some(signal),
                            )
                        else {
                            panic!("authorize signal for the exact live waiter")
                        };
                        assert!(matches!(
                            root.kernel().post_guest_thread_signal_to_authorized_target(
                                &target, signal, None
                            ),
                            carrick_kernel::kernel::ExactThreadSignalPost::Posted(Some(_))
                        ));
                        wait_service.publish_signal_for_thread(root.thread().key());
                        assert!(engine.completed_syscalls.is_empty());
                        assert!(engine.injected_signals.is_empty());
                        if signum == carrick_abi::LINUX_SIGUSR1 {
                            assert_eq!(
                                scheduler.queued_len(),
                                0,
                                "ordinary signal cannot release the owner wait"
                            );
                            assert!(root.signal_authority().thread_pending().contains(signum));
                        }
                    }
                    let killing = signum == Some(carrick_abi::LINUX_SIGKILL);
                    if !killing {
                        release_tx.send(()).unwrap();
                        peer.take().unwrap().join().unwrap();
                        if (completion_copyout || recvfrom) && physical {
                            physical_backing
                                .ready
                                .store(true, std::sync::atomic::Ordering::Release);
                            physical_backing
                                .wake
                                .lock()
                                .take()
                                .expect("physical park enrolled a wake")(
                            );
                        }
                    }
                    carrick_kernel::el1_zone::hand_back_completions();
                    assert_ne!(
                        scheduler.queued_len(),
                        0,
                        "owner release did not wake the production continuation before the bound",
                    );

                    if retire_receipt {
                        if let Some(peer) = peer.take() {
                            release_tx.send(()).unwrap();
                            peer.join().unwrap();
                        }
                        let entry = zone
                            .space_entry(NonZeroU64::new(mm.raw()).unwrap())
                            .unwrap();
                        zone.spaces.close(entry.index());
                        use carrick_sched_core::spaces::notification::{
                            SpaceReleaseVenue, SpaceWakeDelivery,
                        };
                        entry.retire_entry(SpaceReleaseVenue {
                            zone,
                            waker: carrick_sched_core::Waker::Host,
                            deliver: SpaceWakeDelivery::Function(|zone, _, effects| {
                                carrick_sched_core::LockWait::complete_object_wake(
                                    &carrick_kernel::el1_zone::HostLockWait,
                                    zone,
                                    effects,
                                );
                            }),
                        });
                        assert!(
                            portal
                                .observe_wait(handle, carrick_el1_abi::PortalWaitCause::Editor)
                                .is_err()
                        );
                    }

                    let mut resumed = scheduler
                        .try_take(&registration)
                        .unwrap()
                        .expect("owner wake must reach the registered host executor");
                    if !physical && !fault_wait {
                        let continuation::quantum::TaskCpuSave::Zone(saved) =
                            binding.take_cpu_save().expect("owner park saves residency")
                        else {
                            panic!("owner park must retain its guest record");
                        };
                        let mut residency = executor::residency::TaskCpuResidency::Zone {
                            base: saved.base,
                            record: saved.record,
                            origin: saved.origin,
                        };
                        engine.snapshot_cpu = Some(
                            residency
                                .materialize_with(|_, _| panic!("zone save owns the CPU state"))
                                .expect("the real executor must reload the owner-wait state")
                                .clone(),
                        );
                    }
                    let lease = resumed.take_lease();
                    job.state.guest_execution = Some(
                        kernel
                            .dispatcher
                            .enter_mm_executor_for_thread(
                                Some(Arc::clone(root.thread())),
                                Arc::clone(&job.state.kicker),
                                job.state.this_tid,
                                test_execution_slot(),
                            )
                            .expect("resumed MM executor participation"),
                    );
                    let mut resumed_submission = executor::ExecutorSubmissionContext {
                        registration: Some(&registration),
                        scheduler: &scheduler,
                        publish_test_descendant: &reject_descendant,
                        current: None,
                        authority: executor::ExecutionLeaseAuthoritySlot::new(Some(lease)),
                        exec_replacement: None,
                    };
                    let (cell, injected) = binding::ExecutionLeaseCell::injected();
                    if completion_copyout || recvfrom {
                        job.state.execution_lease = cell;
                    }
                    let _publication = (completion_copyout || recvfrom)
                        .then(|| injected.install(&mut resumed_submission.authority));
                    let mut resumed_control = executor::HvpatchQuantumControl::for_test(
                        &need_resched,
                        &mut resumed_submission,
                    );
                    resumed_control.binding = Some(&binding);
                    if physical_after_owner {
                        if recvfrom {
                            #[derive(Debug)]
                            struct WriterDependency {
                                ready: Arc<UnreadyBacking>,
                                released: Arc<std::sync::atomic::AtomicBool>,
                            }
                            impl Drop for WriterDependency {
                                fn drop(&mut self) {
                                    self.released
                                        .store(true, std::sync::atomic::Ordering::Release);
                                }
                            }
                            impl carrick_guest_mem::PhysicalMemoryWait for WriterDependency {
                                fn is_ready(&self) -> bool {
                                    carrick_guest_mem::PhysicalMemoryWait::is_ready(&*self.ready)
                                }
                                fn enroll(
                                    &self,
                                    wake: Arc<dyn Fn() + Send + Sync>,
                                ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool)
                                {
                                    carrick_guest_mem::PhysicalMemoryWait::enroll(
                                        &*self.ready,
                                        wake,
                                    )
                                }
                            }
                            let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let mut wait = Some(carrick_guest_mem::OwnedMemoryWait(Arc::new(
                                WriterDependency {
                                    ready: physical_backing.clone(),
                                    released: released.clone(),
                                },
                            )));
                            engine.copyout_prepare = Some(Box::new(move || {
                                if let Some(wait) = wait.take() {
                                    return Some(wait);
                                }
                                assert!(
                                    released.load(std::sync::atomic::Ordering::Acquire),
                                    "recvfrom physical writer exclusion survived into fresh preparation"
                                );
                                None
                            }));
                        } else {
                            engine.prepare_dependency =
                                Some(carrick_guest_mem::OwnedMemoryWait(physical_backing.clone()));
                        }
                    }
                    let mut completed = if physical || fault_wait {
                        job.poll_with_engine(&mut engine, &mut resumed_control)
                            .unwrap()
                    } else {
                        let HvpatchProductionPhase::ResumeOwnerZone { resume, origin, .. } =
                            std::mem::replace(&mut job.phase, HvpatchProductionPhase::Resident)
                        else {
                            panic!("owner park lost its retained syscall");
                        };
                        job.resume_owner_zone(
                            &mut engine,
                            &mut resumed_control,
                            frame,
                            resume,
                            origin,
                        )
                        .unwrap()
                    };
                    if production_file_fault_wait {
                        assert!(matches!(completed, executor::ExecutorExit::Syscall));
                        assert!(matches!(job.phase, HvpatchProductionPhase::Resident));
                        assert_eq!(
                            engine.owner_file_fault_services, 1,
                            "wake reruns the faulting fetch instead of replaying host service"
                        );
                    }
                    if physical_after_owner && !immediate {
                        assert!(matches!(completed, executor::ExecutorExit::Blocked(_)));
                        assert_eq!(engine.prepared_attempts, 2 + usize::from(recvfrom));
                        assert_eq!(engine.prepared_commits, usize::from(recvfrom));
                        assert_eq!(
                            job.state.continuation_restart,
                            if recvfrom {
                                None
                            } else {
                                Some(carrick_kernel::kernel::continuation::RestartDecision::NoRestart)
                            }
                        );
                        // Settle the same retained completion through a second
                        // park, then publish its physical readiness.
                        resumed
                            .restore_lease(resumed_submission.take_execution_lease().unwrap())
                            .unwrap();
                        scheduler
                            .settle_blocked(
                                resumed,
                                carrick_kernel::kernel::objects::BlockedReason::HostWait,
                            )
                            .unwrap();
                        physical_backing
                            .ready
                            .store(true, std::sync::atomic::Ordering::Release);
                        physical_backing.wake.lock().take().unwrap()();
                        resumed = scheduler.try_take(&registration).unwrap().unwrap();
                        resumed_submission.authority =
                            executor::ExecutionLeaseAuthoritySlot::new(Some(resumed.take_lease()));
                        job.state.guest_execution = Some(
                            kernel
                                .dispatcher
                                .enter_mm_executor_for_thread(
                                    Some(Arc::clone(root.thread())),
                                    Arc::clone(&job.state.kicker),
                                    job.state.this_tid,
                                    test_execution_slot(),
                                )
                                .unwrap(),
                        );
                        let mut physical_control = executor::HvpatchQuantumControl::for_test(
                            &need_resched,
                            &mut resumed_submission,
                        );
                        physical_control.binding = Some(&binding);
                        completed = job
                            .poll_with_engine(&mut engine, &mut physical_control)
                            .unwrap();
                    }
                    if release_wins {
                        assert!(
                            matches!(completed, executor::ExecutorExit::Syscall),
                            "fatal cancellation after Ready must settle before re-preparation"
                        );
                    }
                    if killing && native {
                        assert_eq!(engine.native_owner_cancellations, 1);
                        assert!(job.state.ipc_user_return.is_none());
                        assert!(job.state.syscall_completion.is_idle());
                        assert!(engine.completed_syscalls.is_empty());
                        assert!(
                            carrick_el1_abi::Lifecycle::process_exit_custody(
                                &*root.lifecycle_page()
                            )
                            .caller_reserved()
                        );
                        if !retire_receipt {
                            assert!(
                                engine.copyout_owner_probe.unwrap().wait_if_busy().is_some(),
                                "editor stays held through native fatal custody"
                            );
                        }
                        assert_eq!(engine.prepared_commits, 0);
                        if !retire_receipt {
                            release_tx.send(()).unwrap();
                        }
                    } else if retire_receipt {
                        assert!(matches!(completed, executor::ExecutorExit::Exited));
                        assert!(matches!(job.phase, HvpatchProductionPhase::Complete));
                        assert!(matches!(
                            job.terminal_result,
                            Some(Ok(VcpuLoopOutcome::ThreadDone))
                        ));
                        assert!(engine.completed_syscalls.is_empty());
                        assert_eq!(engine.native_owner_cancellations, 0);
                        assert_eq!(engine.prepared_commits, 0);
                    } else if killing {
                        assert!(
                            matches!(
                                job.phase,
                                HvpatchProductionPhase::TerminalProcessDrain { .. }
                                    | HvpatchProductionPhase::RetainedMemoryRetry { .. }
                            ),
                            "SIGKILL must reach production termination before editor release"
                        );
                        assert!(kernel.process_exiting());
                        let fatal = kernel
                            .fatal_signal
                            .recorded_for(job.state.fatal_image_generation)
                            .expect("production signal service records the fatal outcome");
                        assert_eq!(fatal.signo, carrick_abi::LINUX_SIGKILL);
                        assert!(
                            engine.copyout_owner_probe.unwrap().wait_if_busy().is_some(),
                            "the real editor must remain held through termination"
                        );
                        assert!(engine.injected_signals.is_empty());
                        assert_eq!(engine.prepared_commits, 0);
                        release_tx.send(()).unwrap();
                        // The scoped peer is joined when this scope ends.
                    } else {
                        assert!(matches!(completed, executor::ExecutorExit::Syscall));
                        let result = if ipc_read {
                            6
                        } else if interrupted_sleep {
                            -4
                        } else if recvfrom {
                            4
                        } else if nr == nr::WAIT4 {
                            -10
                        } else {
                            0
                        };
                        if ipc_read || production_file_fault_wait {
                            assert!(
                                engine.completed_syscalls.is_empty(),
                                "EL0 IPC return and fault retry have no syscall to complete"
                            );
                            if ipc_read {
                                assert!(
                                    engine
                                        .written_registers
                                        .contains(&(carrick_hal::Reg::X(0), 6))
                                );
                                assert!(
                                    engine
                                        .written_registers
                                        .contains(&(carrick_hal::Reg::Pc, 0x4004)),
                                    "the direct EL0 syscall returns exactly once past its SVC"
                                );
                                assert_eq!(engine.guest_memory[&0x71_1020], b"retain");
                            }
                        } else {
                            assert_eq!(engine.completed_syscalls, [result]);
                        }
                        if signum.is_some() && !native {
                            assert_eq!(
                                engine.injected_signals,
                                [(Some(result), (!ipc_read).then_some(result), false)]
                            );
                            assert!(
                                !root
                                    .signal_authority()
                                    .thread_pending()
                                    .contains(carrick_abi::LINUX_SIGUSR1)
                            );
                        }
                    }
                    if let Some((owner, object, table, raw)) = &ipc {
                        use carrick_kernel::kernel::continuation::ipc::HostIpcWait;
                        let region = owner.region();
                        assert!(matches!(
                            region.operation(&carrick_el1_abi::ipc::IpcOpToken::from_raw(*raw)),
                            Err(carrick_el1_abi::ipc::IpcError::Stale)
                        ));
                        let (check_pin, _) = region
                            .fd(HostIpcWait)
                            .pin(*table, carrick_el1_abi::ipc::fd::Fd(3))
                            .unwrap();
                        assert_eq!(
                            region.fd(HostIpcWait).holds(&check_pin).unwrap(),
                            (1, 1),
                            "only the inspection pin remains"
                        );
                        region.fd(HostIpcWait).unpin(check_pin).unwrap();
                        assert_eq!(
                            region
                                .lock(*object, &HostIpcWait)
                                .unwrap()
                                .pipe()
                                .unwrap()
                                .unread_bytes(),
                            if killing { 6 } else { 0 }
                        );
                    }
                    let lease = resumed_submission.take_execution_lease().unwrap();
                    resumed.restore_lease(lease).unwrap();
                    if retire_receipt && !native {
                        scheduler.settle_exited(resumed).unwrap();
                    } else {
                        scheduler.settle_runnable_successor(resumed).unwrap();
                    }
                    if !killing && !retire_receipt && !fault_wait {
                        assert_eq!(
                            engine.prepared_commits,
                            usize::from(recvfrom)
                                + usize::from(completion_copyout || (nr != nr::WAIT4 && !sleep))
                        );
                        if recvfrom {
                            assert_eq!(engine.guest_memory[&0x71_1000], b"data");
                            assert_eq!(engine.guest_memory[&0x71_1020], [0; 4]);
                            assert_eq!(
                                engine.prepared_attempts,
                                if physical_after_owner { 4 } else { 3 },
                                "payload, refused metadata, retry; no redispatch"
                            );
                        }
                        if interrupted_sleep {
                            let bytes = &engine.guest_memory[&0x71_1020];
                            assert_eq!(bytes.len(), 16);
                            assert_ne!(bytes, &vec![0; 16]);
                            assert_eq!(engine.injected_signals, [(Some(-4), Some(-4), false)]);
                            assert_eq!(
                                *engine.read_tracker.as_ref().unwrap().lock(),
                                [(0x71_1000, 16)],
                                "one sleep admission, no syscall redispatch or second input read"
                            );
                            assert_eq!(
                                engine.prepared_attempts,
                                if physical_after_owner { 3 } else { 2 }
                            );
                        } else if completion_copyout {
                            assert_eq!(engine.guest_memory[&0x71_1020], vec![0; 16]);
                        }
                        if nr == nr::PIPE2 {
                            assert_eq!(engine.guest_memory[&0x71_1020].len(), 8);
                            assert_eq!(root.resources().files().slot_count(), 2);
                        }
                    }
                });
            });
        });
    }

    // Linux asm-generic/siginfo.h SIGTRAP si_codes.
    const SIGTRAP: i32 = 5;
    const TRAP_BRKPT: i32 = 1;
    const TRAP_TRACE: i32 = 2;
    const TRAP_HWBKPT: i32 = 4;

    fn esr(ec: u64) -> u64 {
        ec << 26
    }

    #[test]
    fn brk_aarch64_maps_to_sigtrap_brkpt() {
        // EC=0x3c is `BRK #imm` from AArch64 — the in-guest software breakpoint
        // Go's debug-call protocol hits. Linux delivers SIGTRAP/TRAP_BRKPT.
        assert_eq!(el0_debug_signal(esr(0x3c)), Some((SIGTRAP, TRAP_BRKPT)));
    }

    #[test]
    fn software_step_maps_to_sigtrap_trace() {
        // EC=0x32/0x33 software-step exception → SIGTRAP/TRAP_TRACE (PTRACE_SINGLESTEP).
        assert_eq!(el0_debug_signal(esr(0x32)), Some((SIGTRAP, TRAP_TRACE)));
        assert_eq!(el0_debug_signal(esr(0x33)), Some((SIGTRAP, TRAP_TRACE)));
    }

    #[test]
    fn hw_breakpoint_and_watchpoint_map_to_sigtrap_hwbkpt() {
        // EC=0x30/0x31 HW breakpoint, 0x34/0x35 watchpoint → SIGTRAP/TRAP_HWBKPT.
        assert_eq!(el0_debug_signal(esr(0x30)), Some((SIGTRAP, TRAP_HWBKPT)));
        assert_eq!(el0_debug_signal(esr(0x31)), Some((SIGTRAP, TRAP_HWBKPT)));
        assert_eq!(el0_debug_signal(esr(0x34)), Some((SIGTRAP, TRAP_HWBKPT)));
        assert_eq!(el0_debug_signal(esr(0x35)), Some((SIGTRAP, TRAP_HWBKPT)));
    }

    #[test]
    fn non_debug_faults_are_not_debug_signals() {
        // Aborts and unknown classes are NOT debug exceptions — they stay on the
        // SIGSEGV/SIGBUS path (`el0_fault_signal`), so the classifier returns None.
        assert_eq!(el0_debug_signal(esr(0x20)), None); // instruction abort
        assert_eq!(el0_debug_signal(esr(0x24)), None); // data abort
        assert_eq!(el0_debug_signal(esr(0x00)), None); // unknown
    }

    const SIGSEGV: i32 = 11;
    const SIGBUS: i32 = 7;
    const SEGV_MAPERR: i32 = 1;
    const BUS_ADRALN: i32 = 1;

    #[test]
    fn lower_el0_fault_covers_both_debug_and_abort_arms() {
        // The Stage-0 lowering MUST be identity w.r.t. the historical
        // EL0Fault→deliver_fault_signal resolution: debug classes win first and
        // carry `elr` as si_addr; abort classes carry `far` as si_addr.
        let elr = 0xDEAD_BEEF;
        let far = 0xCAFE_F00D;

        // BRK (debug) → SIGTRAP/TRAP_BRKPT, si_addr = elr (the faulting PC).
        assert_eq!(
            lower_el0_fault(esr(0x3c), elr, far),
            Some((SIGTRAP, TRAP_BRKPT, elr)),
            "BRK must lower to SIGTRAP carrying the PC — regressing this breaks ptrace/Go debug-call"
        );
        // Single-step (debug) → SIGTRAP/TRAP_TRACE, si_addr = elr.
        assert_eq!(
            lower_el0_fault(esr(0x32), elr, far),
            Some((SIGTRAP, TRAP_TRACE, elr))
        );

        // Data abort (fault) → SIGSEGV/SEGV_MAPERR, si_addr = far (the bad VA).
        assert_eq!(
            lower_el0_fault(esr(0x24), elr, far),
            Some((SIGSEGV, SEGV_MAPERR, far))
        );
        // Instruction abort (fault) → SIGSEGV, si_addr = far.
        assert_eq!(
            lower_el0_fault(esr(0x20), elr, far),
            Some((SIGSEGV, SEGV_MAPERR, far))
        );
        // Alignment fault (DFSC=0x21 under a data abort) → SIGBUS/BUS_ADRALN.
        assert_eq!(
            lower_el0_fault(esr(0x24) | 0x21, elr, far),
            Some((SIGBUS, BUS_ADRALN, far))
        );

        // Unknown / UDF (EC=0x00) → SIGILL/ILL_ILLOPC, si_addr = elr (not far).
        assert_eq!(lower_el0_fault(esr(0x00), elr, far), Some((4, 1, elr)));

        // Unclassified (e.g. SVC) → None.
        assert_eq!(lower_el0_fault(esr(0x15), elr, far), None);
    }

    /// Production-entry witness for `ThreadRuntimeState::redispatch_threaded_syscall_for_executor_inner`:
    /// - blocking syscall (`nanosleep`) escapes via `BlockingDispatchSplit::Blocking`, never
    ///   entering `HostAliasForward` lowering or `install_hvpatch_host_alias`;
    /// - plain non-blocking syscall (`getpid`) passes through `BlockingDispatchSplit::NonBlocking`;
    /// - `MapHostAlias` (`mmap` high VA) with `hvpatch_process.is_some()` routes through
    ///   `forward::HostAliasForward` (`SeatForward::HostAlias`) -> `install_hvpatch_host_alias`,
    ///   publishing frame inventory on host lane, accepting backend-applied commits on guest lane,
    ///   refusing host-lane missing commits (`InventoryCommitMissing`) and guest-lane unapplied
    ///   commits (`InventoryPublish`), and lowering `map_host_alias` failure to `ENOMEM` while
    ///   rolling back alias + frame inventory staging;
    /// - `MapHostAlias` with `hvpatch_process.is_none()` passes through untouched as `NonBlocking`.
    #[test]
    fn redispatch_threaded_syscall_splits_blocking_and_routes_host_alias_through_forward() {
        use carrick_kernel::kernel::continuation::BlockingDispatchSplit;
        use carrick_kernel::kernel::debug::{AbortReason, HvpatchAliasInstallSite as Site};

        let make_state_and_kernel = |pid: i32, with_hvpatch_process: bool| {
            let dispatcher = SyscallDispatcher::new();
            let (process, root) = crate::hvpatch::process_context_for_tests_with_clock(pid, None);
            if with_hvpatch_process {
                dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
            }
            let kernel = Arc::new(KernelState::new(
                dispatcher,
                Arc::new(EndpointTestSignalPump),
                Arc::new(EndpointTestSignalArrival),
                with_hvpatch_process.then_some(process.clone()),
                None,
            ));
            let tid = root.thread().registry_id();
            let registry = Arc::new(ThreadRegistry::new(tid));
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                registry,
                Arc::new(FutexTable::new()),
                Arc::new(NoopPlatformFutex),
                Arc::new(|_| Arc::new(NoopPlatformFutex)),
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(root.thread())),
                with_hvpatch_process.then_some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(carrick_hal::GenericVcpuRegistry::new()),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.service_kernel_context = Some(root.retain_exact());
            let mm_executor = kernel.dispatcher.enter_mm_executor().unwrap();
            (kernel, root, state, mm_executor)
        };

        let prepare = |kernel: &KernelState,
                       root: &carrick_kernel::kernel::KernelContext,
                       nr: u64,
                       args: [u64; 6]| {
            let request = SyscallRequest::new(nr, carrick_kernel::compat::SyscallArgs::new(args));
            match kernel
                .dispatcher
                .prepare_syscall(root, request, &kernel.reporter)
                .expect("prepare syscall")
            {
                PreparedDispatch::Invoke(prepared) => prepared,
                PreparedDispatch::Complete { outcome, .. } => {
                    panic!("expected invoke for nr={nr}, got complete {outcome:?}")
                }
            }
        };

        // 1. Blocking (`nanosleep`), non-blocking (`getpid`), and Host-lane `MapHostAlias`
        //    success + failure rollback all run through the production entry.
        let (kernel, root, mut state, mut mm_executor) = make_state_and_kernel(67_401, true);
        let mut engine = CrashCaptureTestEngine {
            alias_support: true,
            ..CrashCaptureTestEngine::default()
        };
        let mut ts = vec![0u8; 16];
        ts[0..8].copy_from_slice(&0_i64.to_ne_bytes());
        ts[8..16].copy_from_slice(&5_000_000_i64.to_ne_bytes());
        engine.guest_memory.insert(0x4000, ts);

        let sleep_prepared = prepare(
            &kernel,
            &root,
            carrick_abi::syscall::nr::NANOSLEEP.raw(),
            [0x4000, 0, 0, 0, 0, 0],
        );
        let sleep_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                sleep_prepared,
                &mut mm_executor,
                None,
            )
            .expect("nanosleep dispatches");
        let BlockingDispatchSplit::Blocking(blocking) = sleep_split else {
            panic!("blocking nanosleep must escape via BlockingDispatchSplit::Blocking");
        };
        assert!(matches!(
            blocking.as_outcome(),
            DispatchOutcome::WaitOnSleep { .. }
        ));
        assert!(engine.alias_map_calls.is_empty());
        assert_eq!(engine.alias_inventory_arms, 0);

        let getpid_prepared = prepare(
            &kernel,
            &root,
            carrick_abi::syscall::nr::GETPID.raw(),
            [0; 6],
        );
        let getpid_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                getpid_prepared,
                &mut mm_executor,
                None,
            )
            .expect("getpid dispatches");
        let BlockingDispatchSplit::NonBlocking(getpid_nb) = getpid_split else {
            panic!("getpid must route through BlockingDispatchSplit::NonBlocking");
        };
        assert_eq!(
            getpid_nb.into_outcome(),
            DispatchOutcome::Returned { value: 67_401 }
        );
        assert!(engine.alias_map_calls.is_empty());

        // Host-lane MapHostAlias success via private file-backed high-VA mmap:
        // - witnesses non-empty file payload reaching engine.map_host_alias verbatim;
        // - flips alias_guest_lane DURING map_host_alias to prove live_descriptor_owner()
        //   is captured strictly before engine.map_host_alias runs (moving the read after
        //   map_host_alias breaks both this runtime witness and binding.rs's source gate).
        let marker = b"vcpu-loop-alias-payload-witness!\xde\xad\xbe\xef";
        engine
            .guest_memory
            .insert(0x4100, b"vcpu-alias-memfd\0".to_vec());
        engine.guest_memory.insert(0x4200, marker.to_vec());
        let memfd_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                prepare(
                    &kernel,
                    &root,
                    carrick_abi::syscall::nr::MEMFD_CREATE.raw(),
                    [0x4100, 0, 0, 0, 0, 0],
                ),
                &mut mm_executor,
                None,
            )
            .expect("memfd_create succeeds");
        let DispatchOutcome::Returned { value: memfd_raw } = memfd_split.into_outcome() else {
            panic!("memfd_create must return an fd");
        };
        assert!(memfd_raw >= 0, "memfd_create failed: {memfd_raw}");
        let memfd = memfd_raw as u64;
        assert_eq!(
            state
                .redispatch_threaded_syscall_for_executor_inner(
                    &kernel,
                    &mut engine,
                    prepare(
                        &kernel,
                        &root,
                        carrick_abi::syscall::nr::WRITE.raw(),
                        [memfd, 0x4200, marker.len() as u64, 0, 0, 0],
                    ),
                    &mut mm_executor,
                    None,
                )
                .expect("write marker to memfd")
                .into_outcome(),
            DispatchOutcome::Returned {
                value: marker.len() as i64
            }
        );
        assert_eq!(
            state
                .redispatch_threaded_syscall_for_executor_inner(
                    &kernel,
                    &mut engine,
                    prepare(
                        &kernel,
                        &root,
                        carrick_abi::syscall::nr::FTRUNCATE.raw(),
                        [memfd, 0x8000, 0, 0, 0, 0],
                    ),
                    &mut mm_executor,
                    None,
                )
                .expect("ftruncate memfd")
                .into_outcome(),
            DispatchOutcome::Returned { value: 0 }
        );

        let alias_va: u64 = 0x0000_0100_0000_0000;
        engine.alias_event_log.borrow_mut().clear();
        engine.alias_flip_lane_during_map = true;
        engine.alias_reservation_kernel = Some(Arc::clone(root.kernel()));
        let mmap_prepared = prepare(
            &kernel,
            &root,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                alias_va,
                0x4000,
                carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                carrick_abi::LINUX_MAP_PRIVATE | carrick_abi::LINUX_MAP_FIXED,
                memfd,
                0,
            ],
        );
        let mmap_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                mmap_prepared,
                &mut mm_executor,
                None,
            )
            .expect("host-lane MapHostAlias installs even if lane flips during map_host_alias");
        // Restore host lane after the flip-during-map ordering probe.
        engine.alias_flip_lane_during_map = false;
        engine.alias_guest_lane = false;
        assert_eq!(
            *engine.alias_event_log.borrow(),
            vec![
                "live_descriptor_owner",
                "begin_alias_inventory",
                "map_host_alias",
                "take_alias_inventory",
            ],
            "descriptor owner must be read strictly before engine.map_host_alias runs"
        );
        let BlockingDispatchSplit::NonBlocking(mmap_nb) = mmap_split else {
            panic!("installed MapHostAlias must return BlockingDispatchSplit::NonBlocking");
        };
        assert_eq!(
            mmap_nb.into_outcome(),
            DispatchOutcome::Returned {
                value: alias_va as i64
            }
        );
        assert_eq!(engine.alias_map_calls.len(), 1);
        let (seen_va, seen_ipa, seen_len, seen_payload, seen_shared) = &engine.alias_map_calls[0];
        assert_eq!(*seen_va, carrick_guest_mem::GuestVa::new(alias_va));
        assert_ne!(seen_ipa.raw(), 0);
        assert_ne!(seen_ipa.raw(), alias_va);
        assert_eq!(*seen_len, 0x4000);
        assert_eq!(seen_payload.len(), 0x4000);
        assert_eq!(
            &seen_payload[..marker.len()],
            marker,
            "non-empty file payload must reach engine.map_host_alias verbatim"
        );
        assert!(!*seen_shared);
        assert_eq!(engine.alias_inventory_arms, 1);
        assert_eq!(
            root.kernel()
                .frame_inventory()
                .snapshot_for_mm(root.shared().mm().id())
                .mappings
                .len(),
            1,
            "host-lane alias install must publish frame inventory to the exact MM"
        );

        // Lazy-alias mprotect through the production entry returns 0 (distinct from va).
        let lazy_va: u64 = 0x0000_0100_0000_8000;
        assert_eq!(
            state
                .redispatch_threaded_syscall_for_executor_inner(
                    &kernel,
                    &mut engine,
                    prepare(
                        &kernel,
                        &root,
                        carrick_abi::syscall::nr::MMAP.raw(),
                        [
                            lazy_va,
                            0x4000,
                            carrick_abi::LinuxProtFlags::empty().bits(),
                            carrick_abi::LINUX_MAP_PRIVATE
                                | carrick_abi::LINUX_MAP_ANONYMOUS
                                | carrick_abi::LINUX_MAP_FIXED,
                            u64::MAX,
                            0,
                        ],
                    ),
                    &mut mm_executor,
                    None,
                )
                .expect("lazy PROT_NONE reservation succeeds")
                .into_outcome(),
            DispatchOutcome::Returned {
                value: lazy_va as i64
            }
        );
        let mprotect_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                prepare(
                    &kernel,
                    &root,
                    carrick_abi::syscall::nr::MPROTECT.raw(),
                    [
                        lazy_va,
                        0x4000,
                        carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                        0,
                        0,
                        0,
                    ],
                ),
                &mut mm_executor,
                None,
            )
            .expect("lazy-alias mprotect installs");
        assert_eq!(
            mprotect_split.into_outcome(),
            DispatchOutcome::Returned { value: 0 },
            "mprotect host-alias install must preserve success_retval == 0 (distinct from va)"
        );
        assert_eq!(
            root.kernel()
                .frame_inventory()
                .snapshot_for_mm(root.shared().mm().id())
                .mappings
                .len(),
            2,
            "lazy-alias mprotect must publish a second mapping into frame inventory"
        );

        // Failed engine.map_host_alias lowers to ENOMEM and abandons BOTH backend
        // staging AND the kernel frame-inventory reservation, so a subsequent mmap
        // on the same MM (even at the same VA) succeeds.
        let fail_va: u64 = 0x0000_0100_0001_0000;
        engine.alias_fail_map = Some("injected stage-2 map exhaustion".to_owned());
        engine.alias_reservation_live_during_failed_map = false;
        let fail_prepared = prepare(
            &kernel,
            &root,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                fail_va,
                0x4000,
                carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                carrick_abi::LINUX_MAP_SHARED
                    | carrick_abi::LINUX_MAP_ANONYMOUS
                    | carrick_abi::LINUX_MAP_FIXED,
                u64::MAX,
                0,
            ],
        );
        let fail_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                fail_prepared,
                &mut mm_executor,
                None,
            )
            .expect("failed map_host_alias lowers to ENOMEM, never aborts carrier");
        let BlockingDispatchSplit::NonBlocking(fail_nb) = fail_split else {
            panic!("failed map_host_alias must return BlockingDispatchSplit::NonBlocking");
        };
        assert_eq!(
            fail_nb.into_outcome(),
            DispatchOutcome::Returned {
                value: carrick_abi::LINUX_ENOMEM.guest_retval()
            }
        );
        let (failed_tx, failed_frame) = engine
            .alias_last_reservation
            .expect("failed alias install must have reserved a kernel frame candidate");
        assert!(
            engine.alias_reservation_live_during_failed_map,
            "kernel reservation must have been live in frame_inventory before map_host_alias failed"
        );
        assert_eq!(
            root.kernel()
                .frame_inventory()
                .pending_reservation_for_frame(failed_frame),
            None,
            "failed alias install must abandon the kernel frame-inventory reservation"
        );
        assert!(
            !root.kernel().frame_inventory().abandon(failed_tx),
            "abandoned kernel reservation transaction must no longer exist in frame_inventory"
        );
        assert_eq!(engine.alias_inventory_abandons, 1);
        assert!(engine.alias_inventory.is_none());
        assert_eq!(
            root.kernel()
                .frame_inventory()
                .snapshot_for_mm(root.shared().mm().id())
                .mappings
                .len(),
            2,
            "failed alias install must leave published frame inventory unchanged"
        );

        // Promised successful follow-on mapping on the exact same MM and VA
        // after rollback (proves backend staging, kernel reservation, and
        // dispatcher pending VMA transaction were all cleanly abandoned).
        let follow_on_prepared = prepare(
            &kernel,
            &root,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                fail_va,
                0x4000,
                carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                carrick_abi::LINUX_MAP_SHARED
                    | carrick_abi::LINUX_MAP_ANONYMOUS
                    | carrick_abi::LINUX_MAP_FIXED,
                u64::MAX,
                0,
            ],
        );
        let follow_on_split = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                follow_on_prepared,
                &mut mm_executor,
                None,
            )
            .expect("follow-on mmap after rollback must succeed");
        assert_eq!(
            follow_on_split.into_outcome(),
            DispatchOutcome::Returned {
                value: fail_va as i64
            }
        );
        let (_, follow_on_frame) = engine
            .alias_last_reservation
            .expect("follow-on reservation");
        assert_eq!(
            root.kernel()
                .frame_inventory()
                .pending_reservation_for_frame(follow_on_frame),
            None,
            "committed follow-on reservation must be consumed by apply"
        );
        assert_eq!(
            root.kernel()
                .frame_inventory()
                .snapshot_for_mm(root.shared().mm().id())
                .mappings
                .len(),
            3,
            "follow-on mmap must publish a new mapping into frame inventory"
        );

        // Host-lane missing commit (None, false) on a shared PROT_NONE file mapping
        // refuses with InventoryCommitMissing and preserves prot_none == true in
        // the post-mortem record.
        engine.alias_drop_commit = true;
        let missing_prepared = prepare(
            &kernel,
            &root,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                0,
                0x8000,
                carrick_abi::LinuxProtFlags::empty().bits(),
                carrick_abi::LINUX_MAP_SHARED,
                memfd,
                0,
            ],
        );
        let err = state
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel,
                &mut engine,
                missing_prepared,
                &mut mm_executor,
                None,
            )
            .expect_err("host-lane missing commit must refuse");
        assert!(
            matches!(
                &err,
                RuntimeError::KernelAborted { post_mortem, .. }
                    if matches!(
                        post_mortem.reason,
                        AbortReason::HvpatchAliasInstall {
                            site: Site::InventoryCommitMissing,
                            prot_none: true,
                            shared: true,
                            ..
                        }
                    )
            ),
            "expected InventoryCommitMissing refusal with prot_none=true & shared=true, got {err:?}"
        );

        // 2. Guest-lane: backend-applied commit (None, true) succeeds; unapplied
        //    commit (Some(_), true) refuses with InventoryPublish.
        let (kernel_g, root_g, mut state_g, mut mm_executor_g) =
            make_state_and_kernel(67_402, true);
        let mut engine_g = CrashCaptureTestEngine {
            alias_support: true,
            alias_guest_lane: true,
            alias_drop_commit: true,
            alias_guest_lane_context: Some(root_g.retain_exact()),
            ..CrashCaptureTestEngine::default()
        };
        let guest_ok_va: u64 = 0x0000_0100_0003_0000;
        let guest_ok_prepared = prepare(
            &kernel_g,
            &root_g,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                guest_ok_va,
                0x4000,
                carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                carrick_abi::LINUX_MAP_PRIVATE
                    | carrick_abi::LINUX_MAP_ANONYMOUS
                    | carrick_abi::LINUX_MAP_FIXED,
                u64::MAX,
                0,
            ],
        );
        let guest_ok_split = state_g
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel_g,
                &mut engine_g,
                guest_ok_prepared,
                &mut mm_executor_g,
                None,
            )
            .expect("guest-lane backend-applied alias install succeeds");
        assert_eq!(
            guest_ok_split.into_outcome(),
            DispatchOutcome::Returned {
                value: guest_ok_va as i64
            }
        );

        engine_g.alias_drop_commit = false;
        let guest_bad_va: u64 = 0x0000_0100_0004_0000;
        let guest_bad_prepared = prepare(
            &kernel_g,
            &root_g,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                guest_bad_va,
                0x4000,
                carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                carrick_abi::LINUX_MAP_PRIVATE
                    | carrick_abi::LINUX_MAP_ANONYMOUS
                    | carrick_abi::LINUX_MAP_FIXED,
                u64::MAX,
                0,
            ],
        );
        let guest_err = state_g
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel_g,
                &mut engine_g,
                guest_bad_prepared,
                &mut mm_executor_g,
                None,
            )
            .expect_err("guest-lane unapplied commit must refuse");
        assert!(
            matches!(
                &guest_err,
                RuntimeError::KernelAborted { post_mortem, .. }
                    if matches!(
                        post_mortem.reason,
                        AbortReason::HvpatchAliasInstall {
                            site: Site::InventoryPublish,
                            ..
                        }
                    )
            ),
            "expected InventoryPublish refusal on guest lane, got {guest_err:?}"
        );

        // 3. Without hvpatch_process, MapHostAlias passes through untouched as NonBlocking.
        let (kernel_plain, root_plain, mut state_plain, mut mm_executor_plain) =
            make_state_and_kernel(67_403, false);
        let mut engine_plain = CrashCaptureTestEngine {
            alias_support: true,
            ..CrashCaptureTestEngine::default()
        };
        let passthrough_va: u64 = 0x0000_0100_0005_0000;
        let passthrough_prepared = prepare(
            &kernel_plain,
            &root_plain,
            carrick_abi::syscall::nr::MMAP.raw(),
            [
                passthrough_va,
                0x4000,
                carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE,
                carrick_abi::LINUX_MAP_PRIVATE
                    | carrick_abi::LINUX_MAP_ANONYMOUS
                    | carrick_abi::LINUX_MAP_FIXED,
                u64::MAX,
                0,
            ],
        );
        let passthrough_split = state_plain
            .redispatch_threaded_syscall_for_executor_inner(
                &kernel_plain,
                &mut engine_plain,
                passthrough_prepared,
                &mut mm_executor_plain,
                None,
            )
            .expect("MapHostAlias without hvpatch_process passes through");
        let BlockingDispatchSplit::NonBlocking(passthrough_nb) = passthrough_split else {
            panic!("MapHostAlias without hvpatch_process must be NonBlocking");
        };
        assert!(
            matches!(
                passthrough_nb.as_outcome(),
                DispatchOutcome::MapHostAlias { va, len: 0x4000, .. } if va.raw() == passthrough_va
            ),
            "expected raw MapHostAlias passthrough, got {:?}",
            passthrough_nb.as_outcome()
        );
        assert!(engine_plain.alias_map_calls.is_empty());
        assert_eq!(engine_plain.alias_inventory_arms, 0);
    }
}

thread_local! {
    /// Set by the host syscall service when the trap was an EL1
    /// served-with-work boundary, so the EL1 census does not count it as a
    /// host service.
    static CENSUS_EL1_BOUNDARY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set while the host syscall service runs, so the EL1 census counts the
    /// first dispatch as part of the service rather than as a resumption.
    static CENSUS_IN_SERVICE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A fresh host-only execution slot for a test admission, freed when the
/// test's thread ends if nothing still occupies it (a test may hold several
/// admissions at once, and the production poll path uses the thread's own
/// host slot). One still occupied then is leaked, not freed.
#[cfg(test)]
pub(crate) fn test_execution_slot() -> carrick_kernel::kernel::ExecutionSlot {
    struct Slots(Vec<carrick_kernel::kernel::HostExecutionSlot>);
    impl Drop for Slots {
        fn drop(&mut self) {
            for slot in self.0.drain(..) {
                if let Err(occupied) = slot.try_release() {
                    std::mem::forget(occupied);
                }
            }
        }
    }
    thread_local! {
        static SLOTS: std::cell::RefCell<Slots> = const { std::cell::RefCell::new(Slots(Vec::new())) };
    }
    let slot = carrick_kernel::kernel::HostExecutionSlot::allocate()
        .unwrap_or_else(|error| panic!("test execution slot: {error}"));
    let id = slot.slot();
    SLOTS.with(|slots| slots.borrow_mut().0.push(slot));
    id
}
