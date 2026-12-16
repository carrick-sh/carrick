//! Cross-platform run-loop result + error types.
//!
//! `RunResult` / `RuntimeError` were duplicated — once in the macOS `runtime`
//! module and once in the Linux (KVM) `runtime` shim. They live here now,
//! unconditionally, so both the HVF threaded/single-threaded loops and the KVM
//! single-threaded loop return the same `Result<RunResult, RuntimeError>`.

use crate::compat::CompatReport;
use crate::dispatch::DispatchError;
use crate::memory::AddressSpaceError;
use crate::observe::BudgetResource;
use carrick_hal::TrapError;

/// Why a guest run reached a terminal non-exit state short of regular guest exit.
#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize)]
pub enum TerminalReason {
    TrapLimit,
    BudgetExceeded {
        resource: BudgetResource,
        limit: u64,
        observed: u64,
    },
}

/// Why a guest run stopped short of (or completed with) a clean exit. Shared by
/// the HVF loops and the KVM single-threaded loop.
#[derive(Debug, ::thiserror::Error)]
pub enum RuntimeError {
    #[error("an independent carrier is already active in this host process")]
    CarrierAlreadyActive,
    #[error(
        "an explicit carrier is active; bind this container to that carrier instead of using the implicit compatibility path"
    )]
    ExplicitCarrierBindingRequired,
    #[error("carrier admission is closing")]
    CarrierClosing,
    #[error("carrier is closed")]
    CarrierClosed,
    #[error("carrier failed: {0}")]
    CarrierFailed(String),
    #[error("failed to load ELF image: {0}")]
    AddressSpace(#[from] AddressSpaceError),
    // Reading a rootfs-backed ELF (main binary / PT_INTERP) lives at the runtime
    // layer now that AddressSpace loading is rootfs-agnostic (closure reader) —
    // this is what decoupled `memory` from `rootfs` (build-graph A2.5).
    #[error("failed to read rootfs-backed ELF: {0}")]
    RootFs(#[from] carrick_vfs::rootfs::RootFsError),
    #[error("trap engine failed: {0}")]
    Trap(#[from] TrapError),
    #[error("syscall dispatch failed: {0}")]
    Dispatch(#[from] DispatchError),
    #[error("frame inventory reservation failed: {0}")]
    FrameInventoryReserve(#[from] crate::kernel::FrameInventoryReserveError),
    #[error("filesystem backend error: {0}")]
    FsBackend(anyhow::Error),
    #[error("guest did not exit after {max_traps} traps")]
    TrapLimitExceeded { max_traps: usize },
    /// A guest outcome the current backend cannot service yet (the Linux KVM
    /// MVP loop surfaces blocking I/O / futex / fork / signal injection here).
    /// The HVF loops never construct this.
    #[error("unsupported in this backend: {0}")]
    Unsupported(String),
    /// A ring-owned thread-group member stopped at an EL0 crossing on a backend
    /// (HVF) that does not yet route ring-owned member forwards through the
    /// shared member-service owner (#4125; soft A64 serves them through
    /// `serve_member_forward`). Refused explicitly as a typed, counted, named
    /// outcome rather than a hypervisor error or host-custody handback.
    #[error(
        "native-owned member forward unsupported on {lane}: slot={slot} record={record} incarnation={incarnation} native={native:?}"
    )]
    NativeMemberForwardUnsupported {
        lane: &'static str,
        slot: u8,
        record: u32,
        incarnation: u64,
        native: Option<u64>,
    },
    /// A run refused at configuration time — an environment knob that no
    /// longer exists (e.g. the removed `CARRICK_DSR_LIVE_ARENA`), before any
    /// guest work starts. Deliberately passed through UNWRAPPED by the
    /// backend arms in `execute.rs`: surfacing it as "filesystem backend
    /// error: failed to run ELF from dispatcher: …" mislabels an env-policy
    /// refusal as an execution failure, and the label is the message.
    #[error("configuration refused: {0}")]
    Configuration(String),
    #[error("configuration refused: {0}")]
    Exec(#[from] crate::kernel::ExecPrepareError),
    /// The one fail-closed sink. A judge proved the run can never finish, the
    /// kernel was frozen and captured in process, and every unpublished job
    /// was completed with this. It is deliberately NOT a panic and NOT an
    /// `abort()`: the point of the sink is that the caller gets the evidence.
    ///
    /// `post_mortem` is an `Arc` because ONE capture is shared by every job the
    /// abort completed — a second capture of an already-frozen kernel would be
    /// a second, later, and therefore different answer to the same question.
    #[error("kernel aborted: {reason}")]
    KernelAborted {
        reason: String,
        post_mortem: std::sync::Arc<crate::kernel::debug::PostMortem>,
    },
}

/// What a finished guest run produced. `stdout`/`stderr` hold the guest's fd
/// 1/2 bytes ONLY for a `StdioSink::Captured` run; under `Inherit` they went
/// to the carrier's own fds and under `Piped` to the caller's writers, so both
/// are empty here. `report` / `trap_limit_hit` are the macOS compat-reporting
/// fields; the KVM loop fills `report` from its (stub) reporter and leaves
/// `trap_limit_hit` false (it surfaces the limit as `RuntimeError` instead).
#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize)]
pub struct RunResult {
    pub exit_code: i32,
    /// The signal that KILLED this process, if one did.
    ///
    /// `exit_code` alone cannot carry this. A process killed by SIGSEGV gets
    /// the shell's `128 + signum` convention, which is byte-identical to a
    /// program that legitimately called `exit(139)` — two domains sharing one
    /// integer, the exact bug shape this tree bans from semantic boundaries.
    ///
    /// It was harmless while every Linux process was its own HOST process:
    /// `forked_child_die_by_signal` made the host child genuinely die of the
    /// signal, so the host `waitpid` reported `WIFSIGNALED` and the guest
    /// parent's `wait4` translated it. Under the kernel (`hvpatch`) lane there
    /// is no host child to die — a Linux process is a thread — so the exit is
    /// published from this value alone, and the distinction has to be IN the
    /// value. Without it a guest crash was reported as a normal exit with
    /// status 139: `WIFSIGNALED` false, `WTERMSIG` never consulted, every
    /// shell and test harness misreading the crash
    /// (`conformance-probes/src/bin/coredumpfile.rs`).
    ///
    /// `None` means the process exited of its own accord.
    #[serde(default)]
    pub terminating_signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub traps: usize,
    pub report: CompatReport,
    #[serde(default)]
    pub trap_limit_hit: bool,
    #[serde(default)]
    pub terminal_reason: Option<TerminalReason>,
}

impl RunResult {
    /// The Linux `wait(2)` status word for this outcome — the one place the
    /// two domains are encoded, so a caller cannot pick the wrong form.
    ///
    /// Signal death is `signum & 0x7f`, with `0x80` set only from a
    /// [`crate::dispatch::core_publication::CoreReceipt`] minted by
    /// [`crate::dispatch::core_publication::CorePublication::receipt`]; a bare
    /// `bool` is refused:
    ///
    /// ```compile_fail,E0308
    /// # use carrick_kernel::run_result::RunResult;
    /// # fn check(run: &RunResult) {
    /// let _ = run.wait_status_encoding(true);
    /// # }
    /// ```
    ///
    /// A normal exit is `(code & 0xff) << 8`. Encoding a signal death in the
    /// exit form is what made `WIFSIGNALED` false for a guest SIGSEGV.
    #[must_use]
    pub fn wait_status_encoding(
        &self,
        core: crate::dispatch::core_publication::CoreReceipt,
    ) -> i32 {
        match self.terminating_signal {
            Some(signum) => (signum & 0x7f) | if core.core_dumped() { 0x80 } else { 0 },
            None => (self.exit_code & 0xff) << 8,
        }
    }
}

/// A native terminal status as a run's `(exit_code, terminating_signal)`:
/// an exit keeps its code; a signal death takes the shell's `128 + signum`
/// and names its signal. `None` when the status exceeds the result domain.
pub fn native_terminal_exit(
    status: carrick_sched_core::process::TerminationStatus,
) -> Option<(i32, Option<i32>)> {
    use carrick_sched_core::process::{LinuxSignal, TerminationKind};

    let code = i32::try_from(status.code()).ok()?;
    Some(match status.kind() {
        TerminationKind::Exited => (code, None),
        TerminationKind::Signaled { .. } => {
            let signal = LinuxSignal::for_signal_number(code).ok()?;
            (128 + signal.raw(), Some(signal.raw()))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_terminal_exit_keeps_codes_and_names_signals() {
        use carrick_sched_core::process::TerminationStatus;
        assert_eq!(
            native_terminal_exit(TerminationStatus::exited(7)),
            Some((7, None))
        );
        assert_eq!(
            native_terminal_exit(TerminationStatus::signaled(9, false)),
            Some((137, Some(9)))
        );
        assert_eq!(
            native_terminal_exit(TerminationStatus::signaled(11, true)),
            Some((139, Some(11)))
        );
    }

    #[test]
    fn native_terminal_exit_rejects_non_linux_death_signals() {
        use carrick_sched_core::process::TerminationStatus;

        for signal in [0, 65, 128, 0x109, i32::MAX as u32, u32::MAX] {
            assert_eq!(
                native_terminal_exit(TerminationStatus::signaled(signal, false)),
                None,
                "signal {signal} must not produce a run result"
            );
        }
    }

    fn result(exit_code: i32, terminating_signal: Option<i32>) -> RunResult {
        RunResult {
            exit_code,
            terminating_signal,
            stdout: Vec::new(),
            stderr: Vec::new(),
            traps: 0,
            report: Default::default(),
            trap_limit_hit: false,
            terminal_reason: None,
        }
    }

    /// An `execve` that fails past its point of no return must be
    /// distinguishable, by the parent, from a program that exited 127.
    ///
    /// Carrick used to report an internal exec failure as exit code 127. That
    /// is `WIFEXITED`, so `wait(2)` said the child exited normally — and 127
    /// is exactly what a shell reports for "command not found", so an internal
    /// carrick failure was indistinguishable both from a missing binary and
    /// from a program that deliberately exited 127. Linux kills the caller
    /// with SIGSEGV there, which is `WIFSIGNALED` and unambiguous.
    #[test]
    fn a_signalled_exec_failure_is_distinguishable_from_exit_127() {
        use crate::dispatch::core_publication::CoreReceipt;

        let signalled = result(128 + 11, Some(11)).wait_status_encoding(CoreReceipt::UNPUBLISHED);
        let exited_127 = result(127, None).wait_status_encoding(CoreReceipt::UNPUBLISHED);

        // WIFSIGNALED: the low 7 bits carry the signal and are nonzero.
        assert_eq!(signalled & 0x7f, 11, "SIGSEGV in the signal field");
        // WIFEXITED: the low 7 bits are zero and the code is in bits 8..16.
        assert_eq!(exited_127 & 0x7f, 0, "a normal exit has no signal");
        assert_eq!((exited_127 >> 8) & 0xff, 127);

        // The whole point: the two are not the same status word, so a parent
        // can tell them apart.
        assert_ne!(signalled, exited_127);

        // And the signalled form must not be mistakable for ANY normal exit —
        // its exit-code field must not be read as a meaningful code.
        assert_eq!(
            signalled & 0x7f,
            11,
            "a signalled death never encodes into the exit-code field"
        );
    }

    /// The exit-code field is masked to 8 bits, so `128 + signum` stored
    /// alongside the signal cannot leak into the status word.
    #[test]
    fn the_signal_form_ignores_the_companion_exit_code() {
        use crate::dispatch::core_publication::CoreReceipt;

        let with_code = result(139, Some(11)).wait_status_encoding(CoreReceipt::UNPUBLISHED);
        let without_code = result(0, Some(11)).wait_status_encoding(CoreReceipt::UNPUBLISHED);
        assert_eq!(with_code, without_code);
    }
}
