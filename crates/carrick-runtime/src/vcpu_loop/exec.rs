#![cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! PROC concern: execve of the vCPU run loop.
//!
//! Split out of `vcpu_loop/mod.rs` (Task A2). Pure relocation — no logic
//! changes; only `mod`/`use`/visibility wiring differs.

use super::*;

use carrick_fatal::carrick_fatal;
use carrick_kernel::kernel::exec_transaction::{
    ExecStep, ExecTerminal, ImageReplacement, RootExecVenue, SignalReset,
};

#[expect(
    clippy::large_enum_variant,
    reason = "guest completion stays inline so the ordinary trapped-syscall path does not allocate"
)]
pub(crate) enum SyscallCompletionOwnership {
    Idle,
    Guest(SyscallCompletionToken),
    InternalControlExec,
}

/// Non-copyable completion authority transferred into a pending exec phase.
///
/// Once this owner exists, `ThreadRuntimeState::syscall_completion` is Idle.
/// Dropping a pending phase therefore retires a guest exec without fabricating
/// a return, and cannot strand live completion authority in shared runtime
/// state. Extracting guest ownership consumes and destroys the completion
/// token without publication, then carries this non-copyable provenance marker
/// across the pending exec phase.
pub(crate) enum PendingExecCompletionOwnership {
    Guest,
    InternalControlExec,
}

// Keep the explicit consumption points in the exec state machine meaningful:
// this linear marker is retired where the formerly boxed token was retired,
// even though guest-token destruction now happens before the pending phase.
impl Drop for PendingExecCompletionOwnership {
    fn drop(&mut self) {}
}

impl SyscallCompletionOwnership {
    pub(crate) const fn is_idle(&self) -> bool {
        matches!(self, Self::Idle)
    }

    pub(crate) fn guest(
        &self,
        missing: &'static str,
    ) -> Result<&SyscallCompletionToken, RuntimeError> {
        match self {
            Self::Guest(completion) => Ok(completion),
            Self::Idle | Self::InternalControlExec => {
                Err(RuntimeError::Configuration(missing.to_owned()))
            }
        }
    }
}

pub(crate) struct PendingExecTerminal {
    pub(crate) context: carrick_kernel::kernel::KernelContext,
    pub(crate) handoff: ExecTerminalHandoff,
}

pub(crate) struct PendingExecTerminalError {
    pub(crate) error: RuntimeError,
    pub(crate) pending: PendingExecTerminal,
}

pub(crate) enum ProductionHvpatchPollError {
    Runtime(RuntimeError),
    Exec(Box<PendingExecTerminalError>),
    TerminalOwner(RuntimeError),
}

impl ProductionHvpatchPollError {
    pub(super) fn from_exec_failure(failure: ExecTerminalFailure) -> Self {
        Self::Exec(failure.into_pending())
    }

    pub(crate) fn from_exec_error(
        error: RuntimeError,
        context: carrick_kernel::kernel::KernelContext,
        handoff: ExecTerminalHandoff,
    ) -> Self {
        Self::Exec(Box::new(PendingExecTerminalError {
            error,
            pending: PendingExecTerminal { context, handoff },
        }))
    }

    #[cfg(test)]
    pub(crate) fn into_runtime_error(self) -> RuntimeError {
        match self {
            Self::Runtime(error) | Self::TerminalOwner(error) => error,
            Self::Exec(pending) => pending.error,
        }
    }
}

impl From<RuntimeError> for ProductionHvpatchPollError {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

impl From<TrapError> for ProductionHvpatchPollError {
    fn from(error: TrapError) -> Self {
        Self::Runtime(RuntimeError::Trap(error))
    }
}

impl std::fmt::Debug for ProductionHvpatchPollError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime(error) => formatter.debug_tuple("Runtime").field(error).finish(),
            Self::TerminalOwner(error) => {
                formatter.debug_tuple("TerminalOwner").field(error).finish()
            }
            Self::Exec(pending) => formatter.debug_tuple("Exec").field(&pending.error).finish(),
        }
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum ExecCompletionOrigin {
    GuestSyscall,
    InternalControl,
}

#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub(crate) struct AuthenticatedExecCompletionOrigin(pub(crate) ExecCompletionOrigin);

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>
where
    E::SiblingSpec: 'static,
{
    pub(crate) fn begin_internal_control_exec(&mut self) -> Result<(), RuntimeError> {
        if !self.syscall_completion.is_idle() {
            return Err(RuntimeError::Configuration(
                "internal control exec collided with live syscall ownership".to_owned(),
            ));
        }
        self.syscall_completion = SyscallCompletionOwnership::InternalControlExec;
        Ok(())
    }

    pub(crate) fn authenticate_exec_completion_origin(
        &self,
        origin: ExecCompletionOrigin,
    ) -> Result<AuthenticatedExecCompletionOrigin, RuntimeError> {
        match (&self.syscall_completion, origin) {
            (SyscallCompletionOwnership::Guest(_), ExecCompletionOrigin::GuestSyscall)
            | (
                SyscallCompletionOwnership::InternalControlExec,
                ExecCompletionOrigin::InternalControl,
            ) => Ok(AuthenticatedExecCompletionOrigin(origin)),
            (SyscallCompletionOwnership::Idle, ExecCompletionOrigin::GuestSyscall) => Err(
                RuntimeError::Configuration("guest exec missing completion token".to_owned()),
            ),
            (SyscallCompletionOwnership::Idle, ExecCompletionOrigin::InternalControl) => {
                Err(RuntimeError::Configuration(
                    "internal control exec missing typed ownership".to_owned(),
                ))
            }
            (SyscallCompletionOwnership::Guest(_), ExecCompletionOrigin::InternalControl)
            | (
                SyscallCompletionOwnership::InternalControlExec,
                ExecCompletionOrigin::GuestSyscall,
            ) => Err(RuntimeError::Configuration(
                "exec completion origin mismatched live typed ownership".to_owned(),
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn finish_authenticated_exec_completion(
        &mut self,
        origin: AuthenticatedExecCompletionOrigin,
    ) -> Result<(), RuntimeError> {
        match origin.0 {
            ExecCompletionOrigin::GuestSyscall => self.retire_syscall(),
            ExecCompletionOrigin::InternalControl => self.finish_internal_control_exec(),
        }
    }

    pub(crate) fn take_authenticated_exec_completion_ownership(
        &mut self,
        origin: AuthenticatedExecCompletionOrigin,
    ) -> Result<PendingExecCompletionOwnership, RuntimeError> {
        let ownership = std::mem::replace(
            &mut self.syscall_completion,
            SyscallCompletionOwnership::Idle,
        );
        match (origin.0, ownership) {
            (ExecCompletionOrigin::GuestSyscall, SyscallCompletionOwnership::Guest(completion)) => {
                drop(completion);
                Ok(PendingExecCompletionOwnership::Guest)
            }
            (
                ExecCompletionOrigin::InternalControl,
                SyscallCompletionOwnership::InternalControlExec,
            ) => Ok(PendingExecCompletionOwnership::InternalControlExec),
            (ExecCompletionOrigin::GuestSyscall, other) => {
                self.syscall_completion = other;
                Err(RuntimeError::Configuration(
                    "threaded syscall retired without guest completion ownership".to_owned(),
                ))
            }
            (ExecCompletionOrigin::InternalControl, other) => {
                self.syscall_completion = other;
                Err(RuntimeError::Configuration(
                    "internal control exec lost typed ownership".to_owned(),
                ))
            }
        }
    }

    pub(crate) fn finish_internal_control_exec(&mut self) -> Result<(), RuntimeError> {
        match std::mem::replace(
            &mut self.syscall_completion,
            SyscallCompletionOwnership::Idle,
        ) {
            SyscallCompletionOwnership::InternalControlExec => Ok(()),
            other => {
                self.syscall_completion = other;
                Err(RuntimeError::Configuration(
                    "internal control exec lost typed ownership".to_owned(),
                ))
            }
        }
    }
}

fn first_byte_mismatch(expected: &[u8], observed: &[u8]) -> Option<usize> {
    expected
        .iter()
        .zip(observed)
        .position(|(expected, observed)| expected != observed)
        .or_else(|| (expected.len() != observed.len()).then(|| expected.len().min(observed.len())))
}

fn word_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes)
}

fn exec_regions_to_verify_with_mappings<'a>(
    image: &'a AddressSpace,
    file_mappings: &'a [crate::memory::AddressSpaceFileMapping],
) -> impl Iterator<Item = &'a crate::memory::MemoryRegion> {
    image.regions().iter().filter(move |region| {
        region.perms.execute
            || file_mappings
                .iter()
                .any(|mapping| mapping.start < region.end && mapping.end > region.start)
    })
}

fn exec_regions_to_verify(
    image: &AddressSpace,
) -> impl Iterator<Item = &crate::memory::MemoryRegion> {
    exec_regions_to_verify_with_mappings(image, image.file_mappings())
}

/// Route the exec's two independent commits to their own `MmId`s.
///
/// `retired` is `None` when a live sharer still owns the old mm (a vfork /
/// `CLONE_VM` child's execve): the exec retires nothing from it, so there is no
/// retirement transaction to apply. Its reservation is released by the caller's
/// `InventoryAbandon` guard. An absent retirement is not the same as an empty
/// one — the authority rejects a zero-event commit outright.
#[cfg_attr(not(test), allow(dead_code))]
fn apply_exec_inventory<E>(
    old_mm: carrick_kernel::kernel::MmId,
    replacement_mm: carrick_kernel::kernel::MmId,
    retired: Option<carrick_hal::FrameInventoryCommit<()>>,
    replacement: carrick_hal::FrameInventoryCommit<()>,
    mut apply: impl FnMut(
        carrick_kernel::kernel::MmId,
        carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), E>,
) -> Result<(), E> {
    if let Some(retired) = retired {
        apply(old_mm, retired)?;
    }
    apply(replacement_mm, replacement)
}

#[derive(::core::default::Default)]
struct ExecBackendPublicationGate {
    engine_replaced: bool,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
struct ExecDispositionRouting {
    predecessor_shared: bool,
    retirement_inventory: bool,
}

fn route_exec_disposition(
    disposition: crate::hvpatch::ExecMmDispositionKind,
) -> ExecDispositionRouting {
    match disposition {
        crate::hvpatch::ExecMmDispositionKind::RetainOldMm => ExecDispositionRouting {
            predecessor_shared: true,
            retirement_inventory: false,
        },
        crate::hvpatch::ExecMmDispositionKind::RetireOldMm => ExecDispositionRouting {
            predecessor_shared: false,
            retirement_inventory: true,
        },
    }
}

impl ExecBackendPublicationGate {
    fn record_engine_replaced(&mut self) {
        self.engine_replaced = true;
    }

    fn take_after_replace<T>(&self, take: impl FnOnce() -> Option<T>) -> Option<T> {
        self.engine_replaced.then(take).flatten()
    }
}

enum RuntimePreparedExec {
    Hvpatch(Box<crate::hvpatch::PreparedProcessExec>),
    Other(Box<carrick_kernel::kernel::PreparedExec>),
}

enum RuntimeArmedExec {
    Hvpatch(crate::hvpatch::ArmedProcessExec),
    Other(carrick_kernel::kernel::PreparedExec),
}

enum RuntimePublishedExec {
    Hvpatch(Box<crate::hvpatch::PublishedProcessExec>),
    Other(Box<carrick_kernel::kernel::PreparedExec>),
}

pub(super) struct PreparedExecve {
    origin: Option<super::AuthenticatedExecCompletionOrigin>,
    image: AddressSpace,
    path: String,
    proc_argv: Vec<String>,
    proc_env: Vec<Vec<u8>>,
    executable_source: carrick_kernel::dispatch::executable_authority::ExecSource,
    binfmt_argv: Option<Vec<Vec<u8>>>,
    command_line: String,
    inventory_failure_injection: Option<HvpatchExecInventoryFailureInjection>,
    hvpatch_mm_reservation: Option<crate::hvpatch::ExecMmReservation>,
    /// Exact terminal context paired with `clone_admission`. The pair moves
    /// together until the destructive suffix either commits a Kernel successor
    /// or reaches the exec-specific terminal entry.
    terminal_context: Option<carrick_kernel::kernel::KernelContext>,
    clone_admission: Option<ExecCloneAdmission>,
    runtime_region_count: u64,
    runtime_mapped_bytes: u64,
    sibling_drain_started: std::time::Instant,
}

impl PreparedExecve {
    fn take_terminal_authority(
        &mut self,
    ) -> (
        carrick_kernel::kernel::KernelContext,
        super::ExecTerminalHandoff,
    ) {
        let context = self.terminal_context.take().unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::exec_terminal",
                "prepared exec terminal context was consumed before paired clone-admission handoff"
            );
        });
        let clone_admission = self.clone_admission.take().unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::exec_terminal",
                "prepared exec clone-admission token was consumed before paired terminal context"
            );
        });
        (context, super::ExecTerminalHandoff { clone_admission })
    }

    fn into_terminal_authority(
        mut self,
    ) -> (
        carrick_kernel::kernel::KernelContext,
        super::ExecTerminalHandoff,
    ) {
        self.take_terminal_authority()
    }

    fn take_origin(&mut self) -> Result<super::AuthenticatedExecCompletionOrigin, RuntimeError> {
        self.origin.take().ok_or_else(|| {
            RuntimeError::Configuration(
                "prepared exec authenticated completion origin consumed twice".to_owned(),
            )
        })
    }
}

/// A post-close failure paired with the exact, non-reconstructible admission
/// token that must become terminal ownership before the original error can be
/// published.
pub(super) struct ExecTerminalFailure(Box<PendingExecTerminalError>);

impl ExecTerminalFailure {
    fn from_prepared(error: RuntimeError, prepared: PreparedExecve) -> Self {
        let (context, handoff) = prepared.into_terminal_authority();
        Self(Box::new(PendingExecTerminalError {
            error,
            pending: PendingExecTerminal { context, handoff },
        }))
    }

    fn from_admission(
        error: RuntimeError,
        context: carrick_kernel::kernel::KernelContext,
        clone_admission: ExecCloneAdmission,
    ) -> Self {
        Self(Box::new(PendingExecTerminalError {
            error,
            pending: PendingExecTerminal {
                context,
                handoff: ExecTerminalHandoff { clone_admission },
            },
        }))
    }

    pub(super) fn into_pending(self) -> Box<PendingExecTerminalError> {
        self.0
    }
}

impl std::fmt::Debug for ExecTerminalFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecTerminalFailure")
            .field("error", &self.0.error)
            .finish_non_exhaustive()
    }
}

/// A completed destructive suffix still retains exec admission until its
/// caller has either published the replacement or routed a terminal outcome.
pub(super) struct FinishedPreparedExecve {
    outcome: Option<VcpuLoopOutcome>,
    context: carrick_kernel::kernel::KernelContext,
    handoff: super::ExecTerminalHandoff,
}

impl FinishedPreparedExecve {
    pub(super) fn into_parts(
        self,
    ) -> (
        Option<VcpuLoopOutcome>,
        carrick_kernel::kernel::KernelContext,
        super::ExecTerminalHandoff,
    ) {
        (self.outcome, self.context, self.handoff)
    }
}

/// The single non-copyable owner retained from sibling-drain admission through
/// delayed drain completion and the destructive exec suffix.  Keeping the
/// prepared image and transferred completion authority inside this envelope
/// makes phase replacement, terminal drain/suffix errors, and unwind retire
/// without publishing a fabricated guest return.
pub(super) struct PreparedExecveDrain {
    prepared: PreparedExecve,
    drain: super::continuation::ProcessDrain,
    completion_ownership: super::PendingExecCompletionOwnership,
}

impl PreparedExecveDrain {
    pub(super) fn is_ready(&self) -> bool {
        self.drain.is_ready()
    }

    pub(super) fn into_terminal_authority(
        self,
    ) -> (
        carrick_kernel::kernel::KernelContext,
        super::ExecTerminalHandoff,
    ) {
        let Self {
            prepared,
            drain,
            completion_ownership,
        } = self;
        drop(drain);
        drop(completion_ownership);
        prepared.into_terminal_authority()
    }
}

fn close_clone_admission_then<T>(
    close: impl FnOnce() -> Result<ExecCloneAdmission, RuntimeError>,
    after_close: impl FnOnce() -> T,
) -> Result<(ExecCloneAdmission, T), RuntimeError> {
    let admission = close()?;
    Ok((admission, after_close()))
}

pub(super) enum ExecvePreparation {
    Complete(Option<VcpuLoopOutcome>),
    Prepared(Box<PreparedExecve>),
    TerminalFailure(ExecTerminalFailure),
}

impl RuntimePreparedExec {
    fn old_mm_id(&self) -> carrick_kernel::kernel::MmId {
        match self {
            Self::Hvpatch(prepared) => prepared.old_mm_id(),
            Self::Other(prepared) => prepared.old_mm_id(),
        }
    }

    fn old_file_table(&self) -> std::sync::Arc<carrick_kernel::kernel::FileTable> {
        match self {
            Self::Hvpatch(prepared) => prepared.old_file_table(),
            Self::Other(prepared) => prepared.old_file_table(),
        }
    }

    fn replacement_mm_id(&self) -> carrick_kernel::kernel::MmId {
        match self {
            Self::Hvpatch(prepared) => prepared.replacement_mm_id(),
            Self::Other(prepared) => prepared.replacement_mm_id(),
        }
    }

    fn hvpatch_disposition(&self) -> Option<crate::hvpatch::ExecMmDispositionKind> {
        match self {
            Self::Hvpatch(prepared) => Some(prepared.disposition()),
            Self::Other(_) => None,
        }
    }

    fn acknowledge_staged_vma_revision(&mut self) -> Result<(), String> {
        match self {
            Self::Hvpatch(prepared) => prepared.acknowledge_staged_vma_revision(),
            Self::Other(_) => Ok(()),
        }
    }

    fn prepare_hvpatch_address_space<E: ThreadedEngine>(
        &self,
        engine: &mut E,
    ) -> Result<Option<crate::hvpatch::AsidLoad>, String> {
        let Self::Hvpatch(prepared) = self else {
            return Ok(None);
        };
        let root_slot = prepared
            .replacement_root_slot()
            .ok_or_else(|| "HVPatch exec replacement has no root slot".to_owned())?;
        let generation = prepared.replacement_asid_generation();
        let mut load = prepared.begin_replacement_load()?;
        load.arm_hardware_dirty()
            .map_err(|error| error.to_string())?;
        engine
            .prepare_exec_address_space(root_slot.base(), root_slot.size(), generation.raw())
            .map_err(|error| error.to_string())?;
        Ok(Some(load))
    }
}

fn should_update_host_process_title(is_hvpatch: bool) -> bool {
    // HvPatch multiplexes many Linux processes inside one host process. A
    // per-guest exec cannot truthfully rename that shared process, and the
    // macOS helper also overwrites the executing host thread's stable
    // `guest-pid-*` name used by LLDB. Legacy one-process backends retain the
    // useful process-title update.
    !is_hvpatch
}

fn retire_execution_authority_for_exec(
    thread: &std::sync::Arc<carrick_kernel::kernel::Thread>,
    lease_slot: &super::ExecutionLeaseCell,
) -> Result<(), carrick_kernel::kernel::objects::ThreadExecutionError> {
    let mut guard = lease_slot.lock();
    let lease = guard.take_lease().ok_or_else(|| {
        carrick_kernel::kernel::objects::ThreadExecutionError::InvalidTransition {
            operation: "retire_execution_authority_for_exec_without_lease",
            state: thread.execution_state(),
        }
    })?;
    let consumed = thread
        .exit_predecessor_for_exec(lease)
        .map_err(|(error, _lease)| error)?;
    guard.consume_predecessor_for_exec(consumed);
    Ok(())
}

fn publish_execution_authority_after_exec(
    replacement: &std::sync::Arc<carrick_kernel::kernel::Thread>,
    executor: carrick_kernel::kernel::objects::ExecutorId,
    state: carrick_kernel::kernel::objects::MigratableTaskState,
    lease_slot: &super::ExecutionLeaseCell,
) -> Result<(), carrick_kernel::kernel::objects::ThreadExecutionError> {
    replacement.publish_initial_task_state(state)?;
    let lease = replacement.claim_runnable(executor)?;
    let mut guard = lease_slot.lock();
    debug_assert!(guard.as_ref().is_none());
    guard.set_lease(lease);
    Ok(())
}

/// Diagnostic-only deterministic failures for fallible operations that follow
/// HVPatch sibling teardown. A nonempty absolute `@PATH` suffix is mandatory,
/// so a container launcher can reach the probe before its selected child
/// crosses the failure point without arming unrelated execs.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
enum HvpatchExecInventoryFailureInjection {
    OldCapacity,
    ReplacementReservation,
    BeginInventory,
    IdentityPage,
    ImageReplace,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExecTerminalContextFailpoint {
    BeforeKernelCommit,
    TaskLoadPublication,
    SnapshotPublication,
    FrameCowBinding,
    InventoryActivation,
    IdentityPublication,
    VvarPublication,
}

fn parse_hvpatch_exec_inventory_failure_injection(
    configured: &str,
    path: &str,
) -> Option<HvpatchExecInventoryFailureInjection> {
    let (name, target) = configured.split_once('@')?;
    if target.is_empty() || !std::path::Path::new(target).is_absolute() || target != path {
        return None;
    }
    match name {
        "old-capacity" => Some(HvpatchExecInventoryFailureInjection::OldCapacity),
        "replacement-reservation" => {
            Some(HvpatchExecInventoryFailureInjection::ReplacementReservation)
        }
        "begin-inventory" => Some(HvpatchExecInventoryFailureInjection::BeginInventory),
        "identity-page" => Some(HvpatchExecInventoryFailureInjection::IdentityPage),
        "image-replace" => Some(HvpatchExecInventoryFailureInjection::ImageReplace),
        _ => None,
    }
}

fn hvpatch_exec_inventory_failure_injection(
    path: &str,
) -> Option<HvpatchExecInventoryFailureInjection> {
    let configured = ::std::env::var("CARRICK_HVPATCH_EXEC_INVENTORY_FAILURE").ok()?;
    parse_hvpatch_exec_inventory_failure_injection(&configured, path)
}

/// Fail-closed, opt-in proof that the immutable program image Carrick prepared
/// for `execve` is the image its freshly rebuilt engine exposes before the vCPU
/// re-enters the guest. This deliberately reads through
/// `ThreadedEngine::read_bytes`, the same mapping-ledger path used by the
/// fatal-fault recorder. It therefore distinguishes an already-wrong exec
/// publication from corruption that only appears after another process reuses
/// the stage-2 bank. Mutable runtime regions (page tables, vvar, identity page,
/// and syscall mailboxes) are deliberately excluded; executable runtime code
/// and every ELF file-backed segment remain covered.
fn verify_published_exec_image<E: ThreadedEngine>(
    engine: &E,
    image: &AddressSpace,
    path: &str,
) -> Result<(), RuntimeError> {
    const CHUNK_SIZE: usize = 64 * 1024;

    for region in exec_regions_to_verify(image) {
        let expected = region.bytes();
        for offset in (0..expected.len()).step_by(CHUNK_SIZE) {
            let end = offset.saturating_add(CHUNK_SIZE).min(expected.len());
            let guest_address = region.start.checked_add(offset as u64).ok_or_else(|| {
                RuntimeError::Configuration(format!(
                    "hvpatch exec verifier address overflow for {path:?}"
                ))
            })?;
            let observed = engine.read_bytes(guest_address, end - offset).map_err(|error| {
                RuntimeError::Configuration(format!(
                    "hvpatch exec verifier could not read {path:?} at {guest_address:#x}: {error}"
                ))
            })?;
            if let Some(delta) = first_byte_mismatch(&expected[offset..end], &observed) {
                let mismatch_offset = offset + delta;
                let mismatch_address = region.start + mismatch_offset as u64;
                return Err(RuntimeError::Configuration(format!(
                    "hvpatch exec publication mismatch for {path:?} at VA {mismatch_address:#x}: expected_word={:?} observed_word={:?} region={:#x}..{:#x}",
                    word_at(expected, mismatch_offset),
                    word_at(&observed, delta),
                    region.start,
                    region.end,
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod exec_image_verification_tests {
    use super::{
        ExecBackendPublicationGate, ExecDispositionRouting, HvpatchExecInventoryFailureInjection,
        apply_exec_inventory, close_clone_admission_then, exec_regions_to_verify_with_mappings,
        first_byte_mismatch, parse_hvpatch_exec_inventory_failure_injection,
        publish_execution_authority_after_exec, retire_execution_authority_for_exec,
        route_exec_disposition, should_update_host_process_title,
    };

    fn cpu_state_for_exec_test(mm_generation: u64) -> carrick_hal::threaded::Aarch64TaskCpuStateV1 {
        carrick_hal::threaded::Aarch64TaskCpuStateV1 {
            gprs: [0; 31],
            pc: 0,
            pstate: 0,
            trap_pc: 0,
            trap_pstate: 0,
            sp_el0: 0,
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
            asid_generation: mm_generation,
        }
    }

    #[test]
    fn persistent_exec_never_fabricates_a_transitional_executor() {
        let source = include_str!("exec.rs");
        let production = source
            .split(concat!("async fn drive_", "execve"))
            .nth(1)
            .and_then(|tail| {
                tail.split(concat!("pub(super) async fn handle_", "execve"))
                    .next()
            })
            .expect("production exec suffix");
        assert!(!production.contains(concat!("ExecutorId::for_transitional_", "thread")));
    }

    #[test]
    fn exec_mm_admission_runs_only_after_in_flight_process_fork_drains() {
        let gate = std::sync::Arc::new(super::super::CloneAdmissionGate::default());
        let owner = carrick_hal::ThreadId::synthetic_for_tests(19_100);
        let process_fork = gate
            .enroll_process_fork(owner)
            .admitted()
            .expect("process fork admission");
        let (after_close_tx, after_close_rx) = std::sync::mpsc::channel();

        std::thread::scope(|scope| {
            let close_gate = std::sync::Arc::clone(&gate);
            let exec = scope.spawn(move || {
                close_clone_admission_then(
                    || close_gate.close_for_exec(owner),
                    || after_close_tx.send(()).unwrap(),
                )
            });

            while !process_fork.is_cancelled() {
                std::thread::yield_now();
            }
            assert!(
                after_close_rx
                    .recv_timeout(std::time::Duration::from_millis(50))
                    .is_err(),
                "post-close MM admission ran while a process fork was still admitted",
            );

            drop(process_fork);
            after_close_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .expect("post-close MM admission did not run after fork settlement");
            let (admission, ()) = exec
                .join()
                .expect("exec admission worker")
                .expect("clone-admission drain");
            drop(admission);
        });
    }

    #[test]
    fn reclaim_exec_reclaim_replaces_the_exact_kernel_execution_lease() {
        use std::sync::Arc;

        use carrick_hal::ThreadId;
        use carrick_hal::threaded::GuestCpuState;

        use carrick_kernel::kernel::objects::{
            BlockedReason, ExecutorId, MigratableTaskState, ThreadExecutionState,
        };
        use carrick_kernel::kernel::{Kernel, RootBootstrap};

        let input = RootBootstrap::for_reference_model(
            19_101,
            ThreadId::synthetic_for_tests(19_101),
            "reclaim exec reclaim".to_owned(),
        )
        .unwrap();
        let (kernel, context) = Kernel::bootstrap_root(input).unwrap();
        let old_thread = Arc::clone(context.thread());
        let executor =
            ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(19_101)).unwrap();
        let old_mm = context.shared().mm().id();
        let cpu = GuestCpuState::from_aarch64_v1(cpu_state_for_exec_test(old_mm.raw()));
        let old_state = MigratableTaskState {
            cpu,
            mm: old_mm,
            asid_generation: old_mm.raw(),
        };
        old_thread
            .publish_initial_task_state(old_state.clone())
            .unwrap();
        let mut lease = old_thread.claim_runnable(executor).unwrap();
        lease.replace_task_state(old_state).unwrap();
        old_thread.begin_switch_out(&lease).unwrap();
        old_thread
            .park_from_executor(lease, BlockedReason::HostWait)
            .unwrap();
        let active = old_thread
            .claim_blocked_for_transitional_executor(executor)
            .unwrap();
        let lease_slot = crate::vcpu_loop::ExecutionLeaseCell::owned();
        lease_slot.lock().set_lease(active);

        retire_execution_authority_for_exec(&old_thread, &lease_slot).unwrap();
        let prepared = kernel.prepare_exec(&context, None).unwrap();
        let committed = kernel.commit_exec(prepared, None).unwrap();
        let replacement = Arc::clone(committed.thread());
        let replacement_mm = committed.shared().mm().id();
        let replacement_state = MigratableTaskState {
            cpu: GuestCpuState::from_aarch64_v1(cpu_state_for_exec_test(replacement_mm.raw())),
            mm: replacement_mm,
            asid_generation: replacement_mm.raw(),
        };
        publish_execution_authority_after_exec(
            &replacement,
            executor,
            replacement_state.clone(),
            &lease_slot,
        )
        .unwrap();

        let mut replacement_lease = lease_slot.lock().take_lease().unwrap();
        replacement_lease
            .replace_task_state(replacement_state.clone())
            .unwrap();
        replacement.begin_switch_out(&replacement_lease).unwrap();
        replacement
            .park_from_executor(replacement_lease, BlockedReason::HostWait)
            .unwrap();
        let resumed = replacement
            .claim_blocked_for_transitional_executor(executor)
            .unwrap();
        assert_eq!(
            resumed
                .task_state_for_restore(
                    carrick_abi::LinuxGuestAbi::Aarch64,
                    1,
                    replacement_mm,
                    replacement_mm.raw(),
                )
                .unwrap(),
            &replacement_state
        );
        assert!(matches!(
            old_thread.execution_state(),
            ThreadExecutionState::Exited { .. }
        ));
        replacement.exit_from_executor(resumed).unwrap();
    }

    #[test]
    fn predecessor_authority_is_validated_before_destructive_exec_replacement() {
        let source = include_str!("exec.rs");
        let retire = source
            .find(concat!(
                "retire_execution_authority_for_",
                "exec(&retiring_thread"
            ))
            .expect("predecessor lease validation");
        let replace = source
            .rfind("engine.execve_into(&img)")
            .expect("destructive backend replacement");
        assert!(
            retire < replace,
            "stale or wrong predecessor authority must reject before execve_into destroys the old image"
        );

        let input = carrick_kernel::kernel::RootBootstrap::for_reference_model(
            19_104,
            carrick_hal::ThreadId::synthetic_for_tests(19_104),
            "missing exec authority".to_owned(),
        )
        .unwrap();
        let (_kernel, missing_context) =
            carrick_kernel::kernel::Kernel::bootstrap_root(input).unwrap();
        let missing_slot = crate::vcpu_loop::ExecutionLeaseCell::owned();
        let missing_destructive_calls = std::cell::Cell::new(0);
        let missing_authorized =
            retire_execution_authority_for_exec(missing_context.thread(), &missing_slot);
        if missing_authorized.is_ok() {
            missing_destructive_calls.set(missing_destructive_calls.get() + 1);
        }
        assert!(missing_authorized.is_err());
        assert_eq!(missing_destructive_calls.get(), 0);

        use carrick_hal::ThreadId;
        use carrick_hal::threaded::GuestCpuState;
        use carrick_kernel::kernel::objects::{ExecutorId, MigratableTaskState};
        use carrick_kernel::kernel::{Kernel, RootBootstrap};
        use std::sync::Arc;

        let input = RootBootstrap::for_reference_model(
            19_103,
            ThreadId::synthetic_for_tests(19_103),
            "stale exec authority".to_owned(),
        )
        .unwrap();
        let (kernel, context) = Kernel::bootstrap_root(input).unwrap();
        let thread = Arc::clone(context.thread());
        let mm = context.shared().mm().id();
        let mut cpu = cpu_state_for_exec_test(mm.raw());
        cpu.mm_generation = mm.raw();
        cpu.asid_generation = mm.raw();
        thread
            .publish_initial_task_state(MigratableTaskState {
                cpu: GuestCpuState::from_aarch64_v1(cpu),
                mm,
                asid_generation: mm.raw(),
            })
            .unwrap();
        let lease = thread
            .claim_runnable(
                ExecutorId::for_transitional_thread(ThreadId::synthetic_for_tests(19_103)).unwrap(),
            )
            .unwrap();
        let slot = crate::vcpu_loop::ExecutionLeaseCell::owned();
        slot.lock().set_lease(lease);
        let prepared = kernel.prepare_exec(&context, None).unwrap();
        let _replacement = kernel.commit_exec(prepared, None).unwrap();
        let destructive_calls = std::cell::Cell::new(0);
        let authorized = retire_execution_authority_for_exec(&thread, &slot);
        if authorized.is_ok() {
            destructive_calls.set(destructive_calls.get() + 1);
        }
        assert!(authorized.is_err());
        assert_eq!(destructive_calls.get(), 0);
    }

    #[test]
    fn hvpatch_exec_verifier_covers_initialized_data_as_well_as_code() {
        let image = crate::memory::AddressSpace::from_segments(
            0x1_0000,
            [
                (
                    0x1_0000,
                    crate::elf::SegmentPerms {
                        read: true,
                        write: false,
                        execute: true,
                    },
                    vec![0xaa],
                    0x1000,
                ),
                (
                    0x2_0000,
                    crate::elf::SegmentPerms {
                        read: true,
                        write: true,
                        execute: false,
                    },
                    vec![0xbb],
                    0x1000,
                ),
            ],
        )
        .unwrap();
        let data_mapping = crate::memory::AddressSpaceFileMapping {
            start: 0x2_0000,
            end: 0x2_1000,
            file_page_offset: 0,
            path: "/bin/static".to_owned(),
        };

        assert_eq!(
            exec_regions_to_verify_with_mappings(&image, &[data_mapping])
                .map(|region| region.start)
                .collect::<Vec<_>>(),
            vec![0x1_0000, 0x2_0000]
        );
    }

    #[test]
    fn hvpatch_exec_failure_injection_requires_known_point_and_absolute_target() {
        let target = "/bin/execfatalstatus";
        for (configured, expected) in [
            (
                "old-capacity@/bin/execfatalstatus",
                Some(HvpatchExecInventoryFailureInjection::OldCapacity),
            ),
            (
                "replacement-reservation@/bin/execfatalstatus",
                Some(HvpatchExecInventoryFailureInjection::ReplacementReservation),
            ),
            (
                "begin-inventory@/bin/execfatalstatus",
                Some(HvpatchExecInventoryFailureInjection::BeginInventory),
            ),
            (
                "identity-page@/bin/execfatalstatus",
                Some(HvpatchExecInventoryFailureInjection::IdentityPage),
            ),
            (
                "image-replace@/bin/execfatalstatus",
                Some(HvpatchExecInventoryFailureInjection::ImageReplace),
            ),
        ] {
            assert_eq!(
                parse_hvpatch_exec_inventory_failure_injection(configured, target),
                expected
            );
        }

        for configured in [
            "old-capacity",
            "old-capacity@",
            "old-capacity@bin/execfatalstatus",
            "old-capacity@/bin/other",
            "unknown@/bin/execfatalstatus",
            "@/bin/execfatalstatus",
        ] {
            assert_eq!(
                parse_hvpatch_exec_inventory_failure_injection(configured, target),
                None,
                "malformed injection armed: {configured}"
            );
        }
    }

    #[test]
    fn reports_the_first_divergent_exec_byte() {
        assert_eq!(first_byte_mismatch(b"same", b"same"), None);
        assert_eq!(first_byte_mismatch(b"abXd", b"abYd"), Some(2));
        assert_eq!(first_byte_mismatch(b"short", b"shorter"), Some(5));
    }

    #[test]
    fn shared_vm_exec_preserves_process_aware_host_thread_identity() {
        assert!(!should_update_host_process_title(true));
        assert!(should_update_host_process_title(false));
    }

    #[test]
    fn exec_inventory_routes_retirement_before_replacement_to_prepared_mms() {
        let bootstrap = carrick_kernel::kernel::RootBootstrap::for_reference_model(
            1_540,
            carrick_hal::ThreadId::synthetic_for_tests(1_540),
            "exec-inventory-routing".to_owned(),
        )
        .unwrap();
        let (kernel, context) = carrick_kernel::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        let prepared = kernel.prepare_exec(&context, None).unwrap();
        let old_mm = prepared.old_mm_id();
        let replacement_mm = prepared.replacement_mm_id();
        assert_ne!(old_mm, replacement_mm);

        let capacity = carrick_hal::FrameEventCapacity::for_event_count(1).unwrap();
        let retired = kernel
            .reserve_frame_inventory(0, 0, capacity)
            .unwrap()
            .commit(());
        let replacement = kernel
            .reserve_frame_inventory(0, 0, capacity)
            .unwrap()
            .commit(());
        let mut routed = Vec::new();
        apply_exec_inventory(
            old_mm,
            replacement_mm,
            Some(retired),
            replacement,
            |mm, _| {
                routed.push(mm);
                Ok::<(), ()>(())
            },
        )
        .unwrap();

        assert_eq!(routed, [old_mm, replacement_mm]);
        drop(prepared);
    }

    /// A vfork/`CLONE_VM` child's execve leaves the old mm owned by the still
    /// live sharer, so the exec retires nothing from it. The retirement half is
    /// then absent rather than an empty batch: `FrameEventCapacity` is
    /// non-zero by construction, and the authority rejects a zero-event commit.
    #[test]
    fn exec_inventory_applies_only_replacement_when_old_mm_is_retained() {
        let bootstrap = carrick_kernel::kernel::RootBootstrap::for_reference_model(
            1_541,
            carrick_hal::ThreadId::synthetic_for_tests(1_541),
            "exec-inventory-retained-old-mm".to_owned(),
        )
        .unwrap();
        let (kernel, context) = carrick_kernel::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        let prepared = kernel.prepare_exec(&context, None).unwrap();
        let old_mm = prepared.old_mm_id();
        let replacement_mm = prepared.replacement_mm_id();

        let capacity = carrick_hal::FrameEventCapacity::for_event_count(1).unwrap();
        let replacement = kernel
            .reserve_frame_inventory(0, 0, capacity)
            .unwrap()
            .commit(());
        let mut routed = Vec::new();
        apply_exec_inventory(old_mm, replacement_mm, None, replacement, |mm, _| {
            routed.push(mm);
            Ok::<(), ()>(())
        })
        .unwrap();

        assert_eq!(routed, [replacement_mm]);
        drop(prepared);
    }

    #[test]
    fn exec_inventory_cannot_be_taken_before_engine_replacement_succeeds() {
        let mut gate = ExecBackendPublicationGate::default();
        let calls = std::cell::Cell::new(0);
        assert_eq!(
            gate.take_after_replace(|| {
                calls.set(calls.get() + 1);
                Some(7)
            }),
            None
        );
        assert_eq!(calls.get(), 0);

        gate.record_engine_replaced();
        assert_eq!(
            gate.take_after_replace(|| {
                calls.set(calls.get() + 1);
                Some(7)
            }),
            Some(7)
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn pinned_exec_disposition_drives_engine_sharing_and_inventory_presence() {
        assert_eq!(
            route_exec_disposition(crate::hvpatch::ExecMmDispositionKind::RetainOldMm),
            ExecDispositionRouting {
                predecessor_shared: true,
                retirement_inventory: false,
            },
        );
        assert_eq!(
            route_exec_disposition(crate::hvpatch::ExecMmDispositionKind::RetireOldMm),
            ExecDispositionRouting {
                predecessor_shared: false,
                retirement_inventory: true,
            },
        );

        let source = include_str!("exec.rs");
        let runtime_path = source
            .rsplit("impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>")
            .next()
            .expect("runtime exec implementation");
        assert!(
            !runtime_path.contains(".observe_exec_owners("),
            "production exec must never recount owners after reservation",
        );
    }

    #[test]
    fn no_return_arming_precedes_destructive_work_and_mm_publication_follows_it() {
        let source = include_str!("exec.rs");
        let arm = source
            .rfind("process.arm_exec_no_return(*prepared")
            .expect("exec no-return arm");
        let publish = source
            .rfind("process.publish_exec_mm(armed")
            .expect("MM publication");
        let retire = source
            .rfind("retire_execution_authority_for_exec(&retiring_thread")
            .expect("predecessor retirement");
        let replace = source
            .rfind("engine.execve_into(&img)")
            .expect("destructive engine replacement");
        assert!(arm < retire && retire < replace && replace < publish);
        assert!(
            !source[arm..].contains("get_sys_reg(carrick_hal::SysReg::Ttbr0)"),
            "post-no-return engine TTBR reads must not select MM authority",
        );
        let retirement_failure = &source[arm..replace];
        assert!(
            retirement_failure.contains("Self::exec_failed_past_no_return("),
            "every failure after the no-return arm must be terminal",
        );
    }
}

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>
where
    E::SiblingSpec: 'static,
{
    /// Kill THIS guest process after an exec failure past the point of no
    /// return, the way Linux's `force_sigsegv` does: WIFSIGNALED by SIGSEGV.
    ///
    /// Never `exit(127)`. 127 is WIFEXITED, so `wait(2)` reports a *normal*
    /// exit and the parent cannot tell an internal carrick failure from a
    /// program that chose to exit 127 — and 127 is precisely what a shell
    /// reports for "command not found", so an exec that died inside carrick
    /// was indistinguishable from a missing binary. Every caller here has
    /// already destroyed the thread group, so returning to the guest is not an
    /// option; dying with the right *shape* is.
    ///
    /// Kills only this Linux process, never the whole runtime: on the kernel
    /// lane a host `abort()` would take down every other guest sharing the host
    /// process.
    fn exec_failed_past_no_return(
        kernel: &Kernel,
        engine: &mut E,
        verdict: carrick_signal_core::policy::ExecPastNoReturn,
        cause: &str,
    ) -> Result<VcpuLoopOutcome, RuntimeError> {
        tracing::error!(
            cause,
            "execve failed after the point of no return; killing the guest process by SIGSEGV"
        );
        engine
            .discard_terminal_syscall_continuation()
            .map_err(RuntimeError::Trap)?;
        let sigsegv = verdict.signal().number();
        if super::requires_no_unwind_host_exit(kernel, engine.is_forked_child()) {
            if let Err(error) = engine.process_exit_cleanup() {
                tracing::error!(
                    %error,
                    "post-exec-failure engine cleanup failed; preserving SIGSEGV terminal shape"
                );
            }
            let out = kernel.dispatcher.stdout();
            let err = kernel.dispatcher.stderr();
            carrick_kernel::exec_helpers::forked_child_die_by_signal(
                &*kernel.dispatcher.host_signal,
                sigsegv,
                &out,
                &err,
            );
        }
        let result = super::assemble_run_result(kernel, 128 + sigsegv, Some(sigsegv), 0, false);
        Ok(VcpuLoopOutcome::ProcessExit(Box::new(result)))
    }

    /// Fail the `execve` syscall itself, leaving the caller running its old
    /// image. Only correct BEFORE the point of no return.
    fn exec_failed_with_errno(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        errno: crate::linux_abi::LinuxErrno,
        origin: super::AuthenticatedExecCompletionOrigin,
    ) -> Result<Option<VcpuLoopOutcome>, RuntimeError> {
        match origin.0 {
            super::ExecCompletionOrigin::GuestSyscall => {
                self.complete_errno(engine, kernel, errno)?;
            }
            super::ExecCompletionOrigin::InternalControl => {
                self.finish_internal_control_exec()?;
            }
        }
        Ok(None)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_execve(
        &mut self,
        kernel: &Kernel,
        kernel_context: &carrick_kernel::kernel::KernelContext,
        engine: &mut E,
        path: String,
        argv: Vec<Vec<u8>>,
        env: Vec<Vec<u8>>,
        origin: super::ExecCompletionOrigin,
    ) -> Result<ExecvePreparation, RuntimeError> {
        let origin = self.authenticate_exec_completion_origin(origin)?;
        if let Some(process) = kernel.hvpatch_process.as_ref() {
            process.trace_lifecycle(
                carrick_observability::probes::HvpatchGuestLifecyclePhase::ExecBegin,
                self.this_tid,
                0,
            );
        }
        crate::probes::execve_argv(&path, &argv);
        if let Some(chain) = kernel.dispatcher.observers() {
            let p = carrick_kernel::observe::ProcessInfo::new(kernel_context);
            let argv_slices: Vec<&[u8]> = argv.iter().map(|arg| arg.as_slice()).collect();
            match chain.on_exec(&p, path.as_bytes(), &argv_slices) {
                carrick_kernel::observe::SyscallAction::Allow => {}
                carrick_kernel::observe::SyscallAction::Deny(errno) => {
                    return self
                        .exec_failed_with_errno(kernel, engine, errno, origin)
                        .map(ExecvePreparation::Complete);
                }
                carrick_kernel::observe::SyscallAction::Kill(_sig) => {
                    return self
                        .exec_failed_with_errno(
                            kernel,
                            engine,
                            crate::linux_abi::LINUX_EACCES,
                            origin,
                        )
                        .map(ExecvePreparation::Complete);
                }
                carrick_kernel::observe::SyscallAction::Short(_) => {}
            }
        }
        let proc_argv: Vec<String> = argv
            .iter()
            .map(|argument| String::from_utf8_lossy(argument).into_owned())
            .collect();
        let command_line = proc_argv.join(" ");
        let proc_env = env.clone();
        let requires_syscall_traps = kernel.dispatcher.requires_syscall_traps();
        let files = match kernel.dispatcher.capture_exec_files(kernel_context) {
            Ok(files) => files,
            Err(errno) => {
                return self
                    .exec_failed_with_errno(kernel, engine, errno, origin)
                    .map(ExecvePreparation::Complete);
            }
        };
        let loader = crate::runtime::exec::ExecLoaderCapabilities::capture(&kernel.dispatcher);
        let loaded =
            match load_execve_image(&loader, &files, &path, argv, env, requires_syscall_traps) {
                Ok(image) => image,
                Err(errno) => {
                    return self
                        .exec_failed_with_errno(kernel, engine, errno, origin)
                        .map(ExecvePreparation::Complete);
                }
            };
        let crate::runtime::exec::LoadedExecImage {
            image,
            source: executable_source,
            binfmt_argv,
        } = loaded;
        let inventory_failure_injection = kernel
            .hvpatch_process
            .as_ref()
            .and_then(|_| hvpatch_exec_inventory_failure_injection(&path));
        // First close clone admission and wait for every already-admitted fork
        // to publish or cancel. Only then may this exec mark the shared MM
        // generation reserved: an in-flight fork publishes a shared-child edge
        // under the same authority and must never collide with that marker.
        // The exact, non-cloneable reservation then crosses the persistent-
        // executor handoff before sibling drain/no-return work begins.
        let admissions = close_clone_admission_then(
            || kernel.close_clone_admission_for_exec(self.this_tid),
            || {
                kernel
                    .hvpatch_process
                    .as_ref()
                    .map(|process| process.reserve_exec_mm_eventual())
            },
        );
        let (clone_admission, hvpatch_mm_reservation) = match admissions {
            Ok((admission, Some(Ok(reservation)))) => (admission, Some(reservation)),
            Ok((admission, None)) => (admission, None),
            Ok((admission, Some(Err(error)))) => {
                tracing::error!(
                    %error,
                    "execve MM-generation admission failed before the point of no return"
                );
                return match self.exec_failed_with_errno(
                    kernel,
                    engine,
                    crate::linux_abi::LINUX_EAGAIN,
                    origin,
                ) {
                    Ok(outcome) => Ok(ExecvePreparation::Complete(outcome)),
                    Err(completion_error) => Ok(ExecvePreparation::TerminalFailure(
                        ExecTerminalFailure::from_admission(
                            completion_error,
                            kernel_context.retain_exact(),
                            admission,
                        ),
                    )),
                };
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "execve clone-admission drain failed before the point of no return"
                );
                return self
                    .exec_failed_with_errno(kernel, engine, crate::linux_abi::LINUX_EAGAIN, origin)
                    .map(ExecvePreparation::Complete);
            }
        };
        crate::probes::execve_loaded(
            &path,
            image.entry(),
            image.initial_stack_pointer().unwrap_or(0),
            image.regions().len() as u64,
        );
        let runtime_region_count = image.regions().len() as u64;
        let runtime_mapped_bytes = image.regions().iter().map(|region| region.len()).sum();
        Ok(ExecvePreparation::Prepared(Box::new(PreparedExecve {
            origin: Some(origin),
            image,
            path,
            proc_argv,
            proc_env,
            executable_source,
            binfmt_argv,
            command_line,
            inventory_failure_injection,
            hvpatch_mm_reservation,
            terminal_context: Some(kernel_context.retain_exact()),
            clone_admission: Some(clone_admission),
            runtime_region_count,
            runtime_mapped_bytes,
            sibling_drain_started: std::time::Instant::now(),
        })))
    }

    /// `Ok(None)` means the syscall finished — the image was replaced, or the
    /// exec failed with an errno and the caller is still running its old
    /// image. `Ok(Some(outcome))` means the process is terminating.
    async fn drive_execve(
        &mut self,
        kernel: &Kernel,
        kernel_context: &mut carrick_kernel::kernel::KernelContext,
        engine: &mut E,
        prepared: PreparedExecve,
    ) -> Result<Option<VcpuLoopOutcome>, RuntimeError> {
        let PreparedExecve {
            origin: _,
            image: img,
            path,
            proc_argv,
            proc_env,
            executable_source,
            binfmt_argv,
            command_line: cmdline,
            inventory_failure_injection,
            hvpatch_mm_reservation,
            terminal_context,
            clone_admission,
            runtime_region_count,
            runtime_mapped_bytes,
            sibling_drain_started,
        } = prepared;
        if terminal_context.is_some() || clone_admission.is_some() {
            carrick_fatal!(
                "hvpatch::exec_terminal",
                "destructive exec suffix retained duplicate terminal authority: terminal_context_is_some={}, clone_admission_is_some={}",
                terminal_context.is_some(),
                clone_admission.is_some()
            );
        }
        let identity = carrick_kernel::kernel::exec_transaction::ExecImageIdentity {
            path: path.clone(),
            argv: proc_argv,
            env: proc_env,
            source: executable_source,
            binfmt_argv,
            command_line: cmdline,
        };
        let mut venue = HvpatchExecVenue {
            exec_predecessor_identity: None,
            refreshed_context: None,
            backend_publication_gate: ExecBackendPublicationGate::default(),
            state: self,
            kernel,
            kernel_context,
            engine,
            hvpatch_mm_reservation,
            inventory_failure_injection,
            runtime_region_count,
            runtime_mapped_bytes,
            path,
            img,
        };
        Box::pin(carrick_kernel::kernel::exec_transaction::drive_root_exec(
            &mut venue,
            carrick_kernel::kernel::exec_transaction::Drained::new(sibling_drain_started),
            identity,
        ))
        .await
    }

    /// Resume the destructive exec suffix after the persistent executor has
    /// loaded a fresh engine. `Prepared` bypasses the sole await arm in
    /// `drive_execve`; returning Pending is therefore a fail-closed state-machine
    /// bug, never an invitation to retain `&mut E`.
    pub(super) fn finish_prepared_execve(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        mut prepared: PreparedExecve,
    ) -> Result<FinishedPreparedExecve, ExecTerminalFailure> {
        let (mut terminal_context, handoff) = prepared.take_terminal_authority();
        let mut future =
            Box::pin(self.drive_execve(kernel, &mut terminal_context, engine, prepared));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let result = match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => Err(RuntimeError::Configuration(
                "prepared exec suffix attempted to suspend with an injected engine".to_owned(),
            )),
        };
        drop(future);
        match result {
            Ok(outcome) => Ok(FinishedPreparedExecve {
                outcome,
                context: terminal_context,
                handoff,
            }),
            Err(error) => Err(ExecTerminalFailure(Box::new(PendingExecTerminalError {
                error,
                pending: PendingExecTerminal {
                    context: terminal_context,
                    handoff,
                },
            }))),
        }
    }

    pub(super) fn begin_prepared_execve_drain(
        &mut self,
        kernel: &Kernel,
        current: super::continuation::JobId,
        mut prepared: PreparedExecve,
    ) -> Result<PreparedExecveDrain, ExecTerminalFailure> {
        let origin = match prepared.take_origin() {
            Ok(origin) => origin,
            Err(error) => return Err(ExecTerminalFailure::from_prepared(error, prepared)),
        };
        let completion_ownership = match self.take_authenticated_exec_completion_ownership(origin) {
            Ok(ownership) => ownership,
            Err(error) => return Err(ExecTerminalFailure::from_prepared(error, prepared)),
        };
        let drain = match self.begin_persistent_exec_sibling_drain(kernel, current) {
            Ok(drain) => drain,
            Err(error) => {
                drop(completion_ownership);
                return Err(ExecTerminalFailure::from_prepared(error, prepared));
            }
        };
        Ok(PreparedExecveDrain {
            prepared,
            drain,
            completion_ownership,
        })
    }

    #[cfg(test)]
    pub(super) fn prepared_execve_drain_for_test(
        &mut self,
        mut prepared: PreparedExecve,
        drain: super::continuation::ProcessDrain,
    ) -> Result<PreparedExecveDrain, ExecTerminalFailure> {
        let origin = match prepared.take_origin() {
            Ok(origin) => origin,
            Err(error) => return Err(ExecTerminalFailure::from_prepared(error, prepared)),
        };
        let completion_ownership = match self.take_authenticated_exec_completion_ownership(origin) {
            Ok(ownership) => ownership,
            Err(error) => return Err(ExecTerminalFailure::from_prepared(error, prepared)),
        };
        Ok(PreparedExecveDrain {
            prepared,
            drain,
            completion_ownership,
        })
    }

    pub(super) fn finish_prepared_execve_drain(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        current: &super::continuation::LogicalJobCompletion,
        owner: PreparedExecveDrain,
    ) -> Result<FinishedPreparedExecve, ExecTerminalFailure> {
        let PreparedExecveDrain {
            prepared,
            drain,
            completion_ownership,
        } = owner;
        let drain_result = self.finish_persistent_sibling_drain(current);
        drop(drain);
        if let Err(error) = drain_result {
            drop(completion_ownership);
            return Err(ExecTerminalFailure::from_prepared(error, prepared));
        }
        let result = self.finish_prepared_execve(kernel, engine, prepared);
        drop(completion_ownership);
        result
    }
}

/// The HVF/HVPatch venue of the shared root exec transaction
/// ([`carrick_kernel::kernel::exec_transaction`], #2142). Its fields drop in
/// declaration order after the driver's locals, which is the order the
/// `drive_execve` locals they came from dropped in.
struct HvpatchExecVenue<'a, E: ThreadedEngine> {
    exec_predecessor_identity: Option<carrick_hal::ExecPredecessorIdentity>,
    refreshed_context: Option<carrick_kernel::kernel::KernelContext>,
    backend_publication_gate: ExecBackendPublicationGate,
    state: &'a mut ThreadRuntimeState<E>,
    kernel: &'a Kernel,
    kernel_context: &'a mut carrick_kernel::kernel::KernelContext,
    engine: &'a mut E,
    hvpatch_mm_reservation: Option<crate::hvpatch::ExecMmReservation>,
    inventory_failure_injection: Option<HvpatchExecInventoryFailureInjection>,
    runtime_region_count: u64,
    runtime_mapped_bytes: u64,
    path: String,
    img: AddressSpace,
}

/// The hooks that run under the venue's exact-MM transaction guard, which
/// [`HvpatchExecVenue::replace_image`] holds around this borrow.
struct HvpatchImageReplacement<'s, E: ThreadedEngine> {
    kernel: &'s Kernel,
    engine: &'s mut E,
    kernel_thread: &'s Option<carrick_kernel::kernel::ThreadRef>,
    execution_lease: &'s super::ExecutionLeaseCell,
    exec_predecessor_identity: Option<carrick_hal::ExecPredecessorIdentity>,
    inventory_failure_injection: Option<HvpatchExecInventoryFailureInjection>,
    img: &'s AddressSpace,
    backend_publication_gate: &'s mut ExecBackendPublicationGate,
}

struct HvpatchArmedExec {
    armed_kernel_exec: RuntimeArmedExec,
    replacement_asid_load: Option<crate::hvpatch::AsidLoad>,
    worker_executor: carrick_kernel::kernel::objects::ExecutorId,
}

struct HvpatchReplacedExec {
    published_kernel_exec: RuntimePublishedExec,
    replacement_asid_load: Option<crate::hvpatch::AsidLoad>,
    worker_executor: carrick_kernel::kernel::objects::ExecutorId,
}

struct HvpatchCommittedExec {
    committed_transition: Option<crate::hvpatch::CommittedProcessExec>,
    replacement_asid_load: Option<crate::hvpatch::AsidLoad>,
    worker_executor: carrick_kernel::kernel::objects::ExecutorId,
}

/// The committed MM as this lane loaded it.
struct HvpatchResidentMm {
    committed_mm: carrick_kernel::kernel::MmId,
    committed_asid_generation: u64,
}

fn record_exec_runtime_stage(
    kernel: &Kernel,
    phase: carrick_observability::probes::HvpatchExecRuntimeStagePhase,
    started: std::time::Instant,
    runtime_region_count: u64,
    runtime_mapped_bytes: u64,
) {
    if kernel.hvpatch_process.is_some() {
        let elapsed_ns = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        crate::probes::hvpatch_exec_runtime_stage(
            carrick_observability::probes::HvpatchExecRuntimeStage::new(
                phase,
                elapsed_ns,
                runtime_region_count,
                runtime_mapped_bytes,
            ),
        );
    }
}

impl carrick_kernel::kernel::exec_transaction::PreparedRootExec for RuntimePreparedExec {
    fn replacement_mm_id(&self) -> carrick_kernel::kernel::MmId {
        Self::replacement_mm_id(self)
    }

    fn old_file_table(&self) -> std::sync::Arc<carrick_kernel::kernel::FileTable> {
        Self::old_file_table(self)
    }

    fn acknowledge_staged_vma_revision(&mut self) -> Result<(), String> {
        Self::acknowledge_staged_vma_revision(self)
    }
}

impl<E: ThreadedEngine + 'static> HvpatchExecVenue<'_, E>
where
    E::SiblingSpec: 'static,
{
    fn exec_failed_past_no_return(
        kernel: &Kernel,
        engine: &mut E,
        cause: &str,
    ) -> ExecTerminal<VcpuLoopOutcome> {
        ExecTerminal::new(ThreadRuntimeState::<E>::exec_failed_past_no_return(
            kernel,
            engine,
            carrick_signal_core::policy::ExecPastNoReturn,
            cause,
        ))
    }
}

impl<E: ThreadedEngine + 'static> HvpatchImageReplacement<'_, E>
where
    E::SiblingSpec: 'static,
{
    fn exec_failed_past_no_return(
        kernel: &Kernel,
        engine: &mut E,
        cause: &str,
    ) -> ExecTerminal<VcpuLoopOutcome> {
        ExecTerminal::new(ThreadRuntimeState::<E>::exec_failed_past_no_return(
            kernel,
            engine,
            carrick_signal_core::policy::ExecPastNoReturn,
            cause,
        ))
    }
}

impl<'a, E: ThreadedEngine + 'static> RootExecVenue for HvpatchExecVenue<'a, E>
where
    E::SiblingSpec: 'static,
{
    type Outcome = VcpuLoopOutcome;
    type Prepared = RuntimePreparedExec;
    type Envelope = Option<super::quiesce::InventoryAbandon<'a, 2>>;
    type Armed = HvpatchArmedExec;
    type Installed = HvpatchArmedExec;
    type Replaced = HvpatchReplacedExec;
    type Committed = HvpatchCommittedExec;
    type Resident = HvpatchResidentMm;
    type Entry = carrick_kernel::kernel::objects::MigratableTaskState;

    fn dispatcher(&self) -> &carrick_kernel::dispatch::SyscallDispatcher {
        &self.kernel.dispatcher
    }

    fn image(&self) -> &AddressSpace {
        &self.img
    }

    fn exec_context(&self) -> &carrick_kernel::kernel::KernelContext {
        self.refreshed_context
            .as_ref()
            .unwrap_or(self.kernel_context)
    }

    fn renames_host_process(&self) -> bool {
        should_update_host_process_title(self.kernel.hvpatch_process.is_some())
    }

    fn record_stage(
        &self,
        phase: carrick_observability::probes::HvpatchExecRuntimeStagePhase,
        started: std::time::Instant,
    ) {
        record_exec_runtime_stage(
            self.kernel,
            phase,
            started,
            self.runtime_region_count,
            self.runtime_mapped_bytes,
        );
    }

    fn fail_past_no_return(
        &mut self,
        verdict: carrick_kernel::kernel::exec_transaction::ExecPastNoReturn,
        cause: &str,
    ) -> ExecTerminal<VcpuLoopOutcome> {
        ExecTerminal::new(ThreadRuntimeState::<E>::exec_failed_past_no_return(
            self.kernel,
            self.engine,
            verdict,
            cause,
        ))
    }

    /// HVF's caller signal state lives in the dispatcher, which resets it
    /// here, at the point the driver has always reset it.
    fn reset_exec_signals(&mut self) -> SignalReset {
        self.kernel
            .dispatcher
            .reset_signal_handlers_on_execve(self.exec_context());
        SignalReset::Done
    }

    fn prepare_mm(&mut self) -> ExecStep<(RuntimePreparedExec, Self::Envelope), VcpuLoopOutcome> {
        let kernel = self.kernel;
        // Kernel preparation follows the runtime sibling drain (whose
        // exiting host loops retire their own old Kernel threads) but
        // precedes every destructive image, CLOEXEC, and proc-state
        // mutation. HVPatch selects the survivor and installs the exec
        // reservation under one registry write lock, so a late loser
        // retirement cannot invalidate a separately captured revision.
        // From here, the prepared exec transaction is the sole owner of
        // nonleader promotion and replacement Mm state.
        let prepared_kernel_exec = match kernel.hvpatch_process.as_ref() {
            Some(process) => {
                let reservation = self.hvpatch_mm_reservation.take().unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::mm_authority",
                        "prepared HVPatch exec lost MM-generation admission for tid={:?}",
                        self.state.linux_tid
                    );
                });
                process
                    .prepare_exec_for_linux_tid_with_mm_reservation(
                        self.state.linux_tid,
                        reservation,
                    )
                    .map(|(prepared, context)| {
                        (
                            RuntimePreparedExec::Hvpatch(Box::new(prepared)),
                            Some(context),
                        )
                    })
            }
            None => kernel
                .dispatcher
                .prepare_one_task_kernel_exec(self.kernel_context)
                .map(|prepared| (RuntimePreparedExec::Other(Box::new(prepared)), None))
                .map_err(|error| error.to_string()),
        };
        let (prepared_kernel_exec, refreshed_hvpatch_context) = match prepared_kernel_exec {
            Ok(prepared) => prepared,
            Err(error) => {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    self.engine,
                    &format!("prepare authoritative Kernel exec: {error}"),
                ));
            }
        };
        self.refreshed_context = refreshed_hvpatch_context;
        let engine = &mut *self.engine;
        let img = &self.img;
        let inventory_failure_injection = self.inventory_failure_injection;
        let exec_kernel_context = self
            .refreshed_context
            .as_ref()
            .unwrap_or(self.kernel_context);
        let old_mm_id = prepared_kernel_exec.old_mm_id();
        let replacement_mm_id = prepared_kernel_exec.replacement_mm_id();
        // Allocate both complete transaction envelopes before proc-state
        // mutation or topology/backend locking. Dropping the guard on
        // any pre-replacement failure abandons both runtime records and
        // dropping `prepared_kernel_exec` rolls back Kernel preparation.
        let inventory_abandon = if let Some(process) = kernel.hvpatch_process.as_ref() {
            // The reservation pinned this topology decision under MM-resource
            // authority before any later topology mutation. Never recount it.
            let disposition = prepared_kernel_exec
                .hvpatch_disposition()
                .unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::exec_topology",
                        "HVPatch prepared exec missing disposition metadata during transaction routing"
                    );
                });
            let routing = route_exec_disposition(disposition);
            let retires_old_mm = routing.retirement_inventory;
            let predecessor_shared = routing.predecessor_shared;
            let predecessor_binding = process.mm_binding().ok_or_else(|| {
                RuntimeError::Configuration(
                    "HVPatch exec predecessor has no exact MM binding".to_owned(),
                )
            })?;
            if exec_kernel_context.task().key() != process.task_key()
                || exec_kernel_context.shared().mm().id() != old_mm_id
            {
                return Err(RuntimeError::Configuration(
                    "HVPatch exec predecessor ProcessContext/MM binding drifted".to_owned(),
                )
                .into());
            }
            let predecessor_identity = carrick_hal::ExecPredecessorIdentity {
                task_serial: exec_kernel_context.task().key().serial.raw(),
                thread_serial: exec_kernel_context.thread().key().serial.raw(),
                linux_pid: exec_kernel_context.task().key().id.raw(),
                linux_tid: exec_kernel_context.thread().key().tid.raw(),
                mm: old_mm_id.raw(),
                asid: predecessor_binding.asid.raw(),
            };
            let predecessor_classification =
                carrick_observability::probes::HvpatchExecPredecessorClassification::new(
                    carrick_observability::probes::HvpatchExecPredecessorClassificationPhase::AuthorityComputed,
                    carrick_observability::probes::HvpatchExecPredecessorIdentity::new(
                        predecessor_identity.task_serial,
                        predecessor_identity.thread_serial,
                        predecessor_identity.linux_pid,
                        predecessor_identity.linux_tid,
                        predecessor_identity.mm,
                        u32::from(predecessor_identity.asid),
                    )
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "construct authoritative HVPatch exec predecessor identity: {error}"
                        ))
                    })?,
                    predecessor_shared,
                )
                .map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "construct authoritative HVPatch exec predecessor classification: {error}"
                    ))
                })?;
            crate::probes::hvpatch_exec_predecessor_classification(predecessor_classification);
            self.exec_predecessor_identity = Some(predecessor_identity);
            engine.mark_exec_predecessor_shared(predecessor_shared);
            let (mut old_extent_count, replacement_extent_count) =
                engine.frame_inventory_exec_extent_counts(img);
            if inventory_failure_injection
                == Some(HvpatchExecInventoryFailureInjection::OldCapacity)
            {
                old_extent_count = carrick_hal::MAX_FRAME_INVENTORY_EVENTS_PER_BATCH / 2 + 1;
            }
            // `old_extent_count == 0` silently skips the retirement of the OLD
            // mm's inventory, which is correct only when a live sharer still
            // owns that ledger. Getting it wrong leaves the kernel graph with
            // mappings naming an mm that no longer exists, and nothing else
            // reports it. Name the numbers.
            tracing::debug!(
                target: "carrick::exec",
                old_mm = ?old_mm_id,
                replacement_mm = ?replacement_mm_id,
                old_extent_count,
                replacement_extent_count,
                retires_old_mm,
                "HVPatch exec inventory sizing",
            );
            // A retained pinned disposition has no retirement reservation at
            // all; an observed zero is not allowed to redefine ownership.
            let old_capacity = if !retires_old_mm {
                None
            } else {
                match carrick_hal::FrameEventCapacity::for_event_count(
                    carrick_hal::MAX_FRAME_INVENTORY_EVENTS_PER_BATCH,
                ) {
                    Ok(capacity) => Some(capacity),
                    Err(error) => {
                        return Err(Self::exec_failed_past_no_return(
                            kernel,
                            engine,
                            &format!("size HVPatch exec retirement inventory: {error}"),
                        ));
                    }
                }
            };
            let replacement_capacity = match carrick_hal::FrameEventCapacity::for_event_count(
                carrick_hal::MAX_FRAME_INVENTORY_EVENTS_PER_BATCH,
            ) {
                Ok(capacity) => capacity,
                Err(error) => {
                    return Err(Self::exec_failed_past_no_return(
                        kernel,
                        engine,
                        &format!("size HVPatch exec replacement inventory: {error}"),
                    ));
                }
            };
            let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
                carrick_observability::probes::HvpatchTopologyOperation::ExecReplace,
                process.pid(),
                self.state.this_tid.raw(),
            );
            let retired = match old_capacity {
                None => None,
                Some(old_capacity) => {
                    match process
                        .kernel_graph()
                        .reserve_frame_inventory(0, 0, old_capacity)
                    {
                        Ok(reservation) => Some(reservation),
                        Err(error) => {
                            return Err(Self::exec_failed_past_no_return(
                                kernel,
                                engine,
                                &format!("reserve HVPatch exec retirement inventory: {error}"),
                            ));
                        }
                    }
                }
            };
            let retired_transaction = retired.as_ref().map(|retired| retired.transaction());
            let replacement_candidate_count = if inventory_failure_injection
                == Some(HvpatchExecInventoryFailureInjection::ReplacementReservation)
            {
                replacement_capacity.get() + 1
            } else {
                replacement_extent_count
            };
            let replacement = match process.kernel_graph().reserve_frame_inventory(
                replacement_candidate_count,
                replacement_candidate_count,
                replacement_capacity,
            ) {
                Ok(reservation) => reservation,
                Err(error) => {
                    if let Some(retired_transaction) = retired_transaction {
                        process
                            .kernel_graph()
                            .frame_inventory()
                            .abandon(retired_transaction);
                    }
                    return Err(Self::exec_failed_past_no_return(
                        kernel,
                        engine,
                        &format!("reserve HVPatch exec replacement inventory: {error}"),
                    ));
                }
            };
            let replacement_transaction = replacement.transaction();
            let abandon = super::quiesce::InventoryAbandon::new(
                process.kernel_graph().frame_inventory(),
                [retired_transaction, Some(replacement_transaction)],
            );
            if inventory_failure_injection
                == Some(HvpatchExecInventoryFailureInjection::BeginInventory)
            {
                engine.inject_next_begin_exec_inventory_failure();
            }
            if let Err(error) = engine.begin_exec_inventory(retired, replacement) {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!("arm HVPatch exec frame inventory: {error}"),
                ));
            }
            drop(registry);
            Some(abandon)
        } else {
            None
        };
        Ok((prepared_kernel_exec, inventory_abandon))
    }

    fn replace_image<R>(
        &mut self,
        prepared_kernel_exec: RuntimePreparedExec,
        topology_lock_started: std::time::Instant,
        replace: impl FnOnce(
            &mut dyn ImageReplacement<Self>,
            RuntimePreparedExec,
        ) -> ExecStep<R, VcpuLoopOutcome>,
    ) -> ExecStep<R, VcpuLoopOutcome> {
        let old_mm_id = prepared_kernel_exec.old_mm_id();
        let replacement_mm_id = prepared_kernel_exec.replacement_mm_id();
        let kernel = self.kernel;
        let state = &mut *self.state;
        // Stage-2 edits for distinct MMs touch distinct IPA ranges owned by
        // distinct MMs, so the exclusion is the MM's transaction guard rather
        // than the carrier topology lock.
        // Task 4: replaced acquire_topology_lock with mutation.begin_transaction().
        let mut admitted_mm_executor = None;
        let mutation = if kernel.hvpatch_process.is_some() {
            let mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation = match state
                .guest_execution
                .as_mut()
                .filter(|p| p.mm_id() == old_mm_id)
            {
                Some(participation) => participation,
                None => match kernel.dispatcher.enter_mm_executor() {
                    Ok(p) => admitted_mm_executor.insert(p),
                    Err(error) => {
                        return Err(Self::exec_failed_past_no_return(
                            kernel,
                            self.engine,
                            &format!("admit exact-MM exec authority: {error}"),
                        ));
                    }
                },
            };
            let mutation = match carrick_kernel::dispatch::mm_mutation::from_executor(mm_executor) {
                Ok(mutation) => mutation.with_operation(
                    carrick_observability::probes::HvpatchTopologyOperation::ExecReplace,
                ),
                Err(error) => {
                    return Err(Self::exec_failed_past_no_return(
                        kernel,
                        self.engine,
                        &format!("acquire exact-MM exec authority: {error:?}"),
                    ));
                }
            };
            Some(mutation)
        } else {
            None
        };
        let mut _hvpatch_topology = mutation.as_ref().map(|m| m.begin_transaction());
        if let Some(guard) = _hvpatch_topology.as_mut() {
            if let Some(process) = kernel.hvpatch_process.as_ref() {
                guard.set_identity(process.pid(), state.this_tid.raw());
            }
        }
        record_exec_runtime_stage(
            kernel,
            carrick_observability::probes::HvpatchExecRuntimeStagePhase::TopologyLock,
            topology_lock_started,
            self.runtime_region_count,
            self.runtime_mapped_bytes,
        );
        let mut transaction = HvpatchImageReplacement {
            kernel,
            engine: &mut *self.engine,
            kernel_thread: &state.kernel_thread,
            execution_lease: &state.execution_lease,
            exec_predecessor_identity: self.exec_predecessor_identity,
            inventory_failure_injection: self.inventory_failure_injection,
            img: &self.img,
            backend_publication_gate: &mut self.backend_publication_gate,
        };
        let replaced = replace(&mut transaction, prepared_kernel_exec)?;
        let engine = &mut *self.engine;
        // `execve_into` has released every stage-2/frame lock. Topology
        // serialization must also be released before runtime takes its
        // frame-inventory authority lock.
        drop(_hvpatch_topology);
        drop(mutation);
        drop(admitted_mm_executor);
        if let Some(process) = kernel.hvpatch_process.as_ref() {
            let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
                carrick_observability::probes::HvpatchTopologyOperation::ExecReplace,
                process.pid(),
                state.this_tid.raw(),
            );
            let Some((retired_commit, fallback_replacement_commit)) = self
                .backend_publication_gate
                .take_after_replace(|| engine.take_exec_inventory())
            else {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    "HVPatch destructive exec produced no frame inventory commits",
                ));
            };
            if let Some(retired_commit) = retired_commit {
                carrick_hal::host_residency::with_host_residency(|table| {
                    table.retire_overlapping(old_mm_id.raw(), 0, u64::MAX);
                });
                super::signal::withdraw_guest_descriptor_work(old_mm_id.raw());
                if let Err(error) = process
                    .kernel_graph()
                    .frame_inventory()
                    .apply(old_mm_id, retired_commit)
                {
                    return Err(Self::exec_failed_past_no_return(
                        kernel,
                        engine,
                        &format!(
                            "apply HVPatch exec retirement frame inventory for old mm {old_mm_id:?}: {error}"
                        ),
                    ));
                }
            }
            let mut applied_by_authority = false;
            if let Err(error) =
                engine.apply_exec_inventory(replacement_mm_id.raw(), &mut |commit| {
                    applied_by_authority = true;
                    process
                        .kernel_graph()
                        .frame_inventory()
                        .apply_with_receipt(replacement_mm_id, commit)
                        .map(|(_, receipt)| receipt)
                        .map_err(|error| crate::trap::TrapError::Hypervisor(error.to_string()))
                })
            {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!(
                        "apply HVPatch exec replacement authority for replacement mm {replacement_mm_id:?}: {error}"
                    ),
                ));
            }
            if !applied_by_authority {
                let Some(replacement_commit) = fallback_replacement_commit else {
                    return Err(Self::exec_failed_past_no_return(
                        kernel,
                        engine,
                        "HVPatch fallback replacement frame inventory commit missing",
                    ));
                };
                if let Err(error) = process
                    .kernel_graph()
                    .frame_inventory()
                    .apply(replacement_mm_id, replacement_commit)
                {
                    return Err(Self::exec_failed_past_no_return(
                        kernel,
                        engine,
                        &format!(
                            "apply HVPatch exec replacement frame inventory for replacement mm {replacement_mm_id:?}: {error}"
                        ),
                    ));
                }
            }
            drop(registry);
        }
        Ok(replaced)
    }

    fn commit(
        &mut self,
        replaced: HvpatchReplacedExec,
        prepared_dispatch_mm_exec: &mut Option<carrick_kernel::dispatch::PreparedDispatchMmExec>,
    ) -> ExecStep<(carrick_kernel::kernel::KernelContext, HvpatchCommittedExec), VcpuLoopOutcome>
    {
        let kernel = self.kernel;
        let HvpatchReplacedExec {
            published_kernel_exec,
            replacement_asid_load,
            worker_executor,
        } = replaced;
        #[cfg(test)]
        self.state.fail_exec_terminal_context_for_test(
            ExecTerminalContextFailpoint::BeforeKernelCommit,
        )?;
        let committed = match (kernel.hvpatch_process.as_ref(), published_kernel_exec) {
            (Some(process), RuntimePublishedExec::Hvpatch(published)) => process
                .complete_exec(*published, prepared_dispatch_mm_exec.take())
                .map(|committed| (committed.context().retain_exact(), Some(committed))),
            (None, RuntimePublishedExec::Other(prepared)) => {
                let committed = kernel.dispatcher.commit_one_task_kernel_exec(*prepared);
                if committed.is_ok()
                    && let Some(prepared) = prepared_dispatch_mm_exec.take()
                {
                    prepared.commit();
                }
                committed
                    .map(|context| (context, None))
                    .map_err(crate::hvpatch::CompleteExecError::before_commit)
            }
            _ => {
                carrick_fatal!(
                    "hvpatch::exec_commit",
                    "published Kernel exec variant disagrees with configured HVPatch backend after destructive image replacement"
                );
            }
        };
        let (committed_context, committed_transition) = match committed {
            Ok(committed) => committed,
            Err(error) => {
                let (error, committed_context) = error.into_parts();
                if let Some(committed_context) = committed_context {
                    *self.kernel_context = committed_context;
                }
                // The engine now runs the replacement image. Returning a
                // guest-visible exec failure or resuming the old Kernel
                // graph would create split lifecycle authority.
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    self.engine,
                    &format!("commit Kernel exec after image replacement: {error}"),
                ));
            }
        };
        Ok((
            committed_context,
            HvpatchCommittedExec {
                committed_transition,
                replacement_asid_load,
                worker_executor,
            },
        ))
    }

    fn adopt_successor_context(
        &mut self,
        committed_context: &carrick_kernel::kernel::KernelContext,
    ) -> ExecStep<(), VcpuLoopOutcome> {
        // This is the terminal-context authority boundary: every remaining
        // edge is post-commit and must carry the Kernel successor, including
        // errors before runtime state and replacement publication catch up.
        *self.kernel_context = committed_context.retain_exact();
        #[cfg(test)]
        {
            self.state.committed_exec_context_for_test = Some(committed_context.retain_exact());
            self.state.fail_exec_terminal_context_for_test(
                ExecTerminalContextFailpoint::TaskLoadPublication,
            )?;
        }
        Ok(())
    }

    fn load_successor_mm(
        &mut self,
        committed_context: &carrick_kernel::kernel::KernelContext,
        committed: &mut HvpatchCommittedExec,
    ) -> ExecStep<HvpatchResidentMm, VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        let replacement_asid_load = committed.replacement_asid_load.take();
        let replacement_loaded = replacement_asid_load.is_some();
        if let Some(load) = replacement_asid_load
            && let Err(error) = load.mark_resident()
        {
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("commit replacement ASID residence after exec: {error}"),
            ));
        }
        if replacement_loaded {
            crate::HVPATCH_TASK_LOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let committed_owned_mm = committed_context.shared().mm();
        let committed_mm = committed_owned_mm.id();
        let committed_asid_generation = kernel.hvpatch_process.as_ref().map_or(
            committed_mm.raw(),
            crate::hvpatch::ProcessContext::asid_generation,
        );
        super::signal::admit_bound_mm(
            engine,
            &super::signal::BoundMm {
                mm: committed_owned_mm,
                asid_generation: committed_asid_generation,
            },
        );
        Ok(HvpatchResidentMm {
            committed_mm,
            committed_asid_generation,
        })
    }

    fn entry_state(
        &mut self,
        committed_context: &carrick_kernel::kernel::KernelContext,
        resident: HvpatchResidentMm,
    ) -> ExecStep<carrick_kernel::kernel::objects::MigratableTaskState, VcpuLoopOutcome> {
        #[cfg(test)]
        self.state.fail_exec_terminal_context_for_test(
            ExecTerminalContextFailpoint::SnapshotPublication,
        )?;
        let replacement_cpu = match self.engine.snapshot_guest_state_for_publication() {
            Ok(state) => state,
            Err(error) => {
                committed_context.thread().fail_uninitialized_snapshot(
                    carrick_kernel::kernel::objects::ExecutionFailure::SnapshotSaveFailed,
                );
                return Err(Self::exec_failed_past_no_return(
                    self.kernel,
                    self.engine,
                    &format!("capture replacement execution state after exec: {error}"),
                ));
            }
        };
        Ok(carrick_kernel::kernel::objects::MigratableTaskState {
            cpu: replacement_cpu,
            mm: resident.committed_mm,
            asid_generation: resident.committed_asid_generation,
        })
    }

    fn bind_successor_memory(
        &mut self,
        committed_context: &carrick_kernel::kernel::KernelContext,
    ) -> ExecStep<(), VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        let committed_mm = committed_context.shared().mm().id();
        // `exec` publishes a new Mm generation while keeping this host
        // engine/vCPU.  Frame-COW callbacks must therefore move from
        // the retired mm to the committed replacement before any
        // identity-page or guest write can fault.  Keeping the old
        // authority makes a structurally valid COW MappingId belong to
        // the retired mm and fail closed at replacement-mm teardown.
        if let Some(process) = kernel.hvpatch_process.as_ref() {
            #[cfg(test)]
            self.state.fail_exec_terminal_context_for_test(
                ExecTerminalContextFailpoint::FrameCowBinding,
            )?;
            let owner_inventory = engine.frame_cow_owner_inventory().ok_or_else(|| {
                RuntimeError::Configuration(
                    "committed HVPatch exec has no carrier host-owner inventory".to_owned(),
                )
            })?;
            let binding = process.mm_binding().ok_or_else(|| {
                RuntimeError::Configuration(
                    "committed HVPatch exec has no replacement mm binding".to_owned(),
                )
            })?;
            let authority: std::sync::Arc<dyn carrick_hal::FrameCowAuthority> =
                std::sync::Arc::new(super::KernelFrameCowAuthority {
                    runtime: std::sync::Arc::downgrade(kernel),
                    deferred_anonymous: kernel.dispatcher.deferred_anonymous_state(committed_mm),
                    kernel: std::sync::Arc::clone(committed_context.kernel()),
                    mm: committed_mm,
                    owner_inventory,
                    tid: self.state.this_tid,
                    identity: carrick_hal::FrameCowIdentity {
                        linux_pid: process.pid(),
                        linux_tid: self.state.this_tid.raw(),
                        mm: committed_mm.raw(),
                        asid: binding.asid.raw(),
                    },
                    pt_quiesce: kernel.dispatcher.pt_quiesce(),
                });
            engine.bind_frame_cow(
                authority,
                carrick_hal::FrameCowIdentity {
                    linux_pid: process.pid(),
                    linux_tid: self.state.this_tid.raw(),
                    mm: committed_mm.raw(),
                    asid: binding.asid.raw(),
                },
            );
            if !kernel
                .dispatcher
                .bind_deferred_anonymous_state(engine, committed_mm)
            {
                return Err(RuntimeError::Configuration(
                    "exec anonymous authority MM mismatch".to_owned(),
                )
                .into());
            }
            // The exec rebuild starts a fresh stage-1 manager for the
            // replacement mm; its extension arenas must be leased against the
            // REPLACEMENT lease (the old source belongs to the retired mm and
            // would return live slots at that mm's teardown). Without this the
            // exec'd process could never grow past one arena — pagetablegrow
            // through `/bin/sh -c` died at 87 mappings, and CPython's
            // recursion-limit compile hit `OutOfTables (arenas=1)`.
            let arena_source = process
                .mm_resources()
                .table_arena_source(committed_context.task().key())
                .map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "committed HVPatch exec has no replacement table arena lease: {error}"
                    ))
                })?;
            tracing::debug!(target: "carrick::stage1_arena", "install committed-task arena source at exec commit");
            engine
                .install_stage1_table_arena_source(arena_source)
                .map_err(|error| {
                    RuntimeError::Configuration(format!(
                        "install replacement HVPatch table arena source: {error}"
                    ))
                })?;
            #[cfg(test)]
            self.state.fail_exec_terminal_context_for_test(
                ExecTerminalContextFailpoint::InventoryActivation,
            )?;
            if let Err(error) = engine.activate_exec_inventory() {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!("activate HVPatch exec authority: {error}"),
                ));
            }
        }
        Ok(())
    }

    fn rebind_identity(&mut self, committed_context: &carrick_kernel::kernel::KernelContext) {
        self.state.linux_tid = committed_context.thread().key().tid;
        // Crash-register authority follows the replacement Kernel
        // Thread generation. Keeping the pre-exec Arc would publish a
        // later capture into a retired object, while the committed
        // task census correctly waits on the replacement object.
        self.state.kernel_thread = Some(std::sync::Arc::clone(committed_context.thread()));
        // The common run-loop signal boundary must consume the exact
        // replacement generation, never the pre-exec context retained
        // at syscall entry. A failed exec leaves that entry context in
        // place; only a committed image replacement publishes here.
        self.state.service_kernel_context = Some(committed_context.retain_exact());
    }

    fn verify_image(&mut self) -> ExecStep<(), VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        if kernel.hvpatch_process.is_some()
            && ::std::env::var_os("CARRICK_HVPATCH_VERIFY_EXEC_CODE").is_some()
        {
            if let Err(error) = verify_published_exec_image(engine, &self.img, &self.path) {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!("verify published HVPatch exec image: {error}"),
                ));
            }
        }
        Ok(())
    }

    fn stamp_port(
        &mut self,
        committed_context: &carrick_kernel::kernel::KernelContext,
    ) -> ExecStep<(), VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        // execve_into rebuilt a fresh vCPU: re-stamp the identity page
        // (zeroed) and TPIDR_EL1 (reset) for the same thread/tid.
        let identity_base = if self.inventory_failure_injection
            == Some(HvpatchExecInventoryFailureInjection::IdentityPage)
        {
            u64::MAX - 0x100
        } else {
            crate::memory::LINUX_IDENTITY_PAGE_BASE
        };
        #[cfg(test)]
        self.state.fail_exec_terminal_context_for_test(
            ExecTerminalContextFailpoint::IdentityPublication,
        )?;
        if let Err(error) = carrick_kernel::kernel::identity_page::stamp_identity_page_at(
            engine,
            &kernel.dispatcher,
            committed_context,
            identity_base,
        ) {
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("stamp HVPatch exec identity page: {error}"),
            ));
        }
        // The new image's vvar was published with the host calibration only;
        // fold in the guest CLOCK_REALTIME delta before the image runs its
        // first instruction, so a vDSO read before any syscall already agrees
        // with the syscall path (`sync_vvar_realtime_offset`; probe
        // clocksettimevdso, `date -s` followed by an exec'd `date`).
        #[cfg(test)]
        self.state
            .fail_exec_terminal_context_for_test(ExecTerminalContextFailpoint::VvarPublication)?;
        if let Err(error) = kernel
            .dispatcher
            .sync_vvar_realtime_offset(committed_context.task().container().clock(), engine)
        {
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("stamp HVPatch exec vvar realtime word: {error}"),
            ));
        }
        if let Err(error) = super::stamp_ns_visible_guest_tid(engine, committed_context) {
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("publish HVPatch guest thread identity: {error}"),
            ));
        }
        self.state.fatal_image_generation = kernel
            .fatal_signal
            .rebind_after_exec(self.state.fatal_image_generation)
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "kernel::fatal_signal_authority",
                    "fatal-signal image generation could not rebind to committed exec successor: fatal_image_generation={:?}",
                    self.state.fatal_image_generation
                );
            });
        Ok(())
    }

    fn publish_replacement(
        &mut self,
        committed_context: &carrick_kernel::kernel::KernelContext,
        committed: HvpatchCommittedExec,
        replacement_state: carrick_kernel::kernel::objects::MigratableTaskState,
    ) -> ExecStep<(), VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        if let Some(process) = kernel.hvpatch_process.as_ref() {
            process.trace_lifecycle(
                carrick_observability::probes::HvpatchGuestLifecyclePhase::Exec,
                self.state.this_tid,
                0,
            );
        }
        // vfork: the execve SUCCEEDED and we now have our own private VM.
        // Release the suspended parent by writing one byte to the
        // inherited pipe, then close it. A FAILED execve returns above via
        // a failure branch WITHOUT releasing — the child then `_exit`s
        // and the parent's `read()` gets EOF instead.
        if let Some(fd) = self.state.vfork_release_fd.take() {
            let _ = unsafe { ::libc::write(fd, [0u8; 1].as_ptr().cast(), 1) };
            unsafe { libc::close(fd) };
        }
        if let Err(error) = publish_execution_authority_after_exec(
            committed_context.thread(),
            committed.worker_executor,
            replacement_state.clone(),
            &self.state.execution_lease,
        ) {
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("publish replacement execution lease after exec: {error}"),
            ));
        }
        if kernel.hvpatch_process.is_some() {
            let bind_births = bind_thread_births_after_exec(
                kernel,
                self.state,
                committed_context,
                engine,
                replacement_state,
            );
            if let Err(error) = bind_births {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!("bind executable thread births after exec: {error}"),
                ));
            }
        }
        if let Some(committed) = committed.committed_transition {
            let (transition, replacement_mm, retired_mm) = committed.into_parts();
            let pending = super::executor::PendingExecReplacement::stage1(
                transition,
                replacement_mm,
                retired_mm,
            );
            let state = &mut *self.state;
            if state.pending_exec_replacement.replace(pending).is_some() {
                carrick_fatal!(
                    "hvpatch::exec_replacement",
                    "duplicate pending exec replacement would overwrite Kernel transition and MM retirement authority"
                );
            }
        }
        Ok(())
    }
}

fn bind_thread_births_after_exec<E: ThreadedEngine + 'static>(
    kernel: &Kernel,
    state: &ThreadRuntimeState<E>,
    context: &carrick_kernel::kernel::KernelContext,
    engine: &E,
    cpu: carrick_kernel::kernel::objects::MigratableTaskState,
) -> Result<(), TrapError>
where
    E::SiblingSpec: 'static,
{
    if let Some(rebind) = state.rebind_thread_births {
        return rebind(kernel, state, context, engine, cpu);
    }
    #[cfg(test)]
    if std::any::TypeId::of::<E>() == std::any::TypeId::of::<super::tests::CrashCaptureTestEngine>()
    {
        return super::thread_adoption::bind_test_thread_births(kernel, state, context, cpu);
    }
    super::thread_adoption::bind_no_backend_thread_births(kernel, state, context, cpu)
}

impl<E: ThreadedEngine + 'static> ImageReplacement<HvpatchExecVenue<'_, E>>
    for HvpatchImageReplacement<'_, E>
where
    E::SiblingSpec: 'static,
{
    fn arm_no_return(
        &mut self,
        prepared_kernel_exec: RuntimePreparedExec,
        prepared_dispatch_mm_exec: Option<&carrick_kernel::dispatch::PreparedDispatchMmExec>,
    ) -> ExecStep<HvpatchArmedExec, VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        let retiring_thread = self.kernel_thread.as_ref().cloned().ok_or_else(|| {
            RuntimeError::Configuration(
                "committed exec lost predecessor Kernel thread authority".to_owned(),
            )
        })?;
        let worker_executor = self
            .execution_lease
            .lock()
            .as_ref()
            .map(carrick_kernel::kernel::objects::ThreadExecutionLease::executor)
            .ok_or_else(|| {
                RuntimeError::Configuration(
                    "exec replacement lost worker-authenticated execution lease".to_owned(),
                )
            })?;
        let replacement_asid_load = match prepared_kernel_exec.prepare_hvpatch_address_space(engine)
        {
            Ok(load) => load,
            Err(error) => {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!("bind fresh HVPatch exec MM/ASID lease: {error}"),
                ));
            }
        };
        let armed_kernel_exec = match (kernel.hvpatch_process.as_ref(), prepared_kernel_exec) {
            (Some(process), RuntimePreparedExec::Hvpatch(prepared)) => {
                let replacement_vma_source = prepared_dispatch_mm_exec.map_or_else(
                    || kernel.dispatcher.vma_snapshot_source(),
                    carrick_kernel::dispatch::PreparedDispatchMmExec::vma_snapshot_source,
                );
                match process.arm_exec_no_return(*prepared, replacement_vma_source) {
                    Ok(armed) => RuntimeArmedExec::Hvpatch(armed),
                    Err(error) => {
                        return Err(RuntimeError::Configuration(format!(
                            "reject exec before no-return arm: {error}"
                        ))
                        .into());
                    }
                }
            }
            (None, RuntimePreparedExec::Other(prepared)) => RuntimeArmedExec::Other(*prepared),
            _ => {
                carrick_fatal!(
                    "hvpatch::exec_backend",
                    "prepared Kernel exec variant disagrees with configured HVPatch backend before destructive image replacement"
                );
            }
        };
        if let Err(error) =
            retire_execution_authority_for_exec(&retiring_thread, self.execution_lease)
        {
            drop(replacement_asid_load);
            drop(armed_kernel_exec);
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("retire predecessor after exec no-return arm: {error}"),
            ));
        }
        if let Some(identity) = self.exec_predecessor_identity
            && let Err(error) = engine.bind_exec_predecessor_identity(identity)
        {
            drop(replacement_asid_load);
            drop(armed_kernel_exec);
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("bind exact HVPatch exec predecessor identity: {error}"),
            ));
        }
        Ok(HvpatchArmedExec {
            armed_kernel_exec,
            replacement_asid_load,
            worker_executor,
        })
    }

    #[expect(
        clippy::needless_borrow,
        reason = "`no_return_arming_precedes_destructive_work_and_mm_publication_follows_it` \
                  locates the destructive replacement by its `engine.execve_into(&img)` text"
    )]
    fn install_image(
        &mut self,
        armed: HvpatchArmedExec,
    ) -> ExecStep<HvpatchArmedExec, VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        let img = self.img;
        let HvpatchArmedExec {
            armed_kernel_exec,
            replacement_asid_load,
            worker_executor,
        } = armed;
        if self.inventory_failure_injection
            == Some(HvpatchExecInventoryFailureInjection::ImageReplace)
        {
            drop(replacement_asid_load);
            drop(armed_kernel_exec);
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                "injected HVPatch exec failure before image replacement",
            ));
        }
        if let Err(error) = engine.execve_into(&img) {
            drop(replacement_asid_load);
            drop(armed_kernel_exec);
            return Err(Self::exec_failed_past_no_return(
                kernel,
                engine,
                &format!("replace guest image: {error}"),
            ));
        }
        self.backend_publication_gate.record_engine_replaced();
        Ok(HvpatchArmedExec {
            armed_kernel_exec,
            replacement_asid_load,
            worker_executor,
        })
    }

    fn publish_mm(
        &mut self,
        installed: HvpatchArmedExec,
    ) -> ExecStep<HvpatchReplacedExec, VcpuLoopOutcome> {
        let kernel = self.kernel;
        let engine = &mut *self.engine;
        let HvpatchArmedExec {
            armed_kernel_exec,
            replacement_asid_load,
            worker_executor,
        } = installed;
        let published_kernel_exec = match (kernel.hvpatch_process.as_ref(), armed_kernel_exec) {
            (Some(process), RuntimeArmedExec::Hvpatch(armed)) => {
                match process.publish_exec_mm(armed) {
                    Ok(published) => RuntimePublishedExec::Hvpatch(Box::new(published)),
                    Err(error) => {
                        return Err(Self::exec_failed_past_no_return(
                            kernel,
                            engine,
                            &format!("publish replacement MM after image replacement: {error}"),
                        ));
                    }
                }
            }
            (None, RuntimeArmedExec::Other(prepared)) => {
                RuntimePublishedExec::Other(Box::new(prepared))
            }
            _ => {
                carrick_fatal!(
                    "hvpatch::exec_backend",
                    "armed Kernel exec variant disagrees with configured HVPatch backend after destructive image replacement"
                );
            }
        };
        if let (Some(process), RuntimePublishedExec::Hvpatch(published)) =
            (kernel.hvpatch_process.as_ref(), &published_kernel_exec)
        {
            let source = process.table_arena_source_for_lease(published.replacement_lease());
            tracing::debug!(target: "carrick::stage1_arena", "install replacement-lease arena source after execve_into");
            if let Err(error) = engine.install_stage1_table_arena_source(source) {
                return Err(Self::exec_failed_past_no_return(
                    kernel,
                    engine,
                    &format!("install replacement HVPatch table arena source: {error}"),
                ));
            }
        }
        Ok(HvpatchReplacedExec {
            published_kernel_exec,
            replacement_asid_load,
            worker_executor,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use super as exec;
    use super::super::tests::*;
    use super::super::*;
    use super::*;
    use crate::thread::{FutexTable, ThreadId, ThreadRegistry};
    use crate::vcpu_loop::executor::TaskBindingResolver;
    use carrick_el1_abi::Lifecycle;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use std::time::Instant;

    struct CompletionOrderObserver {
        events: Arc<Mutex<Vec<&'static str>>>,
        returns: Arc<Mutex<Vec<i64>>>,
    }

    impl carrick_kernel::observe::SyscallObserver for CompletionOrderObserver {
        fn on_syscall_return(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::SyscallInfo<'_>,
            outcome: &carrick_kernel::observe::SyscallOutcome,
        ) {
            self.events.lock().push("observer");
            self.returns.lock().push(outcome.value);
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct CountingEntryObserver {
        entries: Arc<std::sync::atomic::AtomicUsize>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl carrick_kernel::observe::SyscallObserver for CountingEntryObserver {
        fn on_syscall(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::SyscallInfo<'_>,
        ) -> carrick_kernel::observe::SyscallAction {
            self.entries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.events.lock().push("entry");
            carrick_kernel::observe::SyscallAction::Allow
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct CountingPreflightInterceptor {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl carrick_kernel::observe::SyscallInterceptor for CountingPreflightInterceptor {
        fn intercept(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::InterceptedSyscall<'_>,
        ) -> carrick_kernel::observe::InterceptAction {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.events.lock().push("interceptor");
            carrick_kernel::observe::InterceptAction::Continue
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct ObservedCompletionIdentity {
        pid: i32,
        tid: i32,
        task: carrick_kernel::kernel::TaskKey,
        container: carrick_kernel::kernel::container::ContainerId,
        value: i64,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct CompletionIdentityObserver(Arc<Mutex<Vec<ObservedCompletionIdentity>>>);

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl carrick_kernel::observe::SyscallObserver for CompletionIdentityObserver {
        fn on_syscall_return(
            &self,
            process: &carrick_kernel::observe::ProcessInfo<'_>,
            _call: &carrick_kernel::observe::SyscallInfo<'_>,
            outcome: &carrick_kernel::observe::SyscallOutcome,
        ) {
            self.0.lock().push(ObservedCompletionIdentity {
                pid: process.pid(),
                tid: process.tid(),
                task: process.task_key(),
                container: process.container_id(),
                value: outcome.value,
            });
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct ExecPreparationCounter(Arc<std::sync::atomic::AtomicUsize>);

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl carrick_kernel::observe::SyscallObserver for ExecPreparationCounter {
        fn on_exec(
            &self,
            _process: &carrick_kernel::observe::ProcessInfo<'_>,
            _exe: &[u8],
            _argv: &[&[u8]],
        ) -> carrick_kernel::observe::SyscallAction {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            carrick_kernel::observe::SyscallAction::Allow
        }
    }

    fn typed_completion_fixture(
        pid: i32,
        dispatcher: SyscallDispatcher,
    ) -> (
        Arc<KernelState>,
        carrick_kernel::kernel::KernelContext,
        ThreadRuntimeState<CrashCaptureTestEngine>,
    ) {
        let (process, root) = crate::hvpatch::process_context_for_tests(pid);
        dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
        let kernel = Arc::new(KernelState::new(
            dispatcher,
            Arc::new(EndpointTestSignalPump),
            Arc::new(EndpointTestSignalArrival),
            Some(process.clone()),
            None,
        ));
        let this_tid = ThreadId::synthetic_for_tests(pid);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        (kernel, root, state)
    }

    /// Diagnostic only: production service/completion, without executor polling,
    /// signal-boundary processing or a hardware transition. Run in release mode.
    #[test]
    #[ignore = "explicit release-mode syscall cost diagnostic"]
    fn invalid_inotify_service_completion_cost() {
        let (kernel, context, mut state) =
            typed_completion_fixture(72_499, SyscallDispatcher::new());
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(context.thread())),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("MM executor admission"),
        );
        let iterations = 65_536_usize;
        let mut engine = CrashCaptureTestEngine::default();
        // Exclude growth of the test-only completion log from measured samples.
        engine.completed_syscalls.reserve_exact(2 * iterations);
        engine.guest_memory.insert(0x20_000, b"/data\0".to_vec());
        for sample in 0..22 {
            // Alternate order to control drift within this process.
            for with_signals in if sample % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            } {
                engine.completed_syscalls.clear();
                let start = Instant::now();
                for _ in 0..iterations {
                    for (number, args) in [
                        (
                            carrick_abi::syscall::nr::INOTIFY_ADD_WATCH.raw(),
                            [u64::MAX, 0x20_000, 2, 0, 0, 0],
                        ),
                        (
                            carrick_abi::syscall::nr::INOTIFY_RM_WATCH.raw(),
                            [u64::MAX, 0, 0, 0, 0, 0],
                        ),
                    ] {
                        let frame = carrick_hal::RawSyscall {
                            current_guest_sp: Some(0x80_000),
                            number: carrick_abi::CanonicalNr(number),
                            args,
                            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                            native_number: carrick_abi::NativeNr(number),
                        };
                        let result = state
                            .service_threaded_syscall(&kernel, &mut engine, frame, None)
                            .expect("production service");
                        let DispatchOutcome::Errno { errno } = result else {
                            panic!("expected invalid descriptor errno, got {result:?}")
                        };
                        assert_eq!(errno.guest_retval(), -9);
                        std::hint::black_box(
                            state
                                .complete_errno(&mut engine, &kernel, errno)
                                .expect("production completion"),
                        );
                        if with_signals {
                            let context = state
                                .service_kernel_context
                                .as_ref()
                                .expect("service context")
                                .retain_exact();
                            assert!(
                                service_signals_threaded(
                                    &kernel,
                                    &context,
                                    &mut engine,
                                    state.this_tid,
                                    state.fatal_image_generation,
                                    Some(-9),
                                    None,
                                    state.continuation_restart.take(),
                                    state.reserved_signal.take(),
                                    0,
                                )
                                .expect("production signal return boundary")
                                .is_none()
                            );
                        }
                    }
                }
                let ns = start.elapsed().as_nanos() as f64 / iterations as f64;
                assert_eq!(engine.completed_syscalls.len(), 2 * iterations);
                assert!(engine.completed_syscalls.iter().all(|value| *value == -9));
                assert!(state.syscall_completion.is_idle());
                if sample > 0 {
                    println!(
                        "service_completion signals={with_signals} sample={} ns_per_pair={ns}",
                        sample - 1
                    );
                }
            }
        }
        let summary = kernel.reporter.snapshot().summary;
        assert_eq!(
            summary.syscall_invocations,
            (22 * 2 * 2 * iterations) as u64
        );
        assert_eq!(summary.syscall_returns_errno, summary.syscall_invocations);
        assert_eq!(summary.syscall_returns_ok, 0);
    }

    /// Production resident poll with exact invalidation binding, but no HVF.
    #[test]
    #[ignore = "explicit release-mode syscall cost diagnostic"]
    fn invalid_inotify_resident_poll_cost() {
        measure_invalid_inotify_poll(false, false);
    }

    #[test]
    #[ignore = "explicit release-mode syscall cost diagnostic"]
    fn invalid_inotify_quantum_wrapper_cost() {
        measure_invalid_inotify_poll(true, false);
    }

    #[test]
    #[ignore = "explicit release-mode syscall cost diagnostic"]
    fn invalid_inotify_worker_operations_cost() {
        measure_invalid_inotify_poll(true, true);
    }

    fn measure_invalid_inotify_poll(wrapped: bool, worker_ops: bool) {
        let pid = 72_498;
        let dispatcher = SyscallDispatcher::new();
        let (runtime, scheduler, kernel, root, process, generation) = {
            let (process, root) = crate::hvpatch::process_context_for_tests(pid);
            dispatcher.bind_hvpatch_process(Arc::new(process.clone()));
            let kernel = Arc::new(KernelState::new(
                dispatcher,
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
            let stage1_mm = process.stage1_mm_lease().unwrap();
            let mut root_state = executor::tests::task_state(&root, 500);
            root_state.asid_generation = process.asid_generation();
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(cpu) = &mut root_state.cpu else {
                unreachable!()
            };
            Arc::make_mut(cpu).asid_generation = process.asid_generation();
            Arc::make_mut(cpu).ttbr0 = stage1_mm.binding().ttbr0.raw();
            Arc::make_mut(cpu).ttbr1 = stage1_mm.binding().ttbr0.raw();
            let root_generation = root
                .thread()
                .publish_initial_task_state(root_state.clone())
                .unwrap();
            let root_binding = executor::tests::hvpatch_test_binding(&root, &root_state, 600);
            let root_binding = Arc::new(
                continuation::HvpatchTaskBinding::new_with_stage1_mm(
                    root_binding.identity(),
                    Arc::clone(root_binding.quantum()),
                    Box::new(()),
                    stage1_mm,
                )
                .unwrap(),
            );
            root_binding.validate_state(&root_state).unwrap();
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
        };
        let authority = runtime
            .persistent_bindings()
            .take_submission_authority(root.thread().key(), generation)
            .unwrap();
        let binding = runtime
            .persistent_bindings()
            .resolve(root.thread().key(), generation)
            .unwrap();
        let registration = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .unwrap();
        let mut running = scheduler.take(&registration).unwrap();
        let this_tid = ThreadId::synthetic_for_tests(pid);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());

        state.max_traps = usize::MAX;
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(root.thread())),
                    Arc::clone(&state.kicker),
                    this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .unwrap(),
        );
        let job = suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let mut direct = Some(job);
        let quantum = wrapped.then(|| {
            continuation::HvpatchTaskQuantum::new(
                Box::new(HvpatchLoopJob::production(
                    direct.take().unwrap(),
                    crate::vcpu_loop::binding::InjectedExecutionLeaseSlot::new(),
                )),
                continuation::LogicalJobCompletion::pending(),
            )
        });
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        // Publish the same executor/ASID observation metadata as task load.
        // No hardware is dirtied by this scripted engine.
        binding.begin_asid_load().unwrap().mark_resident().unwrap();
        let observer = binding.cow_invalidation_observer();
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl {
            need_resched: &need_resched,
            submission: &mut submission,
            binding: Some(&binding),
            cow_invalidation_observer: Some(&observer),
        };
        assert!(control.cow_invalidation_binding().is_some());
        let receipts = executor::pool::ReceiptLog::default();
        let iterations = 65_536;
        let mut engine = CrashCaptureTestEngine::default();
        engine.completed_syscalls.reserve_exact(iterations * 2);
        engine.guest_memory.insert(0x20_000, b"/data\0".to_vec());
        for sample in 0..22 {
            engine.completed_syscalls.clear();
            let start = Instant::now();
            for _ in 0..iterations {
                for (number, args) in [
                    (
                        carrick_abi::syscall::nr::INOTIFY_ADD_WATCH.raw(),
                        [u64::MAX, 0x20_000, 2, 0, 0, 0],
                    ),
                    (
                        carrick_abi::syscall::nr::INOTIFY_RM_WATCH.raw(),
                        [u64::MAX, 0, 0, 0, 0, 0],
                    ),
                ] {
                    engine.next_syscall = Some(carrick_hal::RawSyscall {
                        current_guest_sp: Some(0x80_000),
                        number: carrick_abi::CanonicalNr(number),
                        args,
                        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                        native_number: carrick_abi::NativeNr(number),
                    });
                    assert!(matches!(
                        match &quantum {
                            Some(quantum) =>
                                quantum.poll_quantum_with_engine(&mut engine, &mut control),
                            None => direct
                                .as_mut()
                                .unwrap()
                                .poll_with_engine(&mut engine, &mut control)
                                .unwrap(),
                        },
                        executor::ExecutorExit::Syscall
                    ));
                    assert!(
                        engine.next_syscall.is_none(),
                        "poll must consume the request"
                    );
                    if worker_ops {
                        let executor::TakenExecutionAuthority::Live(lease) =
                            control.submission.take_execution_authority().unwrap()
                        else {
                            panic!("ordinary syscall consumed predecessor");
                        };
                        assert!(control.submission.exec_replacement.is_none());
                        running.restore_lease(lease).unwrap();
                        running.thread().charge_user_ns(0);
                        running.thread().charge_system_ns(0);
                        scheduler.note_syscall_boundary(&running);
                        receipts.record(
                            registration.id(),
                            executor::ExecutorPoolEvent::OrdinarySyscall {
                                thread: running.thread_key(),
                                generation: running.generation(),
                            },
                        );
                        assert!(!scheduler.should_preempt(&running));
                        control.submission.authority =
                            executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease()));
                    }
                }
            }
            let ns = start.elapsed().as_nanos() as f64 / iterations as f64;
            assert_eq!(engine.completed_syscalls.len(), iterations * 2);
            assert!(engine.completed_syscalls.iter().all(|v| *v == -9));
            if let Some(job) = &direct {
                assert!(job.state.syscall_completion.is_idle());
            }
            if sample > 0 {
                println!(
                    "resident_poll wrapped={wrapped} worker_ops={worker_ops} sample={} ns_per_pair={ns}",
                    sample - 1
                );
            }
        }
        let summary = kernel.reporter.snapshot().summary;
        assert_eq!(summary.syscall_invocations, (22 * 2 * iterations) as u64);
        assert_eq!(summary.syscall_returns_errno, summary.syscall_invocations);
        assert_eq!(summary.syscall_returns_ok, 0);
        if let Some(job) = &direct {
            assert_eq!(job.traps, 22 * 2 * iterations);
        }
    }

    fn install_typed_guest_completion(
        kernel: &Kernel,
        context: &carrick_kernel::kernel::KernelContext,
        state: &mut ThreadRuntimeState<CrashCaptureTestEngine>,
    ) -> PreparedSyscall {
        let prepared = kernel
            .dispatcher
            .prepare_syscall(
                context,
                SyscallRequest::new(92, crate::compat::SyscallArgs::from([0; 6])),
                &kernel.reporter,
            )
            .unwrap();
        let PreparedDispatch::Invoke(syscall) = prepared else {
            panic!("personality completion fixture must reach its handler")
        };
        state.syscall_completion = SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
            syscall,
            context.retain_exact(),
            kernel.dispatcher.observers().cloned(),
        ));
        syscall
    }

    #[test]
    fn guest_syscall_completion_owner_retains_token_inline() {
        assert!(
            std::mem::size_of::<SyscallCompletionOwnership>()
                >= std::mem::size_of::<SyscallCompletionToken>(),
            "the per-trap completion owner must retain its token inline rather than heap-allocate it"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn interception_completion_dynamic_fork_and_clone_children_publish_once_at_bootstrap() {
        for (case, process_child) in [("fork", true), ("clone", false)] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let returns = Arc::new(Mutex::new(Vec::new()));
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.install_observer(Arc::new(CompletionOrderObserver {
                events: Arc::clone(&events),
                returns: Arc::clone(&returns),
            }));
            let pid = if process_child { 72_420 } else { 72_421 };
            let (kernel, context, mut state) = typed_completion_fixture(pid, dispatcher);
            install_typed_guest_completion(&kernel, &context, &mut state);
            let mut engine = CrashCaptureTestEngine::default();

            if process_child {
                bootstrap_hvpatch_process_child(
                    &kernel,
                    &mut state,
                    &mut engine,
                    ProcessChildBootstrap::GuestFork {
                        shares_mm: true,
                        child_settid: None,
                    },
                )
                .unwrap();
            } else {
                state
                    .complete_precompleted_child(&kernel.reporter, 0)
                    .unwrap();
            }

            assert!(state.syscall_completion.is_idle(), "{case}");
            assert!(engine.completed_syscalls.is_empty(), "{case}");
            assert_eq!(*returns.lock(), vec![0], "{case}");
            assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
            assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 1);
            assert!(
                state
                    .complete_precompleted_child(&kernel.reporter, 0)
                    .is_err(),
                "{case} child bootstrap must consume exactly once"
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn interception_completion_dynamic_fork_child_job_preserves_exact_observer_identity_once() {
        let observed = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(CompletionIdentityObserver(Arc::clone(&observed))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (runtime, scheduler, kernel, root, process, root_generation) =
            test_carrier_graph_with_dispatcher!(72_425, dispatcher);
        let root_authority = runtime
            .persistent_bindings()
            .take_submission_authority(root.thread().key(), root_generation)
            .expect("root submission authority");
        let root_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("root executor");
        let mut root_running = scheduler.take(&root_executor).expect("take queued root");

        let this_tid = ThreadId::synthetic_for_tests(72_425);
        let registry = Arc::new(ThreadRegistry::new(this_tid));
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            registry,
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&kicker),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state
            .execution_lease
            .lock()
            .set_lease(root_running.take_lease());
        let mm_executor = kernel
            .dispatcher
            .enter_mm_executor_for_thread(
                Some(Arc::clone(root.thread())),
                kicker,
                this_tid,
                crate::vcpu_loop::test_execution_slot(),
            )
            .expect("parent MM executor participation");
        state.guest_execution = Some(mm_executor);
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(220),
            args: [
                carrick_abi::LinuxCloneFlags::CHILD_SETTID.bits() | 17,
                0,
                0,
                0,
                0x6000000fd0,
                0,
            ],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(220),
        };
        let mut parent_engine = CrashCaptureTestEngine {
            completion_events: Some(Arc::clone(&events)),
            ..Default::default()
        };
        let outcome = state
            .service_threaded_syscall(&kernel, &mut parent_engine, frame, None)
            .expect("production parent fork dispatch");
        let DispatchOutcome::Fork {
            flags,
            pidfd_out,
            clone_parent,
            parent_tid_addr,
            child_tid_addr,
            exit_signal,
            child_stack,
            vfork,
        } = outcome
        else {
            panic!("clone syscall must route to process fork")
        };
        assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);

        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut parent_submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&root_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut parent_control =
            executor::HvpatchQuantumControl::for_test(&need_resched, &mut parent_submission);
        let mut memory = Memory::default();
        carrick_guest_mem::GuestMemory::write_bytes(
            &mut memory,
            0x6000000fd0,
            &72_425_i32.to_le_bytes(),
        )
        .unwrap();
        let prepared = state
            .prepare_in_process_fork(
                &kernel,
                &root,
                &mut memory,
                &mut parent_control,
                &mut FakeBackendOps::default(),
                quiesce::ProcessForkAttempt {
                    request: quiesce::ForkRequest {
                        flags,
                        pidfd_out,
                        clone_parent,
                        parent_tid_addr,
                        child_tid_addr,
                        exit_signal,
                        child_stack,
                        vfork,
                    },
                    coordinator: None,
                    external_exec: None,
                },
            )
            .expect("actual guest fork publication");
        let child_pid = match &prepared {
            quiesce::PreparedInProcessFork::Complete(Some(child_pid)) => *child_pid,
            _ => panic!("guest fork must publish one child"),
        };
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        assert!(matches!(
            job.complete_persistent_process_fork(
                &mut parent_engine,
                &mut parent_control,
                Some(frame),
                None,
                prepared,
            )
            .expect("production parent fork completion"),
            executor::ExecutorExit::Syscall
        ));
        assert_eq!(parent_engine.completed_syscalls, vec![child_pid]);
        assert_eq!(*events.lock(), vec!["engine", "observer"]);
        assert_eq!(*returns.lock(), vec![child_pid]);
        assert!(job.state.syscall_completion.is_idle());

        let child_id =
            carrick_personality_linux::identity::task_id_from_linux_pid(child_pid as i32)
                .expect("child task id");
        let child_context = root
            .kernel()
            .context(
                child_id,
                carrick_kernel::kernel::LinuxTid::for_task_leader(child_id),
            )
            .expect("published child context");
        let child_generation = child_context
            .thread()
            .execution_state()
            .generation()
            .expect("child execution generation");
        let child_binding = runtime
            .persistent_bindings()
            .resolve(child_context.thread().key(), child_generation)
            .expect("active child binding");
        let child_authority = runtime
            .persistent_bindings()
            .take_submission_authority(child_context.thread().key(), child_generation)
            .expect("child submission authority");
        let child_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("child executor");
        let mut child_running = scheduler.take(&child_executor).expect("take queued child");
        assert_eq!(child_running.thread_key(), child_context.thread().key());

        let mut child_engine = CrashCaptureTestEngine::default();
        let mut child_submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&child_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                child_running.take_lease(),
            )),
            exec_replacement: None,
        };
        let (first, second) = {
            let mut child_control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut child_submission);
            let first = child_binding
                .quantum()
                .poll_quantum_with_engine(&mut child_engine, &mut child_control);
            let second = child_binding
                .quantum()
                .poll_quantum_with_engine(&mut child_engine, &mut child_control);
            (first, second)
        };
        assert!(matches!(first, executor::ExecutorExit::Syscall));
        assert!(matches!(second, executor::ExecutorExit::Syscall));
        child_running
            .restore_lease(
                child_submission
                    .authority
                    .take_lease()
                    .expect("returned child lease"),
            )
            .expect("restore child lease");
        scheduler
            .settle_runnable(child_running)
            .expect("settle child after bootstrap");
        root_running
            .restore_lease(
                job.state
                    .execution_lease
                    .lock()
                    .take_lease()
                    .expect("returned parent lease"),
            )
            .expect("restore parent lease");
        scheduler
            .settle_runnable(root_running)
            .expect("settle parent after fork");
        drop(child_authority);
        drop(root_authority);

        assert_eq!(
            child_engine.guest_memory[&0x6000000fd0],
            (child_pid as i32).to_le_bytes()
        );
        assert!(child_engine.completed_syscalls.is_empty());
        assert_eq!(*events.lock(), vec!["engine", "observer", "observer"]);
        assert_eq!(*returns.lock(), vec![child_pid, 0]);
        let completions = observed.lock();
        assert_eq!(
            completions.len(),
            2,
            "second quantum must not republish fork return"
        );
        assert_eq!(
            completions[0],
            ObservedCompletionIdentity {
                pid: process.pid(),
                tid: root.thread().key().tid.raw(),
                task: root.task().key(),
                container: root.task().container().id(),
                value: child_pid,
            }
        );
        assert_eq!(
            completions[1],
            ObservedCompletionIdentity {
                pid: child_pid as i32,
                tid: child_pid as i32,
                task: child_context.task().key(),
                container: child_context.task().container().id(),
                value: 0,
            }
        );
        assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 1);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn interception_completion_dynamic_clone_child_job_preserves_exact_observer_identity_once() {
        let observed = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(CompletionIdentityObserver(Arc::clone(&observed))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (runtime, scheduler, kernel, root, process, root_generation) =
            test_carrier_graph_with_dispatcher!(72_426, dispatcher);
        let root_authority = runtime
            .persistent_bindings()
            .take_submission_authority(root.thread().key(), root_generation)
            .expect("root submission authority");
        let root_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("root executor");
        let mut root_running = scheduler.take(&root_executor).expect("take queued root");

        let this_tid = ThreadId::synthetic_for_tests(72_426);
        let registry = Arc::new(ThreadRegistry::new(this_tid));
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            registry,
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&kicker),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state
            .execution_lease
            .lock()
            .set_lease(root_running.take_lease());
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(root.thread())),
                    kicker,
                    this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("parent MM executor participation"),
        );
        let flags = (carrick_abi::LinuxCloneFlags::THREAD
            | carrick_abi::LinuxCloneFlags::SIGHAND
            | carrick_abi::LinuxCloneFlags::VM)
            .bits();
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(220),
            args: [flags, 0x9000, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(220),
        };
        let mut parent_engine = CrashCaptureTestEngine {
            completion_events: Some(Arc::clone(&events)),
            ..Default::default()
        };
        let outcome = state
            .service_threaded_syscall(&kernel, &mut parent_engine, frame, None)
            .expect("production parent clone dispatch");
        let DispatchOutcome::CloneThread {
            stack,
            tls,
            flags,
            parent_tid_addr,
            child_tid_addr,
            clear_child_tid_addr,
        } = outcome
        else {
            panic!("thread clone flags must route to persistent thread clone")
        };

        let job_result = HvpatchLoopResult::pending();
        let job_completion = continuation::LogicalJobCompletion::pending();
        let mut job = ProductionHvpatchLoopJob {
            kernel: Arc::clone(&kernel),
            state,
            phase: HvpatchProductionPhase::Resident,
            registration_wait: None,
            slot_wait: None,
            terminal_settlement: HvpatchExternalTerminalSettlement::new(
                job_result,
                job_completion.clone(),
            ),
            terminal_result: None,
            completion: job_completion,
            traps: 0,
            budget_floor: 0,
            seen_signal_progress: signal_progress_count(),
            last_signal_progress: Instant::now(),
            terminal_runtime: PersistentTerminalRuntimeState::Resident,
            pending_terminal_retirement: None,
            pending_terminal_inventory: None,
            external_exec: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut parent_submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&root_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut parent_control =
            executor::HvpatchQuantumControl::for_test(&need_resched, &mut parent_submission);
        let mut memory = Memory::default();
        let spawned = job
            .spawn_persistent_hvpatch_clone_thread(
                &mut memory,
                &mut parent_control,
                &root,
                HvpatchCloneThreadRequest {
                    stack,
                    tls,
                    flags,
                    parent_tid_addr,
                    child_tid_addr,
                    clear_child_tid_addr,
                },
                None,
                &mut DynamicCloneBackendOps,
            )
            .expect("actual persistent clone publication");
        let PersistentHvpatchCloneAttempt::Complete(threads::CloneThreadSpawn::Started {
            internal: child_tid,
            visible: child_visible_tid,
        }) = spawned
        else {
            panic!("persistent clone must start one child thread")
        };
        assert!(matches!(
            job.complete_persistent_hvpatch_clone(
                &mut parent_engine,
                threads::CloneThreadSpawn::Started {
                    internal: child_tid,
                    visible: child_visible_tid,
                },
            )
            .expect("parent clone completion"),
            executor::ExecutorExit::Syscall
        ));

        let child_context = root
            .kernel()
            .context(root.task().key().id, child_tid)
            .expect("published clone context");
        let child_generation = child_context
            .thread()
            .execution_state()
            .generation()
            .expect("child execution generation");
        let child_binding = runtime
            .persistent_bindings()
            .resolve(child_context.thread().key(), child_generation)
            .expect("active child binding");
        let child_authority = runtime
            .persistent_bindings()
            .take_submission_authority(child_context.thread().key(), child_generation)
            .expect("child submission authority");
        let child_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("child executor");
        let mut child_running = scheduler.take(&child_executor).expect("take queued child");
        assert_eq!(child_running.thread_key(), child_context.thread().key());

        let mut child_engine = CrashCaptureTestEngine::default();
        let mut child_submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&child_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                child_running.take_lease(),
            )),
            exec_replacement: None,
        };
        let (first, second) = {
            let mut child_control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut child_submission);
            let first = child_binding
                .quantum()
                .poll_quantum_with_engine(&mut child_engine, &mut child_control);
            let second = child_binding
                .quantum()
                .poll_quantum_with_engine(&mut child_engine, &mut child_control);
            (first, second)
        };
        assert!(matches!(first, executor::ExecutorExit::Syscall));
        assert!(matches!(second, executor::ExecutorExit::Syscall));
        child_running
            .restore_lease(
                child_submission
                    .authority
                    .take_lease()
                    .expect("returned child lease"),
            )
            .expect("restore child lease");
        scheduler
            .settle_runnable(child_running)
            .expect("settle child after bootstrap");
        root_running
            .restore_lease(
                job.state
                    .execution_lease
                    .lock()
                    .take_lease()
                    .expect("returned parent lease"),
            )
            .expect("restore parent lease");
        scheduler
            .settle_runnable(root_running)
            .expect("settle parent after clone");
        drop(child_authority);
        drop(root_authority);

        assert_eq!(
            parent_engine.completed_syscalls,
            vec![i64::from(child_visible_tid)]
        );
        assert!(child_engine.completed_syscalls.is_empty());
        assert_eq!(*events.lock(), vec!["engine", "observer", "observer"]);
        assert_eq!(*returns.lock(), vec![i64::from(child_visible_tid), 0]);
        let completions = observed.lock();
        assert_eq!(
            completions.len(),
            2,
            "second child quantum must not republish"
        );
        assert_eq!(
            completions[0],
            ObservedCompletionIdentity {
                pid: process.pid(),
                tid: root.thread().key().tid.raw(),
                task: root.task().key(),
                container: root.task().container().id(),
                value: i64::from(child_visible_tid),
            }
        );
        assert_eq!(
            completions[1],
            ObservedCompletionIdentity {
                pid: process.pid(),
                tid: child_tid.raw(),
                task: root.task().key(),
                container: root.task().container().id(),
                value: 0,
            }
        );
        assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 2);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn interception_completion_dynamic_timeout_and_interruption_resume_through_scheduler_once() {
        for (case, interrupted, expected) in [
            ("timeout", false, 0),
            (
                "interruption",
                true,
                crate::linux_abi::LINUX_EINTR.guest_retval(),
            ),
        ] {
            let interceptor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let returns = Arc::new(Mutex::new(Vec::new()));
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.install_interceptor(Arc::new(CountingPreflightInterceptor {
                calls: Arc::clone(&interceptor_calls),
                events: Arc::clone(&events),
            }));
            dispatcher.install_observer(Arc::new(CompletionOrderObserver {
                events: Arc::clone(&events),
                returns: Arc::clone(&returns),
            }));
            let pid = if interrupted { 72_428 } else { 72_427 };
            let (runtime, scheduler, kernel, root, process, root_generation) =
                test_carrier_graph_with_dispatcher!(pid, dispatcher);
            let root_authority = runtime
                .persistent_bindings()
                .take_submission_authority(root.thread().key(), root_generation)
                .expect("root submission authority");
            let root_executor = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .expect("root executor");
            let mut root_running = scheduler.take(&root_executor).expect("take queued root");

            let this_tid = ThreadId::synthetic_for_tests(pid);
            let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
            let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
            let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(this_tid)),
                Arc::new(FutexTable::new()),
                platform,
                platform_factory,
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(root.thread())),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                this_tid,
                Arc::new(Mutex::new(Vec::new())),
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
                        crate::vcpu_loop::test_execution_slot(),
                    )
                    .expect("root MM executor participation"),
            );
            let request_address = 0x20_000;
            let duration = if interrupted {
                Duration::from_secs(60)
            } else {
                Duration::from_millis(1)
            };
            let mut timespec = Vec::with_capacity(16);
            timespec.extend_from_slice(&(duration.as_secs() as i64).to_le_bytes());
            timespec.extend_from_slice(&(i64::from(duration.subsec_nanos())).to_le_bytes());
            let frame = carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(101),
                args: [request_address, 0, 0, 0, 0, 0],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(101),
            };
            let mut engine = CrashCaptureTestEngine {
                completion_events: Some(Arc::clone(&events)),
                guest_memory: [(request_address, timespec)].into(),
                ..Default::default()
            };
            let outcome = state
                .service_threaded_syscall(&kernel, &mut engine, frame, None)
                .expect("production nanosleep dispatch");
            assert!(
                matches!(outcome, DispatchOutcome::WaitOnSleep { .. }),
                "{case}"
            );
            assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);

            let job_result = HvpatchLoopResult::pending();
            let job_completion = continuation::LogicalJobCompletion::pending();
            let mut job = ProductionHvpatchLoopJob {
                kernel: Arc::clone(&kernel),
                state,
                phase: HvpatchProductionPhase::Resident,
                registration_wait: None,
                slot_wait: None,
                terminal_settlement: HvpatchExternalTerminalSettlement::new(
                    job_result,
                    job_completion.clone(),
                ),
                terminal_result: None,
                completion: job_completion,
                traps: 0,
                budget_floor: 0,
                seen_signal_progress: signal_progress_count(),
                last_signal_progress: Instant::now(),
                terminal_runtime: PersistentTerminalRuntimeState::Resident,
                pending_terminal_retirement: None,
                pending_terminal_inventory: None,
                external_exec: None,
            };
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: Some(&root_authority),
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                    root_running.take_lease(),
                )),
                exec_replacement: None,
            };
            let blocked_exit = {
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                job.route_outcome(&mut engine, &mut control, frame, outcome)
                    .expect("production continuation capture")
            };
            let executor::ExecutorExit::BlockedContinuation {
                continuation,
                vfork_activation: None,
            } = blocked_exit
            else {
                panic!("{case} must suspend as a typed continuation")
            };
            let wait_service = runtime.continuation_services(root.kernel()).1;
            let mut registration = wait_service.prepare_registration(&continuation);
            wait_service
                .enroll(&mut registration)
                .expect("enroll real wait-service continuation");
            root_running
                .restore_lease(
                    submission
                        .authority
                        .take_lease()
                        .expect("returned blocked lease"),
                )
                .expect("restore blocked lease");
            scheduler
                .settle_blocked_continuation(root_running, *continuation, registration)
                .expect("settle Kernel-owned continuation");

            if interrupted {
                let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(
                    crate::linux_abi::LINUX_SIGUSR1,
                )
                .expect("SIGUSR1");
                let mut action = carrick_abi::LinuxSigaction::empty();
                action.sa_handler = 0x4000;
                root.signal_authority().install_action(signal, action);
                let ticket = match root.kernel().authorize_signal_target_exact(
                    &root,
                    root.task().key(),
                    Some(root.thread().key()),
                    Some(signal),
                ) {
                    carrick_kernel::kernel::ExactSignalTargetAuthorization::Allowed(ticket) => {
                        ticket
                    }
                    other => panic!("authorize exact continuation signal: {other:?}"),
                };
                assert_eq!(
                    root.kernel()
                        .post_guest_thread_signal_to_authorized_target(&ticket, signal, None),
                    carrick_kernel::kernel::ExactThreadSignalPost::Posted(Some(
                        root.thread().key()
                    ))
                );
            }

            let deadline = Instant::now() + Duration::from_secs(2);
            let mut resumed_running = loop {
                match scheduler.take(&root_executor) {
                    Ok(running) => break running,
                    Err(carrick_kernel::kernel::scheduler::RunQueueError::QueueEmpty) => {}
                    Err(error) => panic!("{case} scheduler take: {error}"),
                }
                assert!(
                    Instant::now() < deadline,
                    "{case} continuation did not wake"
                );
                std::thread::yield_now();
            };
            let mut resumed_submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: Some(&root_authority),
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                    resumed_running.take_lease(),
                )),
                exec_replacement: None,
            };
            let resumed = {
                let mut control = executor::HvpatchQuantumControl::for_test(
                    &need_resched,
                    &mut resumed_submission,
                );
                job.poll_with_engine(&mut engine, &mut control)
                    .expect("production ResumeBlocked completion")
            };
            assert!(matches!(resumed, executor::ExecutorExit::Syscall), "{case}");
            resumed_running
                .restore_lease(
                    resumed_submission
                        .authority
                        .take_lease()
                        .expect("returned resumed lease"),
                )
                .expect("restore resumed lease");
            scheduler
                .settle_runnable(resumed_running)
                .expect("settle resumed syscall");
            drop(root_authority);

            assert_eq!(
                interceptor_calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{case}"
            );
            assert_eq!(engine.completed_syscalls, vec![expected], "{case}");
            assert_eq!(
                *events.lock(),
                vec!["interceptor", "engine", "observer"],
                "{case}"
            );
            assert_eq!(*returns.lock(), vec![expected], "{case}");
            assert!(job.state.syscall_completion.is_idle(), "{case}");
            assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
            assert_eq!(
                kernel.reporter.snapshot().summary.syscall_returns_ok,
                usize::from(!interrupted) as u64,
                "{case}"
            );
            assert_eq!(
                kernel.reporter.snapshot().summary.syscall_returns_errno,
                usize::from(interrupted) as u64,
                "{case}"
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn interception_completion_dynamic_readiness_once_and_twice_redispatches_handler_only() {
        for redispatches in [1, 2] {
            let interceptor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let entry_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let events = Arc::new(Mutex::new(Vec::new()));
            let returns = Arc::new(Mutex::new(Vec::new()));
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.install_interceptor(Arc::new(CountingPreflightInterceptor {
                calls: Arc::clone(&interceptor_calls),
                events: Arc::clone(&events),
            }));
            dispatcher.install_observer(Arc::new(CountingEntryObserver {
                entries: Arc::clone(&entry_calls),
                events: Arc::clone(&events),
            }));
            dispatcher.install_observer(Arc::new(CompletionOrderObserver {
                events: Arc::clone(&events),
                returns: Arc::clone(&returns),
            }));
            let pid = 72_430 + redispatches;
            let (runtime, scheduler, kernel, root, process, root_generation) =
                test_carrier_graph_with_dispatcher!(pid, dispatcher);
            let root_authority = runtime
                .persistent_bindings()
                .take_submission_authority(root.thread().key(), root_generation)
                .expect("root submission authority");
            let root_executor = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .expect("root executor");
            let mut running = scheduler.take(&root_executor).expect("take queued root");

            let this_tid = ThreadId::synthetic_for_tests(pid);
            let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
            let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
            let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(this_tid)),
                Arc::new(FutexTable::new()),
                platform,
                platform_factory,
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(root.thread())),
                Some(process.pid()),
                root.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                this_tid,
                Arc::new(Mutex::new(Vec::new())),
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
                        crate::vcpu_loop::test_execution_slot(),
                    )
                    .expect("root MM executor participation"),
            );
            let request_address = 0x21_000;
            let duration = Duration::from_millis(250);
            let mut timespec = Vec::with_capacity(16);
            timespec.extend_from_slice(&(duration.as_secs() as i64).to_le_bytes());
            timespec.extend_from_slice(&(i64::from(duration.subsec_nanos())).to_le_bytes());
            let frame = carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(101),
                args: [request_address, 0, 0, 0, 0, 0],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(101),
            };
            let mut engine = CrashCaptureTestEngine {
                completion_events: Some(Arc::clone(&events)),
                guest_memory: [(request_address, timespec)].into(),
                ..Default::default()
            };
            let outcome = state
                .service_threaded_syscall(&kernel, &mut engine, frame, None)
                .expect("production nanosleep dispatch");
            assert!(matches!(outcome, DispatchOutcome::WaitOnSleep { .. }));

            let job_result = HvpatchLoopResult::pending();
            let job_completion = continuation::LogicalJobCompletion::pending();
            let mut job = ProductionHvpatchLoopJob {
                kernel: Arc::clone(&kernel),
                state,
                phase: HvpatchProductionPhase::Resident,
                registration_wait: None,
                slot_wait: None,
                terminal_settlement: HvpatchExternalTerminalSettlement::new(
                    job_result,
                    job_completion.clone(),
                ),
                terminal_result: None,
                completion: job_completion,
                traps: 0,
                budget_floor: 0,
                seen_signal_progress: signal_progress_count(),
                last_signal_progress: Instant::now(),
                terminal_runtime: PersistentTerminalRuntimeState::Resident,
                pending_terminal_retirement: None,
                pending_terminal_inventory: None,
                external_exec: None,
            };
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: Some(&root_authority),
                authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
                exec_replacement: None,
            };
            let mut next_exit = {
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                job.route_outcome(&mut engine, &mut control, frame, outcome)
                    .expect("initial production continuation")
            };
            let wait_service = runtime.continuation_services(root.kernel()).1;

            for readiness in 0..redispatches {
                let executor::ExecutorExit::BlockedContinuation {
                    continuation,
                    vfork_activation: None,
                } = next_exit
                else {
                    panic!("readiness {readiness} did not retain a typed continuation")
                };
                let mut registration = wait_service.prepare_registration(&continuation);
                let token = registration.wake_token();
                wait_service
                    .enroll(&mut registration)
                    .expect("enroll readiness continuation");
                running
                    .restore_lease(
                        submission
                            .authority
                            .take_lease()
                            .expect("returned blocked lease"),
                    )
                    .expect("restore blocked lease");
                scheduler
                    .settle_blocked_continuation(running, *continuation, registration)
                    .expect("settle readiness continuation");
                assert!(
                    wait_service.publish_ready(token).accepted(),
                    "readiness {readiness} must win exactly once"
                );
                let deadline = Instant::now() + Duration::from_secs(2);
                running = loop {
                    match scheduler.take(&root_executor) {
                        Ok(running) => break running,
                        Err(carrick_kernel::kernel::scheduler::RunQueueError::QueueEmpty) => {}
                        Err(error) => panic!("readiness {readiness} scheduler take: {error}"),
                    }
                    assert!(
                        Instant::now() < deadline,
                        "readiness {readiness} did not wake"
                    );
                    std::thread::yield_now();
                };
                submission.authority.set_lease(running.take_lease());
                next_exit = {
                    let mut control =
                        executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                    job.poll_with_engine(&mut engine, &mut control)
                        .expect("handler-only readiness redispatch")
                };
                assert!(
                    matches!(
                        next_exit,
                        executor::ExecutorExit::BlockedContinuation { .. }
                    ),
                    "readiness {readiness} must redispatch the nanosleep handler and re-park"
                );
                assert!(engine.completed_syscalls.is_empty());
                assert!(returns.lock().is_empty());
            }

            let executor::ExecutorExit::BlockedContinuation {
                continuation,
                vfork_activation: None,
            } = next_exit
            else {
                panic!("final timer continuation missing")
            };
            let mut registration = wait_service.prepare_registration(&continuation);
            wait_service
                .enroll(&mut registration)
                .expect("enroll final timer continuation");
            running
                .restore_lease(
                    submission
                        .authority
                        .take_lease()
                        .expect("returned final blocked lease"),
                )
                .expect("restore final blocked lease");
            scheduler
                .settle_blocked_continuation(running, *continuation, registration)
                .expect("settle final timer continuation");
            let deadline = Instant::now() + Duration::from_secs(2);
            running = loop {
                match scheduler.take(&root_executor) {
                    Ok(running) => break running,
                    Err(carrick_kernel::kernel::scheduler::RunQueueError::QueueEmpty) => {}
                    Err(error) => panic!("final timer scheduler take: {error}"),
                }
                assert!(Instant::now() < deadline, "final timer did not wake");
                std::thread::yield_now();
            };
            submission.authority.set_lease(running.take_lease());
            let final_exit = {
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                job.poll_with_engine(&mut engine, &mut control)
                    .expect("final timer completion")
            };
            assert!(matches!(final_exit, executor::ExecutorExit::Syscall));
            running
                .restore_lease(
                    submission
                        .authority
                        .take_lease()
                        .expect("returned final lease"),
                )
                .expect("restore final lease");
            scheduler
                .settle_runnable(running)
                .expect("settle completed nanosleep");
            drop(root_authority);

            assert_eq!(
                interceptor_calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "redispatch count {redispatches} reran the interceptor"
            );
            assert_eq!(
                entry_calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "redispatch count {redispatches} reran user entry observers"
            );
            assert_eq!(engine.completed_syscalls, vec![0]);
            assert_eq!(
                *events.lock(),
                vec!["interceptor", "entry", "engine", "observer"]
            );
            assert_eq!(*returns.lock(), vec![0]);
            assert!(job.state.syscall_completion.is_idle());
            assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
            assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 1);
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn interception_completion_dynamic_blocking_partial_runs_driver_before_one_publication() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (runtime, scheduler, kernel, root, process, root_generation) =
            test_carrier_graph_with_dispatcher!(72_433, dispatcher);
        let root_authority = runtime
            .persistent_bindings()
            .take_submission_authority(root.thread().key(), root_generation)
            .expect("root submission authority");
        let root_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("root executor");
        let mut running = scheduler.take(&root_executor).expect("take queued root");

        let this_tid = ThreadId::synthetic_for_tests(72_433);
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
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
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("root MM executor participation"),
        );
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(92),
            args: [0; 6],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(92),
        };
        let mut engine = CrashCaptureTestEngine {
            completion_events: Some(Arc::clone(&events)),
            ..Default::default()
        };
        let handler_outcome = state
            .service_threaded_syscall(&kernel, &mut engine, frame, None)
            .expect("production preflight and handler");
        assert!(matches!(handler_outcome, DispatchOutcome::Returned { .. }));

        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let write = carrick_kernel::dispatch::BlockingWrite::for_tests(
            fds[1],
            vec![1, 2, 3, 4],
            2,
            this_tid,
            true,
        )
        .expect("partial blocking write");
        assert_eq!(unsafe { libc::close(fds[0]) }, 0);
        assert_eq!(unsafe { libc::close(fds[1]) }, 0);

        let job_result = HvpatchLoopResult::pending();
        let job_completion = continuation::LogicalJobCompletion::pending();
        let mut job = ProductionHvpatchLoopJob {
            kernel: Arc::clone(&kernel),
            state,
            phase: HvpatchProductionPhase::Resident,
            registration_wait: None,
            slot_wait: None,
            terminal_settlement: HvpatchExternalTerminalSettlement::new(
                job_result,
                job_completion.clone(),
            ),
            terminal_result: None,
            completion: job_completion,
            traps: 0,
            budget_floor: 0,
            seen_signal_progress: signal_progress_count(),
            last_signal_progress: Instant::now(),
            terminal_runtime: PersistentTerminalRuntimeState::Resident,
            pending_terminal_retirement: None,
            pending_terminal_inventory: None,
            external_exec: None,
        };
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&root_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(running.take_lease())),
            exec_replacement: None,
        };
        let blocked_exit = {
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            job.route_outcome(
                &mut engine,
                &mut control,
                frame,
                DispatchOutcome::BlockingWrite(write),
            )
            .expect("production blocking-write continuation")
        };
        let executor::ExecutorExit::BlockedContinuation {
            continuation,
            vfork_activation: None,
        } = blocked_exit
        else {
            panic!("blocking partial must park in the production driver")
        };
        let wait_service = runtime.continuation_services(root.kernel()).1;
        let mut registration = wait_service.prepare_registration(&continuation);
        wait_service
            .enroll(&mut registration)
            .expect("enroll blocking-write driver");
        running
            .restore_lease(
                submission
                    .authority
                    .take_lease()
                    .expect("returned blocked lease"),
            )
            .expect("restore blocked lease");
        scheduler
            .settle_blocked_continuation(running, *continuation, registration)
            .expect("settle blocking-write continuation");

        let deadline = Instant::now() + Duration::from_secs(2);
        running = loop {
            match scheduler.take(&root_executor) {
                Ok(running) => break running,
                Err(carrick_kernel::kernel::scheduler::RunQueueError::QueueEmpty) => {}
                Err(error) => panic!("blocking-write scheduler take: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "blocking-write driver did not wake"
            );
            std::thread::yield_now();
        };
        submission.authority.set_lease(running.take_lease());
        let final_exit = {
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            job.poll_with_engine(&mut engine, &mut control)
                .expect("production blocking-write completion")
        };
        assert!(matches!(final_exit, executor::ExecutorExit::Syscall));
        running
            .restore_lease(
                submission
                    .authority
                    .take_lease()
                    .expect("returned final lease"),
            )
            .expect("restore final lease");
        scheduler
            .settle_runnable(running)
            .expect("settle completed blocking write");
        drop(root_authority);

        assert_eq!(engine.completed_syscalls, vec![2]);
        assert_eq!(*events.lock(), vec!["engine", "observer"]);
        assert_eq!(*returns.lock(), vec![2]);
        assert!(job.state.syscall_completion.is_idle());
        assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 1);
    }

    #[test]
    fn interception_completion_dynamic_signal_and_partial_return_publish_after_engine_once() {
        for (case, value, signal_path) in [("signal", 0, true), ("partial-write", 3, false)] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let returns = Arc::new(Mutex::new(Vec::new()));
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.install_observer(Arc::new(CompletionOrderObserver {
                events: Arc::clone(&events),
                returns: Arc::clone(&returns),
            }));
            let pid = if signal_path { 72_422 } else { 72_423 };
            let (kernel, context, mut state) = typed_completion_fixture(pid, dispatcher);
            install_typed_guest_completion(&kernel, &context, &mut state);
            let mut engine = CrashCaptureTestEngine {
                completion_events: Some(Arc::clone(&events)),
                ..Default::default()
            };

            let completed = if signal_path {
                let target = ThreadId::synthetic_for_tests(context.thread().key().tid.raw());
                state
                    .complete_signal_thread(
                        &kernel,
                        &mut engine,
                        target,
                        crate::linux_abi::LINUX_SIGUSR1,
                        Some(context.thread().key()),
                    )
                    .unwrap()
            } else {
                state
                    .complete_returned(&mut engine, &kernel, value)
                    .unwrap()
            };

            assert_eq!(completed, value, "{case}");
            assert_eq!(engine.completed_syscalls, vec![value], "{case}");
            assert_eq!(*events.lock(), vec!["engine", "observer"], "{case}");
            assert_eq!(*returns.lock(), vec![value], "{case}");
            assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
            assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 1);
            assert!(
                state
                    .complete_returned(&mut engine, &kernel, value)
                    .is_err(),
                "{case} completion token must be single-use"
            );
            assert_eq!(engine.completed_syscalls, vec![value], "{case}");
        }
    }

    #[test]
    fn serial_host_synchronous_signal_return_publishes_bridge_before_native_checkpoint() {
        let _signal_guard =
            crate::vcpu_loop::signal_ingress_producer::HostSignalBridgeGuard::acquire(
                "serial_host_synchronous_signal_return_publishes_bridge_before_native_checkpoint",
            );
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = unsafe {
            region
                .as_mut_ptr()
                .add(carrick_el1_abi::EL1_SIGNAL_INGRESS_OFFSET as usize)
                .cast::<carrick_el1_abi::SharedSignalIngressQueue>()
        };
        // SAFETY: TestEl1Region provides ABI alignment and exclusively owns
        // the reservation until the pointer is withdrawn by the guard.
        unsafe { carrick_el1_abi::SharedSignalIngressQueue::initialize_at(ptr) };
        let _published = _signal_guard.lease().publish_el1_region(region.as_ptr());

        let (kernel, context, mut state) =
            typed_completion_fixture(72_424, SyscallDispatcher::new());
        // Native ingress authenticates the live execution generation, just as
        // it does for an executor-bound task in production.
        carrick_kernel::kernel::continuation::test_support::publish(&context, 0x700);
        let control = context.thread().control_slot();
        control.bind_zone_record(carrick_sched_core::RecordRef {
            id: carrick_sched_core::RecordId::from_raw(4).unwrap(),
            incarnation: 9,
        });
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        install_typed_guest_completion(&kernel, &context, &mut state);
        kernel.dispatcher.host_signal.publish_process_signal(2);
        let mut engine = CrashCaptureTestEngine::default();
        state
            .complete_returned(
                &mut engine,
                &kernel,
                carrick_syscall_abi::LINUX_EINTR.guest_retval(),
            )
            .unwrap();
        let event = carrick_el1_abi::signal_ingress_host()
            .unwrap()
            .take()
            .expect("synchronous host wait must publish before native checkpoint");
        assert_eq!(event.signal().number(), 2);
        assert_eq!(event.scope(), carrick_el1_abi::ExternalSignalScope::Process);
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn interception_completion_dynamic_guest_exec_failure_completes_errno_once() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_424, dispatcher);
        install_typed_guest_completion(&kernel, &context, &mut state);
        let mut engine = CrashCaptureTestEngine {
            completion_events: Some(Arc::clone(&events)),
            ..Default::default()
        };

        let preparation = state
            .prepare_execve(
                &kernel,
                &context,
                &mut engine,
                "/definitely/missing/guest-exec".to_owned(),
                vec![b"missing".to_vec()],
                Vec::new(),
                ExecCompletionOrigin::GuestSyscall,
            )
            .unwrap();

        assert!(matches!(
            preparation,
            exec::ExecvePreparation::Complete(None)
        ));
        let expected = crate::linux_abi::LINUX_ENOENT.guest_retval();
        assert_eq!(engine.completed_syscalls, vec![expected]);
        assert_eq!(*events.lock(), vec!["engine", "observer"]);
        assert_eq!(*returns.lock(), vec![expected]);
        assert!(state.syscall_completion.is_idle());
        assert_eq!(kernel.reporter.snapshot().summary.syscall_invocations, 1);
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_errno, 1);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn suffix_failure_test_executable() -> tempfile::NamedTempFile {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let machine = if cfg!(all(not(target_os = "macos"), target_arch = "x86_64")) {
            62
        } else {
            183
        };
        let mut executable = tempfile::NamedTempFile::new().expect("synthetic executable");
        executable
            .write_all(&synthetic_elf(machine))
            .expect("write synthetic ELF");
        let mut permissions = executable
            .as_file()
            .metadata()
            .expect("synthetic ELF metadata")
            .permissions();
        permissions.set_mode(0o700);
        executable
            .as_file()
            .set_permissions(permissions)
            .expect("mark synthetic ELF executable");
        executable
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    trait TestRuntimeError {
        fn into_runtime_error(self) -> RuntimeError;
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl TestRuntimeError for RuntimeError {
        fn into_runtime_error(self) -> RuntimeError {
            self
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl TestRuntimeError for ProductionHvpatchPollError {
        fn into_runtime_error(self) -> RuntimeError {
            ProductionHvpatchPollError::into_runtime_error(self)
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn assert_exact_configuration_error(error: impl TestRuntimeError, expected: &str) {
        match error.into_runtime_error() {
            RuntimeError::Configuration(actual) => assert_eq!(actual, expected),
            other => panic!("expected RuntimeError::Configuration({expected:?}), got {other:?}"),
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn assert_no_exec_return_publication(
        kernel: &Kernel,
        engine: &CrashCaptureTestEngine,
        returns: &Arc<Mutex<Vec<i64>>>,
        events: &Arc<Mutex<Vec<&'static str>>>,
    ) {
        assert!(engine.completed_syscalls.is_empty());
        assert!(returns.lock().is_empty());
        assert!(events.lock().is_empty());
        let report = kernel.reporter.snapshot();
        assert_eq!(report.summary.syscall_returns_ok, 0);
        assert_eq!(report.summary.syscall_returns_errno, 0);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn install_exec_terminal_handoff_contender(
        gate: &Arc<CloneAdmissionGate>,
        contender: ThreadId,
    ) -> std::thread::JoinHandle<Result<ExecCloneAdmission, RuntimeError>> {
        let (validated_tx, validated_rx) = std::sync::mpsc::channel();
        let (observation_tx, observation_rx) = std::sync::mpsc::channel::<bool>();
        gate.install_exec_terminal_handoff_hook(move || {
            validated_tx
                .send(())
                .expect("publish exact handoff validation");
            assert!(
                observation_rx
                    .recv()
                    .expect("receive contender mutex observation"),
                "production contender must encounter the held gate mutex"
            );
        });
        let contender_gate = Arc::clone(gate);
        std::thread::spawn(move || {
            validated_rx.recv().expect("wait for exact handoff");
            let encountered_held_mutex = contender_gate.state.try_lock().is_none();
            observation_tx
                .send(encountered_held_mutex)
                .expect("publish contender mutex observation");
            contender_gate.close_for_exec(contender)
        })
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn finish_terminal_memory_quantum(
        job: &mut ProductionHvpatchLoopJob<CrashCaptureTestEngine>,
        engine: &mut CrashCaptureTestEngine,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        exit: executor::ExecutorExit,
    ) -> executor::ExecutorExit {
        use super::super::binding::RetainedMemoryAction;
        if !matches!(exit, executor::ExecutorExit::Yielded) {
            return exit;
        }
        assert!(
            matches!(&job.phase,
                HvpatchProductionPhase::RetainedMemoryRetry { action }
                    if matches!(action.as_ref(), RetainedMemoryAction::ProcessFinish { .. })
            ),
            "only exact terminal memory admission adds a quantum"
        );
        assert!(job.terminal_result.is_none());
        ProductionHvpatchLoopPoll::poll(job, engine, control)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn assert_production_exec_terminal_failure(
        job: &mut ProductionHvpatchLoopJob<CrashCaptureTestEngine>,
        engine: &mut CrashCaptureTestEngine,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        expected: &str,
        origin: ExecCompletionOrigin,
        contender: ThreadId,
    ) {
        let contender_thread =
            install_exec_terminal_handoff_contender(&job.kernel.clone_admission, contender);

        let exit = ProductionHvpatchLoopPoll::poll(job, engine, control);
        let exit = finish_terminal_memory_quantum(job, engine, control, exit);

        assert!(
            matches!(exit, executor::ExecutorExit::Exited),
            "exec terminal failure must exit, got {exit:?}"
        );
        assert_pending_exec_terminal_error(job, expected);
        assert!(
            contender_thread
                .join()
                .expect("join exec contender")
                .is_err(),
            "different exec must lose at the exact terminal handoff"
        );
        assert_eq!(
            job.kernel
                .clone_admission
                .try_claim_process_exit(job.state.this_tid)
                .expect("same-owner terminal retry")
                .claim,
            ProcessExitClaim::Owner,
        );
        assert_eq!(
            job.kernel
                .clone_admission
                .try_claim_process_exit(contender)
                .expect("different-owner terminal retry")
                .claim,
            ProcessExitClaim::AlreadyOwned,
        );
        assert!(job.state.syscall_completion.is_idle());
        assert!(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(origin))
                .is_err(),
            "terminal exec failure must not replay its completion origin"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn assert_production_exec_terminal_trap_failure(
        job: &mut ProductionHvpatchLoopJob<CrashCaptureTestEngine>,
        engine: &mut CrashCaptureTestEngine,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        expected: &str,
        origin: ExecCompletionOrigin,
        contender: ThreadId,
    ) {
        let contender_thread =
            install_exec_terminal_handoff_contender(&job.kernel.clone_admission, contender);

        let exit = ProductionHvpatchLoopPoll::poll(job, engine, control);
        let exit = finish_terminal_memory_quantum(job, engine, control, exit);

        assert!(
            matches!(exit, executor::ExecutorExit::Exited),
            "exec terminal failure must exit, got {exit:?}"
        );
        match job.terminal_result.as_ref() {
            Some(Err(RuntimeError::Trap(TrapError::Hypervisor(actual)))) => {
                assert_eq!(actual, expected)
            }
            Some(Err(other)) => panic!("expected exact terminal trap {expected:?}, got {other:?}"),
            Some(Ok(_)) => panic!("expected exact terminal trap {expected:?}, got success"),
            None => panic!("expected exact terminal trap {expected:?}, got none"),
        }
        assert!(matches!(job.phase, HvpatchProductionPhase::Complete));
        assert!(
            contender_thread
                .join()
                .expect("join exec contender")
                .is_err(),
            "different exec must lose at the exact terminal handoff"
        );
        assert_eq!(
            job.kernel
                .clone_admission
                .try_claim_process_exit(job.state.this_tid)
                .expect("same-owner terminal retry")
                .claim,
            ProcessExitClaim::Owner,
        );
        assert_eq!(
            job.kernel
                .clone_admission
                .try_claim_process_exit(contender)
                .expect("different-owner terminal retry")
                .claim,
            ProcessExitClaim::AlreadyOwned,
        );
        assert!(job.state.syscall_completion.is_idle());
        assert!(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(origin))
                .is_err(),
            "terminal exec failure must not replay its completion origin"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn external_exec_work_for_test(
        path: String,
        context: &carrick_kernel::kernel::KernelContext,
    ) -> carrick_kernel::kernel::control::ExecWork {
        use carrick_kernel::kernel::control::{
            CarrierExecAdmission, ControlNonce, ExecAttach, ExecCapability, ExecRequest,
            ExecRuntime, ExecStatus,
        };

        let runtime = ExecRuntime::new(1);
        let capability = ExecCapability::from(ControlNonce::fresh().expect("control nonce"));
        let submit_runtime = runtime.clone();
        let submitter = std::thread::spawn(move || {
            submit_runtime.admit(
                capability,
                ExecRequest {
                    argv: vec![path],
                    env: Vec::new(),
                    workdir: None,
                    user: None,
                    tty: false,
                    attach: ExecAttach::Capture,
                },
            )
        });
        while runtime.query(capability) != ExecStatus::Pending {
            std::thread::yield_now();
        }
        let mut work = loop {
            if let Some(work) = runtime.try_take() {
                break work;
            }
            std::thread::yield_now();
        };
        assert!(work.begin_publication());
        assert!(work.admit(context.task().key().into()));
        assert_eq!(submitter.join().expect("exec submitter"), Ok(capability));
        work
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn process_owner_drain_failure(
        state: &ThreadRuntimeState<CrashCaptureTestEngine>,
    ) -> HvpatchExternalTerminalSettlement {
        let settlement = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        settlement.arm_process_owner().unwrap();
        enroll_persistent_process_member(&state.threads, &settlement);
        settlement
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn execve_test_frame() -> carrick_hal::RawSyscall {
        carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(221),
            args: [0; 6],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(221),
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn scripted_guest_execve_engine(path: &str) -> CrashCaptureTestEngine {
        const PATH: u64 = 0x30_000;
        const ARGV: u64 = 0x31_000;
        let mut path_bytes = vec![0; 256];
        path_bytes[..path.len()].copy_from_slice(path.as_bytes());
        let guest_memory = [
            (PATH, path_bytes),
            (ARGV, PATH.to_le_bytes().to_vec()),
            (ARGV + 8, 0_u64.to_le_bytes().to_vec()),
        ]
        .into();
        CrashCaptureTestEngine {
            next_syscall: Some(carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(221),
                args: [PATH, ARGV, 0, 0, 0, 0],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(221),
            }),
            guest_memory,
            ..Default::default()
        }
    }

    fn enable_exec_support_for_test(
        engine: &mut CrashCaptureTestEngine,
        context: &carrick_kernel::kernel::KernelContext,
        owner_generation: u64,
    ) {
        engine.exec_support = true;
        engine.snapshot_cpu = Some(executor::tests::task_state(context, 901).cpu);
        engine.frame_cow_owner_inventory = Some(fixed_frame_cow_owner_inventory_for_test(
            carrick_hal::ForeignOwnerGeneration::from_backend_counter(
                std::num::NonZeroU64::new(owner_generation).expect("nonzero exec owner generation"),
            ),
        ));
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct ImmediateProductionExecFailureCase {
        _executable: tempfile::NamedTempFile,
        kernel: Arc<KernelState>,
        context: carrick_kernel::kernel::KernelContext,
        job: ProductionHvpatchLoopJob<CrashCaptureTestEngine>,
        engine: CrashCaptureTestEngine,
        preparations: Arc<std::sync::atomic::AtomicUsize>,
        returns: Arc<Mutex<Vec<i64>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn immediate_production_exec_failure_case(
        pid: i32,
        origin: ExecCompletionOrigin,
        fail_drain_begin: bool,
    ) -> ImmediateProductionExecFailureCase {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(pid, dispatcher);
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    state.kernel_thread.as_ref().map(Arc::clone),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("immediate production exec MM participation"),
        );
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let (phase, engine) = match origin {
            ExecCompletionOrigin::GuestSyscall => (
                HvpatchProductionPhase::Resident,
                scripted_guest_execve_engine(&path),
            ),
            ExecCompletionOrigin::InternalControl => {
                state.begin_internal_control_exec().unwrap();
                kernel
                    .install_external_exec_work(external_exec_work_for_test(path.clone(), &context))
                    .expect("install production external exec work");
                (
                    HvpatchProductionPhase::BootstrapProcessChild(
                        ProcessChildBootstrap::ExternalControlExec { shares_mm: true },
                    ),
                    CrashCaptureTestEngine::default(),
                )
            }
        };
        if fail_drain_begin {
            state.kernel_thread = None;
        }
        let job = suffix_failure_test_job(&kernel, state, phase, None);
        ImmediateProductionExecFailureCase {
            _executable: executable,
            kernel,
            context,
            job,
            engine,
            preparations,
            returns,
            events,
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn context_boundary_production_exec_failure_case(
        pid: i32,
        origin: ExecCompletionOrigin,
        failpoint: Option<exec::ExecTerminalContextFailpoint>,
    ) -> ImmediateProductionExecFailureCase {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (_runtime, scheduler, kernel, context, process, _root_generation) =
            test_carrier_graph_with_dispatcher!(pid, dispatcher);
        let executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("context-boundary executor");
        let mut running = scheduler
            .take(&executor)
            .expect("context-boundary runnable root");
        let this_tid = ThreadId::synthetic_for_tests(pid);
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(context.thread())),
            Some(process.pid()),
            context.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::clone(&kicker),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.execution_lease.lock().set_lease(running.take_lease());
        state.service_kernel_context = Some(context.retain_exact());
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(context.thread())),
                    kicker,
                    this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("context-boundary MM participation"),
        );
        if let Some(failpoint) = failpoint {
            state.install_exec_terminal_context_failpoint_for_test(failpoint);
        }

        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let (phase, mut engine) = match origin {
            ExecCompletionOrigin::GuestSyscall => (
                HvpatchProductionPhase::Resident,
                scripted_guest_execve_engine(&path),
            ),
            ExecCompletionOrigin::InternalControl => {
                state.begin_internal_control_exec().unwrap();
                kernel
                    .install_external_exec_work(external_exec_work_for_test(path.clone(), &context))
                    .expect("install context-boundary external exec work");
                (
                    HvpatchProductionPhase::BootstrapProcessChild(
                        ProcessChildBootstrap::ExternalControlExec { shares_mm: true },
                    ),
                    CrashCaptureTestEngine::default(),
                )
            }
        };
        enable_exec_support_for_test(&mut engine, &context, pid as u64);
        let job = suffix_failure_test_job(&kernel, state, phase, None);
        ImmediateProductionExecFailureCase {
            _executable: executable,
            kernel,
            context,
            job,
            engine,
            preparations,
            returns,
            events,
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct PendingExecDrainTestCase {
        kernel: Kernel,
        context: carrick_kernel::kernel::KernelContext,
        job: ProductionHvpatchLoopJob<CrashCaptureTestEngine>,
        engine: CrashCaptureTestEngine,
        sibling: HvpatchExternalTerminalSettlement,
        preparations: Arc<std::sync::atomic::AtomicUsize>,
        returns: Arc<Mutex<Vec<i64>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn pending_exec_drain_test_case(
        pid: i32,
        origin: ExecCompletionOrigin,
    ) -> PendingExecDrainTestCase {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(pid, dispatcher);
        match origin {
            ExecCompletionOrigin::GuestSyscall => {
                install_typed_guest_completion(&kernel, &context, &mut state);
            }
            ExecCompletionOrigin::InternalControl => {
                state.begin_internal_control_exec().unwrap();
            }
        }
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    state.kernel_thread.as_ref().map(Arc::clone),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("pending exec MM participation"),
        );
        let sibling = HvpatchExternalTerminalSettlement::new(
            HvpatchLoopResult::pending(),
            continuation::LogicalJobCompletion::pending(),
        );
        enroll_persistent_process_member(&state.threads, &sibling);
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let external_exec = match origin {
            ExecCompletionOrigin::GuestSyscall => None,
            ExecCompletionOrigin::InternalControl => {
                Some(external_exec_work_for_test(path.clone(), &context))
            }
        };
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job = suffix_failure_test_job(
            &kernel,
            state,
            HvpatchProductionPhase::Resident,
            external_exec,
        );
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let mut engine = CrashCaptureTestEngine::default();
        let first = match origin {
            ExecCompletionOrigin::GuestSyscall => job
                .route_outcome(
                    &mut engine,
                    &mut control,
                    execve_test_frame(),
                    DispatchOutcome::Execve {
                        path: path.clone(),
                        argv: vec![path.into_bytes()],
                        env: Vec::new(),
                    },
                )
                .expect("guest exec must suspend with its pending drain owner"),
            ExecCompletionOrigin::InternalControl => job
                .start_external_exec(&mut engine, &mut control)
                .expect("internal exec must suspend with its pending drain owner"),
        };
        assert!(matches!(
            first,
            executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState
            )
        ));
        assert!(matches!(
            job.phase,
            HvpatchProductionPhase::ExecSiblingDrain { .. }
        ));
        assert!(
            job.state.syscall_completion.is_idle(),
            "pending exec phase must exclusively own completion authority"
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        PendingExecDrainTestCase {
            kernel,
            context,
            job,
            engine,
            sibling,
            preparations,
            returns,
            events,
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn assert_pending_exec_terminal_error(
        job: &ProductionHvpatchLoopJob<CrashCaptureTestEngine>,
        expected: &str,
    ) {
        match job.terminal_result.as_ref() {
            Some(Err(RuntimeError::Configuration(actual))) => assert_eq!(actual, expected),
            Some(Err(other)) => {
                panic!("expected exact pending-exec terminal error {expected:?}, got {other:?}")
            }
            Some(Ok(_)) => {
                panic!(
                    "expected exact pending-exec terminal error {expected:?}, got success (successor committed: {})",
                    job.state.committed_exec_context_for_test.is_some()
                )
            }
            None => panic!("expected exact pending-exec terminal error {expected:?}, got none"),
        }
        assert!(matches!(job.phase, HvpatchProductionPhase::Complete));
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn terminal_memory_error_keeps_exec_and_process_owner_custody() {
        use super::super::binding::{PersistentTerminal, RetainedMemoryAction};
        for (pid, parked) in [(72_551, false), (72_552, true)] {
            let mut case = pending_exec_drain_test_case(pid, ExecCompletionOrigin::GuestSyscall);
            let HvpatchProductionPhase::ExecSiblingDrain { context, owner } =
                std::mem::replace(&mut case.job.phase, HvpatchProductionPhase::Resident)
            else {
                panic!("prepared exec must own the drain");
            };
            let action = Box::new(RetainedMemoryAction::ExecDrain { context, owner });
            case.job.phase = if parked {
                HvpatchProductionPhase::ResumeRetainedOwner { action }
            } else {
                HvpatchProductionPhase::RetainedMemoryRetry { action }
            };
            let error = || {
                ProductionHvpatchPollError::Runtime(RuntimeError::Dispatch(
                    carrick_kernel::dispatch::DispatchError::HostWaitRetired,
                ))
            };
            let Err(ProductionHvpatchPollError::Exec(pending)) =
                case.job.route_poll_result(Err(error()))
            else {
                panic!("retired wait must retain exec ownership, not complete a member");
            };
            assert!(case.job.terminal_result.is_none());
            assert_eq!(
                pending.pending.context.thread().key(),
                case.context.thread().key()
            );
            let PendingExecTerminal { context, handoff } = pending.pending;
            assert_eq!(
                handoff.claim_process_exit().unwrap().claim,
                ProcessExitClaim::Owner
            );
            case.job.phase = HvpatchProductionPhase::RetainedMemoryRetry {
                action: Box::new(RetainedMemoryAction::ProcessFinish {
                    context,
                    terminal: PersistentTerminal::Error(RuntimeError::Configuration(
                        "retained owner".into(),
                    )),
                }),
            };
            assert!(matches!(
                case.job.route_poll_result(Err(error())),
                Err(ProductionHvpatchPollError::TerminalOwner(_))
            ));
            assert!(matches!(
                case.job.phase,
                HvpatchProductionPhase::RetainedMemoryRetry { .. }
            ));
            assert!(case.job.terminal_result.is_none());
            case.sibling
                .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
                .unwrap();
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn pending_exec_completion_ownership_survives_mm_readmission_failure_without_masking_error() {
        for (pid, origin) in [
            (72_429, ExecCompletionOrigin::GuestSyscall),
            (72_430, ExecCompletionOrigin::InternalControl),
        ] {
            let mut case = pending_exec_drain_test_case(pid, origin);
            case.sibling
                .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
                .expect("settle the real pending sibling");
            let blocker = case
                .kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    case.job.state.kernel_thread.as_ref().map(Arc::clone),
                    Arc::clone(&case.job.state.kicker),
                    case.job.state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("occupy the exact MM/thread admission");
            // The thread's first admission holds its crash safe-point
            // participation, so a second one is refused.
            let expected = format!(
                "thread {:?} already owns crash safe-point participation",
                case.context.thread().key()
            );
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

            let exit =
                ProductionHvpatchLoopPoll::poll(&mut case.job, &mut case.engine, &mut control);

            drop(blocker);
            let exit =
                finish_terminal_memory_quantum(&mut case.job, &mut case.engine, &mut control, exit);
            assert!(matches!(exit, executor::ExecutorExit::Exited));
            assert_pending_exec_terminal_error(&case.job, &expected);
            assert!(case.job.state.syscall_completion.is_idle());
            assert_eq!(
                case.preparations.load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
            assert_eq!(
                case.kernel
                    .clone_admission
                    .try_claim_process_exit(case.job.state.this_tid)
                    .expect("same-owner retry")
                    .claim,
                ProcessExitClaim::Owner,
            );
            assert!(
                case.kernel
                    .clone_admission
                    .close_for_exec(ThreadId::synthetic_for_tests(74_102))
                    .is_err(),
                "terminal ownership must keep exec admission closed"
            );
            assert!(
                case.job
                    .state
                    .finish_authenticated_exec_completion(
                        AuthenticatedExecCompletionOrigin(origin,)
                    )
                    .is_err(),
                "pending exec authority must reject replay after re-admission failure"
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn pending_exec_owner_executor_failure_converts_exec_close_to_exit() {
        for (pid, origin) in [
            (72_445, ExecCompletionOrigin::GuestSyscall),
            (72_446, ExecCompletionOrigin::InternalControl),
        ] {
            let mut case = pending_exec_drain_test_case(pid, origin);

            assert_eq!(
                ProductionHvpatchLoopPoll::after_executor_failure_settlement(
                    &mut case.job,
                    "injected executor failure".to_owned(),
                ),
                continuation::ExecutorFailureSettlement::PublishCurrent,
                "the executor that owns the pending exec must settle itself"
            );
            assert!(
                !matches!(
                    case.job.phase,
                    HvpatchProductionPhase::ExecSiblingDrain { .. }
                ),
                "executor failure must consume the pending exec owner"
            );
            assert_eq!(
                case.kernel
                    .clone_admission
                    .try_claim_process_exit(case.job.state.this_tid)
                    .expect("same-owner exit retry")
                    .claim,
                ProcessExitClaim::Owner,
                "the exact exec handoff must become the process-exit owner"
            );
            assert!(
                case.sibling.is_published(),
                "self-owned exec failure must settle the sibling member"
            );
            assert_eq!(
                case.job
                    .state
                    .service_kernel_context
                    .as_ref()
                    .expect("restored exact terminal context")
                    .thread()
                    .key(),
                case.context.thread().key(),
            );
        }
    }

    /// An executor failure on a job that LOST the process-exit claim must still
    /// publish that job's own logical result.
    ///
    /// Deferring to the process terminal owner is only sound while this job's
    /// settlement is still enrolled in the owner's member list. An `execve`
    /// survivor is removed from that list by `finish_persistent_process_handles`
    /// and never re-enrolled, so the owner's drain never publishes it: the
    /// container's `wait_process_jobs` then waits on an `HvpatchLoopResult` that
    /// no one can ever publish, with an empty kernel graph and idle executors
    /// (the `go build` / `go_types` exit wedge).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn executor_failure_after_a_lost_exit_claim_publishes_its_own_result() {
        let (kernel, _context, state) = typed_completion_fixture(72_461, SyscallDispatcher::new());
        let owner = ThreadId::synthetic_for_tests(72_462);
        assert_eq!(
            kernel
                .clone_admission
                .try_claim_process_exit(owner)
                .expect("sibling claims the process exit")
                .claim,
            ProcessExitClaim::Owner,
        );
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let settlement = job.terminal_settlement.clone();
        let result = settlement.result.clone();
        let completion = settlement.completion();
        assert_ne!(
            kernel
                .clone_admission
                .try_claim_process_exit(job.state.this_tid)
                .expect("loser claim")
                .claim,
            ProcessExitClaim::Owner,
        );

        assert_eq!(
            ProductionHvpatchLoopPoll::after_executor_failure_settlement(
                &mut job,
                "injected executor failure".to_owned(),
            ),
            continuation::ExecutorFailureSettlement::PublishCurrent,
            "a job that cannot prove an owner will publish it must publish itself"
        );

        assert!(
            settlement.is_published(),
            "the lost-claim member left its container job result unpublished"
        );
        assert!(completion.is_finished());
        assert!(
            matches!(result.wait(), Ok(VcpuLoopOutcome::ThreadDone)),
            "Linux terminated this thread at the owner's exit_group: ThreadDone"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn pending_exec_completion_ownership_survives_control_context_failure_without_abort() {
        const CHILD: &str = "CARRICK_PENDING_EXEC_CONTEXT_FAILURE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("runtime unit-test executable"),
            )
            .arg("--exact")
            .arg("vcpu_loop::tests::pending_exec_completion_ownership_survives_control_context_failure_without_abort")
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .expect("run isolated pending-exec context failure");
            assert!(
                output.status.success(),
                "isolated pending-exec context failure did not preserve the exact terminal error:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        for (pid, origin) in [
            (72_431, ExecCompletionOrigin::GuestSyscall),
            (72_432, ExecCompletionOrigin::InternalControl),
        ] {
            let mut case = pending_exec_drain_test_case(pid, origin);
            case.sibling
                .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
                .expect("settle the real pending sibling");
            case.job.state.service_kernel_context = None;
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

            let exit =
                ProductionHvpatchLoopPoll::poll(&mut case.job, &mut case.engine, &mut control);

            assert!(matches!(exit, executor::ExecutorExit::Exited));
            assert_pending_exec_terminal_error(
                &case.job,
                "carrier logical exec lost exact root Kernel context",
            );
            assert!(case.job.state.syscall_completion.is_idle());
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
            assert_eq!(
                case.kernel
                    .clone_admission
                    .try_claim_process_exit(case.job.state.this_tid)
                    .expect("same-owner retry")
                    .claim,
                ProcessExitClaim::Owner,
            );
            assert!(
                case.kernel
                    .clone_admission
                    .close_for_exec(ThreadId::synthetic_for_tests(74_102))
                    .is_err(),
                "terminal ownership must keep exec admission closed"
            );
            assert!(
                case.job
                    .state
                    .finish_authenticated_exec_completion(
                        AuthenticatedExecCompletionOrigin(origin,)
                    )
                    .is_err(),
                "pending exec authority must reject replay after context failure"
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn pending_exec_completion_ownership_is_drop_safe_for_external_settlement_and_unwind() {
        for (pid, origin) in [
            (72_433, ExecCompletionOrigin::GuestSyscall),
            (72_434, ExecCompletionOrigin::InternalControl),
        ] {
            let mut case = pending_exec_drain_test_case(pid, origin);
            case.job
                .terminal_settlement
                .publish_member(Ok(VcpuLoopOutcome::ThreadDone))
                .expect("externally settle the pending exec job");
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

            let exit = case
                .job
                .poll_with_engine(&mut case.engine, &mut control)
                .expect("external settlement must retire the pending exec owner");

            assert!(matches!(exit, executor::ExecutorExit::Exited));
            assert!(matches!(case.job.phase, HvpatchProductionPhase::Complete));
            assert!(case.job.state.syscall_completion.is_idle());
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
            assert!(
                case.job
                    .state
                    .finish_authenticated_exec_completion(
                        AuthenticatedExecCompletionOrigin(origin,)
                    )
                    .is_err(),
                "externally settled pending exec authority must reject replay"
            );
        }

        let case = pending_exec_drain_test_case(72_435, ExecCompletionOrigin::GuestSyscall);
        assert!(
            case.job.state.syscall_completion.is_idle(),
            "pending owner must remove live completion authority from droppable runtime state"
        );
        let kernel = Arc::clone(&case.kernel);
        let returns = Arc::clone(&case.returns);
        let events = Arc::clone(&case.events);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _pending_owner = case.job;
            panic!("exercise pending exec owner unwind");
        }));
        assert!(unwind.is_err());
        let report = kernel.reporter.snapshot();
        assert_eq!(report.summary.syscall_returns_ok, 0);
        assert_eq!(report.summary.syscall_returns_errno, 0);
        assert!(returns.lock().is_empty());
        assert!(events.lock().is_empty());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn production_poll_preserves_immediate_exec_drain_begin_errors_for_both_origins() {
        for (pid, origin, contender_pid) in [
            (72_436, ExecCompletionOrigin::GuestSyscall, 74_130),
            (72_437, ExecCompletionOrigin::InternalControl, 74_131),
        ] {
            let mut case = immediate_production_exec_failure_case(pid, origin, true);
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

            assert_production_exec_terminal_failure(
                &mut case.job,
                &mut case.engine,
                &mut control,
                "HVPatch persistent sibling drain lost exact Kernel thread",
                origin,
                ThreadId::synthetic_for_tests(contender_pid),
            );

            assert_eq!(
                case.job
                    .state
                    .service_kernel_context
                    .as_ref()
                    .expect("restored exact terminal context")
                    .thread()
                    .key(),
                case.context.thread().key(),
            );
            assert_eq!(
                case.preparations.load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert_eq!(case.engine.exec_inventory_arms, 0);
            assert_eq!(case.engine.execve_installs, 0);
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn production_poll_preserves_immediate_exec_suffix_errors_for_both_origins() {
        for (pid, origin, contender_pid) in [
            (72_438, ExecCompletionOrigin::GuestSyscall, 74_132),
            (72_439, ExecCompletionOrigin::InternalControl, 74_133),
        ] {
            let mut case = immediate_production_exec_failure_case(pid, origin, false);
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

            assert_production_exec_terminal_failure(
                &mut case.job,
                &mut case.engine,
                &mut control,
                "exec replacement lost worker-authenticated execution lease",
                origin,
                ThreadId::synthetic_for_tests(contender_pid),
            );

            assert_eq!(
                case.preparations.load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert_eq!(case.engine.exec_inventory_arms, 1);
            assert_eq!(case.engine.execve_installs, 0);
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn production_poll_exec_terminal_context_changes_only_at_kernel_successor_commit() {
        use exec::ExecTerminalContextFailpoint::{
            BeforeKernelCommit, FrameCowBinding, IdentityPublication, InventoryActivation,
            SnapshotPublication, TaskLoadPublication, VvarPublication,
        };

        let points = [
            BeforeKernelCommit,
            TaskLoadPublication,
            SnapshotPublication,
            FrameCowBinding,
            InventoryActivation,
            IdentityPublication,
            VvarPublication,
        ];
        for (case_index, point) in points.into_iter().enumerate() {
            for (origin_index, origin) in [
                ExecCompletionOrigin::GuestSyscall,
                ExecCompletionOrigin::InternalControl,
            ]
            .into_iter()
            .enumerate()
            {
                let pid = 74_200 + (case_index * 2 + origin_index) as i32;
                let mut case =
                    context_boundary_production_exec_failure_case(pid, origin, Some(point));
                let scheduler = case
                    .kernel
                    .hvpatch_runtime
                    .as_ref()
                    .expect("HVPatch runtime")
                    .continuation_services(case.context.kernel())
                    .0;
                let need_resched = std::sync::atomic::AtomicBool::new(false);
                let mut submission = executor::ExecutorSubmissionContext {
                    registration: None,
                    scheduler: &scheduler,
                    publish_test_descendant: &|_, _| unreachable!(),
                    current: None,
                    authority: executor::ExecutionLeaseAuthoritySlot::default(),
                    exec_replacement: None,
                };
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                let expected = format!("injected exec terminal context failure at {point:?}");

                assert_production_exec_terminal_failure(
                    &mut case.job,
                    &mut case.engine,
                    &mut control,
                    &expected,
                    origin,
                    ThreadId::synthetic_for_tests(pid + 2_000),
                );

                let terminal_context = case
                    .job
                    .state
                    .service_kernel_context
                    .as_ref()
                    .expect("terminal path must retain an exact context");
                if point == BeforeKernelCommit {
                    assert_eq!(terminal_context.thread().key(), case.context.thread().key());
                    assert_eq!(
                        terminal_context.shared().mm().id(),
                        case.context.shared().mm().id()
                    );
                    assert!(case.job.state.committed_exec_context_for_test.is_none());
                } else {
                    let successor = case
                        .job
                        .state
                        .committed_exec_context_for_test
                        .as_ref()
                        .expect("post-commit failpoint must observe the Kernel successor");
                    assert_ne!(successor.thread().key(), case.context.thread().key());
                    assert_ne!(
                        successor.shared().mm().id(),
                        case.context.shared().mm().id()
                    );
                    assert_eq!(terminal_context.thread().key(), successor.thread().key());
                    assert_eq!(
                        terminal_context.shared().mm().id(),
                        successor.shared().mm().id()
                    );
                }
                assert_eq!(
                    case.preparations.load(std::sync::atomic::Ordering::SeqCst),
                    1
                );
                assert_no_exec_return_publication(
                    &case.kernel,
                    &case.engine,
                    &case.returns,
                    &case.events,
                );
            }
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn production_poll_exec_failure_at_image_replacement_exits_and_retires_predecessor() {
        for (case_index, origin) in [
            ExecCompletionOrigin::GuestSyscall,
            ExecCompletionOrigin::InternalControl,
        ]
        .into_iter()
        .enumerate()
        {
            let pid = 74_260 + case_index as i32;
            let mut case = context_boundary_production_exec_failure_case(pid, origin, None);
            case.engine.fail_execve_into = Some("injected execve_into failure".to_string());
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let mut control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
            let exit =
                ProductionHvpatchLoopPoll::poll(&mut case.job, &mut case.engine, &mut control);
            let exit =
                finish_terminal_memory_quantum(&mut case.job, &mut case.engine, &mut control, exit);
            assert!(
                matches!(exit, executor::ExecutorExit::Exited),
                "exec failure past no return must exit, got {exit:?}"
            );
            match case.job.terminal_result.as_ref() {
                Some(Ok(VcpuLoopOutcome::ProcessExit(run_result))) => {
                    assert_eq!(run_result.exit_code, 139);
                    assert_eq!(run_result.terminating_signal, Some(11));
                }
                other => panic!("expected SIGSEGV terminal run result, got {other:?}"),
            }
            assert!(matches!(case.job.phase, HvpatchProductionPhase::Complete));
            assert!(submission.exec_replacement.is_none());
            assert_eq!(
                case.engine.terminal_continuation_discards, 1,
                "post-no-return exec failure must discard the dead syscall continuation"
            );

            assert_eq!(
                case.preparations.load(std::sync::atomic::Ordering::SeqCst),
                1
            );
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn production_poll_preserves_successor_context_on_actual_duplicate_replacement_publication() {
        for (case_index, origin) in [
            ExecCompletionOrigin::GuestSyscall,
            ExecCompletionOrigin::InternalControl,
        ]
        .into_iter()
        .enumerate()
        {
            let pid = 74_230 + case_index as i32;
            let mut case = context_boundary_production_exec_failure_case(pid, origin, None);
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };

            let first_exit = {
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                ProductionHvpatchLoopPoll::poll(&mut case.job, &mut case.engine, &mut control)
            };
            assert!(matches!(first_exit, executor::ExecutorExit::Preempted));
            assert!(
                submission.exec_replacement.is_some(),
                "first real exec must occupy the quantum replacement slot"
            );
            assert!(case.job.terminal_result.is_none());
            let first_successor = case
                .job
                .state
                .service_kernel_context
                .as_ref()
                .expect("first exec successor context")
                .retain_exact();
            assert_ne!(first_successor.thread().key(), case.context.thread().key());

            let path = case._executable.path().to_string_lossy().into_owned();
            case.job.state.committed_exec_context_for_test = None;
            case.job.state.exec_terminal_context_failpoint = None;
            match origin {
                ExecCompletionOrigin::GuestSyscall => {
                    install_typed_guest_completion(
                        &case.kernel,
                        &first_successor,
                        &mut case.job.state,
                    );
                }
                ExecCompletionOrigin::InternalControl => {
                    case.job.state.begin_internal_control_exec().unwrap();
                }
            }
            case.job.state.guest_execution = Some(
                case.kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        case.job.state.kernel_thread.as_ref().map(Arc::clone),
                        Arc::clone(&case.job.state.kicker),
                        case.job.state.this_tid,
                        crate::vcpu_loop::test_execution_slot(),
                    )
                    .expect("second exec MM participation"),
            );
            let mut second_engine = CrashCaptureTestEngine::default();
            enable_exec_support_for_test(&mut second_engine, &first_successor, (pid + 100) as u64);
            let exec::ExecvePreparation::Prepared(prepared) = case
                .job
                .state
                .prepare_execve(
                    &case.kernel,
                    &first_successor,
                    &mut second_engine,
                    path.clone(),
                    vec![path.into_bytes()],
                    Vec::new(),
                    origin,
                )
                .expect("second exec preparation")
            else {
                panic!("second exec must reach its destructive suffix")
            };
            let owner = case
                .job
                .state
                .prepared_execve_drain_for_test(
                    *prepared,
                    continuation::ProcessDrain::excluding(
                        continuation::LogicalJobCompletion::pending(),
                        Vec::new(),
                    ),
                )
                .expect("second exec delayed owner");
            case.job.phase = HvpatchProductionPhase::ExecSiblingDrain {
                context: first_successor.retain_exact(),
                owner: Box::new(owner),
            };
            case.engine = second_engine;

            let contender = ThreadId::synthetic_for_tests(pid + 2_000);
            {
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                assert_production_exec_terminal_trap_failure(
                    &mut case.job,
                    &mut case.engine,
                    &mut control,
                    "quantum published more than one exec replacement",
                    origin,
                    contender,
                );
            }

            let successor = case
                .job
                .state
                .committed_exec_context_for_test
                .as_ref()
                .expect("duplicate publication follows the second Kernel successor");
            let terminal_context = case
                .job
                .state
                .service_kernel_context
                .as_ref()
                .expect("duplicate publication terminal context");
            assert_ne!(successor.thread().key(), first_successor.thread().key());
            assert_ne!(
                successor.shared().mm().id(),
                first_successor.shared().mm().id()
            );
            assert_eq!(terminal_context.thread().key(), successor.thread().key());
            assert_eq!(
                terminal_context.shared().mm().id(),
                successor.shared().mm().id()
            );
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn production_poll_terminal_outcome_after_successor_commit_keeps_successor_context() {
        for (case_index, origin) in [
            ExecCompletionOrigin::GuestSyscall,
            ExecCompletionOrigin::InternalControl,
        ]
        .into_iter()
        .enumerate()
        {
            let pid = 74_240 + case_index as i32;
            let mut case = context_boundary_production_exec_failure_case(pid, origin, None);
            case.engine.snapshot_cpu = None;
            let scheduler = case
                .kernel
                .hvpatch_runtime
                .as_ref()
                .expect("HVPatch runtime")
                .continuation_services(case.context.kernel())
                .0;
            let need_resched = std::sync::atomic::AtomicBool::new(false);
            let mut submission = executor::ExecutorSubmissionContext {
                registration: None,
                scheduler: &scheduler,
                publish_test_descendant: &|_, _| unreachable!(),
                current: None,
                authority: executor::ExecutionLeaseAuthoritySlot::default(),
                exec_replacement: None,
            };
            let contender = ThreadId::synthetic_for_tests(pid + 2_000);
            let contender_thread =
                install_exec_terminal_handoff_contender(&case.kernel.clone_admission, contender);
            let exit = {
                let mut control =
                    executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
                let exit =
                    ProductionHvpatchLoopPoll::poll(&mut case.job, &mut case.engine, &mut control);
                finish_terminal_memory_quantum(&mut case.job, &mut case.engine, &mut control, exit)
            };

            assert!(matches!(exit, executor::ExecutorExit::Exited));
            match case.job.terminal_result.as_ref() {
                Some(Ok(VcpuLoopOutcome::ProcessExit(run))) => {
                    assert_eq!(
                        run.terminating_signal,
                        Some(crate::linux_abi::LINUX_SIGSEGV)
                    );
                }
                Some(Ok(_)) => panic!("post-commit exec failure fabricated a non-process exit"),
                Some(Err(error)) => panic!("post-commit terminal outcome was masked: {error:?}"),
                None => panic!("post-commit terminal outcome disappeared"),
            }
            assert!(
                contender_thread
                    .join()
                    .expect("join outcome contender")
                    .is_err()
            );
            assert_eq!(
                case.kernel
                    .clone_admission
                    .try_claim_process_exit(case.job.state.this_tid)
                    .expect("same-owner terminal outcome retry")
                    .claim,
                ProcessExitClaim::Owner
            );
            assert_eq!(
                case.kernel
                    .clone_admission
                    .try_claim_process_exit(contender)
                    .expect("different-owner terminal outcome retry")
                    .claim,
                ProcessExitClaim::AlreadyOwned
            );
            let successor = case
                .job
                .state
                .committed_exec_context_for_test
                .as_ref()
                .expect("snapshot failure follows Kernel successor commit");
            let terminal_context = case
                .job
                .state
                .service_kernel_context
                .as_ref()
                .expect("terminal outcome exact context");
            assert_ne!(successor.thread().key(), case.context.thread().key());
            assert_ne!(
                successor.shared().mm().id(),
                case.context.shared().mm().id()
            );
            assert_eq!(terminal_context.thread().key(), successor.thread().key());
            assert_eq!(
                terminal_context.shared().mm().id(),
                successor.shared().mm().id()
            );
            assert!(case.job.state.syscall_completion.is_idle());
            assert!(
                case.job
                    .state
                    .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(origin))
                    .is_err()
            );
            assert_no_exec_return_publication(
                &case.kernel,
                &case.engine,
                &case.returns,
                &case.events,
            );
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_immediate_guest_exec_drain_begin_error_consumes_origin() {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_425, dispatcher);
        install_typed_guest_completion(&kernel, &context, &mut state);
        state.kernel_thread = None;
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let mut engine = CrashCaptureTestEngine::default();

        let error = job
            .route_outcome(
                &mut engine,
                &mut control,
                execve_test_frame(),
                DispatchOutcome::Execve {
                    path: path.clone(),
                    argv: vec![path.into_bytes()],
                    env: Vec::new(),
                },
            )
            .expect_err("missing Kernel thread must fail real drain begin");

        assert_exact_configuration_error(
            error,
            "HVPatch persistent sibling drain lost exact Kernel thread",
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 0);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert_exact_configuration_error(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(
                    ExecCompletionOrigin::GuestSyscall,
                ))
                .expect_err("authenticated guest origin must be one-shot"),
            "threaded syscall retired without guest completion ownership",
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_immediate_internal_exec_drain_begin_error_consumes_origin() {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_426, dispatcher);
        state.begin_internal_control_exec().unwrap();
        state.kernel_thread = None;
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let work = external_exec_work_for_test(path, &context);
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, Some(work));
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let mut engine = CrashCaptureTestEngine::default();

        let error = job
            .start_external_exec(&mut engine, &mut control)
            .expect_err("missing Kernel thread must fail real internal drain begin");

        assert_exact_configuration_error(
            error,
            "HVPatch persistent sibling drain lost exact Kernel thread",
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 0);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert_exact_configuration_error(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(
                    ExecCompletionOrigin::InternalControl,
                ))
                .expect_err("authenticated internal origin must be one-shot"),
            "internal control exec lost typed ownership",
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_delayed_guest_exec_drain_finish_error_consumes_origin() {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_427, dispatcher);
        install_typed_guest_completion(&kernel, &context, &mut state);
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    state.kernel_thread.as_ref().map(Arc::clone),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("delayed guest exec MM participation"),
        );
        let failing_sibling = process_owner_drain_failure(&state);
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let mut engine = CrashCaptureTestEngine::default();

        let first = job
            .route_outcome(
                &mut engine,
                &mut control,
                execve_test_frame(),
                DispatchOutcome::Execve {
                    path: path.clone(),
                    argv: vec![path.into_bytes()],
                    env: Vec::new(),
                },
            )
            .expect("guest exec must retain its prepared owner while drain is pending");
        assert!(matches!(
            first,
            executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState
            )
        ));
        assert!(matches!(
            job.phase,
            HvpatchProductionPhase::ExecSiblingDrain { .. }
        ));
        failing_sibling.completion().publish();

        assert_production_exec_terminal_failure(
            &mut job,
            &mut engine,
            &mut control,
            "drained-member settlement attempted to replace process-owner outcome",
            ExecCompletionOrigin::GuestSyscall,
            ThreadId::synthetic_for_tests(74_134),
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 0);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert_exact_configuration_error(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(
                    ExecCompletionOrigin::GuestSyscall,
                ))
                .expect_err("delayed guest origin must be one-shot"),
            "threaded syscall retired without guest completion ownership",
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_delayed_internal_exec_drain_finish_error_consumes_origin() {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_428, dispatcher);
        state.begin_internal_control_exec().unwrap();
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    state.kernel_thread.as_ref().map(Arc::clone),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("delayed internal exec MM participation"),
        );
        let failing_sibling = process_owner_drain_failure(&state);
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let work = external_exec_work_for_test(path, &context);
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, Some(work));
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let mut engine = CrashCaptureTestEngine::default();

        let first = job
            .start_external_exec(&mut engine, &mut control)
            .expect("internal exec must retain its prepared owner while drain is pending");
        assert!(matches!(
            first,
            executor::ExecutorExit::Blocked(
                carrick_kernel::kernel::objects::BlockedReason::ChildState
            )
        ));
        assert!(matches!(
            job.phase,
            HvpatchProductionPhase::ExecSiblingDrain { .. }
        ));
        failing_sibling.completion().publish();

        assert_production_exec_terminal_failure(
            &mut job,
            &mut engine,
            &mut control,
            "drained-member settlement attempted to replace process-owner outcome",
            ExecCompletionOrigin::InternalControl,
            ThreadId::synthetic_for_tests(74_135),
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 0);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert_exact_configuration_error(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(
                    ExecCompletionOrigin::InternalControl,
                ))
                .expect_err("delayed internal origin must be one-shot"),
            "internal control exec lost typed ownership",
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_immediate_guest_exec_suffix_error_consumes_origin() {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_405, dispatcher);
        install_typed_guest_completion(&kernel, &context, &mut state);
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, None);
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let frame = carrick_hal::RawSyscall {
            current_guest_sp: None,
            number: carrick_abi::CanonicalNr(221),
            args: [0; 6],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(221),
        };
        let mut engine = CrashCaptureTestEngine::default();

        let error = job
            .route_outcome(
                &mut engine,
                &mut control,
                frame,
                DispatchOutcome::Execve {
                    path: path.clone(),
                    argv: vec![path.into_bytes()],
                    env: Vec::new(),
                },
            )
            .expect_err("missing execution lease must fail the prepared suffix");

        assert_exact_configuration_error(
            error,
            "exec replacement lost worker-authenticated execution lease",
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 1);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert!(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(
                    ExecCompletionOrigin::GuestSyscall,
                ))
                .is_err(),
            "the suffix owner must consume the authenticated origin exactly once"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_immediate_internal_exec_suffix_error_consumes_origin() {
        use carrick_kernel::kernel::control::{
            CarrierExecAdmission, ControlNonce, ExecAttach, ExecCapability, ExecRequest,
            ExecRuntime, ExecStatus,
        };

        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(72_406, dispatcher);
        state.begin_internal_control_exec().unwrap();
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let runtime = ExecRuntime::new(1);
        let capability = ExecCapability::from(ControlNonce::fresh().expect("control nonce"));
        let submit_runtime = runtime.clone();
        let submitted_path = path.clone();
        let submitter = std::thread::spawn(move || {
            submit_runtime.admit(
                capability,
                ExecRequest {
                    argv: vec![submitted_path],
                    env: Vec::new(),
                    workdir: None,
                    user: None,
                    tty: false,
                    attach: ExecAttach::Capture,
                },
            )
        });
        while runtime.query(capability) != ExecStatus::Pending {
            std::thread::yield_now();
        }
        let mut work = loop {
            if let Some(work) = runtime.try_take() {
                break work;
            }
            std::thread::yield_now();
        };
        assert!(work.begin_publication());
        assert!(work.admit(context.task().key().into()));
        assert_eq!(submitter.join().expect("exec submitter"), Ok(capability));
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job =
            suffix_failure_test_job(&kernel, state, HvpatchProductionPhase::Resident, Some(work));
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);
        let mut engine = CrashCaptureTestEngine::default();

        let error = job
            .start_external_exec(&mut engine, &mut control)
            .expect_err("missing execution lease must fail internal prepared suffix");

        assert_exact_configuration_error(
            error,
            "exec replacement lost worker-authenticated execution lease",
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 1);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert!(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(
                    ExecCompletionOrigin::InternalControl,
                ))
                .is_err(),
            "the internal origin must be single-use"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn assert_delayed_exec_suffix_error_consumes_origin(pid: i32, origin: ExecCompletionOrigin) {
        let preparations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(&preparations))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (kernel, context, mut state) = typed_completion_fixture(pid, dispatcher);
        match origin {
            ExecCompletionOrigin::GuestSyscall => {
                install_typed_guest_completion(&kernel, &context, &mut state);
            }
            ExecCompletionOrigin::InternalControl => {
                state.begin_internal_control_exec().unwrap();
            }
        }
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    state.kernel_thread.as_ref().map(Arc::clone),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("delayed exec MM participation"),
        );
        let executable = suffix_failure_test_executable();
        let path = executable.path().to_string_lossy().into_owned();
        let mut engine = CrashCaptureTestEngine::default();
        let exec::ExecvePreparation::Prepared(prepared) = state
            .prepare_execve(
                &kernel,
                &context,
                &mut engine,
                path.clone(),
                vec![path.into_bytes()],
                Vec::new(),
                origin,
            )
            .expect("valid guest exec preparation")
        else {
            panic!("valid guest exec must reach the destructive suffix")
        };
        let completion = continuation::LogicalJobCompletion::pending();
        let owner = state
            .prepared_execve_drain_for_test(
                *prepared,
                continuation::ProcessDrain::excluding(completion.clone(), Vec::new()),
            )
            .expect("test sibling drain must transfer authenticated ownership");
        let phase = HvpatchProductionPhase::ExecSiblingDrain {
            context: context.retain_exact(),
            owner: Box::new(owner),
        };
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let mut job = suffix_failure_test_job(&kernel, state, phase, None);
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

        assert_production_exec_terminal_failure(
            &mut job,
            &mut engine,
            &mut control,
            "exec replacement lost worker-authenticated execution lease",
            origin,
            ThreadId::synthetic_for_tests(pid + 2_000),
        );
        assert_eq!(preparations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine.exec_inventory_arms, 1);
        assert_eq!(engine.execve_installs, 0);
        assert_no_exec_return_publication(&kernel, &engine, &returns, &events);
        assert!(job.state.syscall_completion.is_idle());
        assert!(
            job.state
                .finish_authenticated_exec_completion(AuthenticatedExecCompletionOrigin(origin))
                .is_err(),
            "the delayed suffix must consume its origin exactly once"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn two_task_mm_thread_sibling_sharing_manager_does_not_error() {
        let (kernel, context, state1) = typed_completion_fixture(79_001, SyscallDispatcher::new());
        let mut job1 =
            suffix_failure_test_job(&kernel, state1, HvpatchProductionPhase::Resident, None);

        let mut engine = CrashCaptureTestEngine::default();
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .expect("HVPatch runtime")
            .continuation_services(context.kernel())
            .0;
        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: None,
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut control = executor::HvpatchQuantumControl::for_test(&need_resched, &mut submission);

        // Task 1 of the MM runs and polls.
        let _ = job1.poll_with_engine(&mut engine, &mut control);

        // Task 2 (thread sibling in the same MM) runs and polls with the same engine.
        // Under the old first-poll install, task 2 attempted a second install of the arena source
        // on the shared manager and panicked/errored with "stage-1 table arena source is already installed".
        // Now, arena sources are MM properties installed at MM creation, so sibling task polling does not error.
        let (_, _, state2) = typed_completion_fixture(79_002, SyscallDispatcher::new());
        let mut job2 =
            suffix_failure_test_job(&kernel, state2, HvpatchProductionPhase::Resident, None);
        let _ = job2.poll_with_engine(&mut engine, &mut control);

        // Neither task panicked or attempted a redundant arena source installation.
        assert_eq!(engine.installed_table_arena_sources, 0);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_delayed_guest_and_internal_suffix_errors_consume_origins() {
        for (pid, origin) in [
            (72_407, ExecCompletionOrigin::GuestSyscall),
            (72_408, ExecCompletionOrigin::InternalControl),
        ] {
            assert_delayed_exec_suffix_error_consumes_origin(pid, origin);
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_external_exec_bootstrap_is_tokenless_and_nonpublishing() {
        use carrick_kernel::kernel::control::{
            CarrierExecAdmission, ControlNonce, ExecAttach, ExecCapability, ExecRequest,
            ExecRuntime, ExecStatus,
        };

        let preparation_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let returns = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(
            &preparation_count,
        ))));
        dispatcher.install_observer(Arc::new(CompletionOrderObserver {
            events: Arc::clone(&events),
            returns: Arc::clone(&returns),
        }));
        let (runtime, scheduler, kernel, root, process, root_generation) =
            test_carrier_graph_with_dispatcher!(72_401, dispatcher);
        let root_authority = runtime
            .persistent_bindings()
            .take_submission_authority(root.thread().key(), root_generation)
            .expect("root submission authority");
        let this_tid = ThreadId::synthetic_for_tests(72_401);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());

        let exec_runtime = ExecRuntime::new(1);
        let capability = ExecCapability::from(ControlNonce::fresh().expect("control nonce"));
        let submit_runtime = exec_runtime.clone();
        let submitter = std::thread::spawn(move || {
            submit_runtime.admit(
                capability,
                ExecRequest {
                    argv: vec!["/definitely/missing/external-control-exec".to_owned()],
                    env: Vec::new(),
                    workdir: None,
                    user: None,
                    tty: false,
                    attach: ExecAttach::Capture,
                },
            )
        });
        while exec_runtime.query(capability) != ExecStatus::Pending {
            std::thread::yield_now();
        }
        let work = loop {
            if let Some(work) = exec_runtime.try_take() {
                break work;
            }
            std::thread::yield_now();
        };

        let need_resched = std::sync::atomic::AtomicBool::new(false);
        let mut parent_submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&root_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let mut parent_control =
            executor::HvpatchQuantumControl::for_test(&need_resched, &mut parent_submission);
        let mut memory = Memory::default();
        let prepared = state
            .prepare_in_process_fork(
                &kernel,
                &root,
                &mut memory,
                &mut parent_control,
                &mut FakeBackendOps::default(),
                quiesce::ProcessForkAttempt {
                    request: quiesce::ForkRequest {
                        flags: 0,
                        pidfd_out: None,
                        clone_parent: false,
                        parent_tid_addr: None,
                        child_tid_addr: None,
                        exit_signal: 0,
                        child_stack: 0,
                        vfork: None,
                    },
                    coordinator: None,
                    external_exec: Some(work),
                },
            )
            .expect("actual external exec process-child publication");
        let quiesce::PreparedInProcessFork::Complete(Some(child_pid)) = prepared else {
            panic!("external exec fork must publish one runnable child")
        };
        assert_eq!(submitter.join().expect("exec submitter"), Ok(capability));

        let child_id =
            carrick_personality_linux::identity::task_id_from_linux_pid(child_pid as i32)
                .expect("child task id");
        let child_context = root
            .kernel()
            .context(
                child_id,
                carrick_kernel::kernel::LinuxTid::for_task_leader(child_id),
            )
            .expect("published child context");
        let child_generation = child_context
            .thread()
            .execution_state()
            .generation()
            .expect("published child execution generation");
        let child_binding = runtime
            .persistent_bindings()
            .resolve(child_context.thread().key(), child_generation)
            .expect("active external exec child binding");
        let child_authority = runtime
            .persistent_bindings()
            .take_submission_authority(child_context.thread().key(), child_generation)
            .expect("child submission authority");

        let root_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("root executor");
        let child_executor = scheduler
            .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
            .expect("child executor");
        let root_running = scheduler.take(&root_executor).expect("take queued root");
        assert_eq!(root_running.thread_key(), root.thread().key());
        let mut child_running = scheduler.take(&child_executor).expect("take queued child");
        assert_eq!(child_running.thread_key(), child_context.thread().key());

        let mut engine = CrashCaptureTestEngine::default();
        let mut child_submission = executor::ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &|_, _| unreachable!(),
            current: Some(&child_authority),
            authority: executor::ExecutionLeaseAuthoritySlot::from(Some(
                child_running.take_lease(),
            )),
            exec_replacement: None,
        };
        let exit = {
            let mut child_control =
                executor::HvpatchQuantumControl::for_test(&need_resched, &mut child_submission);
            child_binding
                .quantum()
                .poll_quantum_with_engine(&mut engine, &mut child_control)
        };
        child_running
            .restore_lease(
                child_submission
                    .authority
                    .take_lease()
                    .expect("returned child lease"),
            )
            .expect("restore child lease");
        match exit {
            executor::ExecutorExit::Blocked(reason) => {
                scheduler
                    .settle_blocked(child_running, reason)
                    .expect("settle blocked external exec child");
            }
            executor::ExecutorExit::Exited => scheduler
                .settle_exited(child_running)
                .expect("settle exited external exec child"),
            executor::ExecutorExit::Syscall
            | executor::ExecutorExit::Yielded
            | executor::ExecutorExit::Preempted => scheduler
                .settle_runnable(child_running)
                .expect("settle runnable external exec child"),
            other => panic!("unexpected external exec bootstrap exit: {other:?}"),
        }
        scheduler
            .settle_runnable(root_running)
            .expect("settle untouched root");
        drop(child_authority);
        drop(root_authority);

        assert_eq!(
            preparation_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "bootstrap must consume queued work through start_external_exec"
        );
        assert!(engine.completed_syscalls.is_empty());
        assert!(returns.lock().is_empty());
        assert!(events.lock().is_empty());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_guest_exec_missing_token_is_rejected() {
        let dispatcher = SyscallDispatcher::new();
        let (_runtime, _scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_402, dispatcher);
        let this_tid = ThreadId::synthetic_for_tests(72_402);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        let mut engine = CrashCaptureTestEngine::default();

        let error = match state.prepare_execve(
            &kernel,
            &root,
            &mut engine,
            "/definitely/missing/carrick-exec".to_owned(),
            vec![b"missing".to_vec()],
            Vec::new(),
            ExecCompletionOrigin::GuestSyscall,
        ) {
            Ok(_) => panic!("guest exec without its completion token must fail closed"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("guest exec missing completion token")
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_guest_valid_exec_authenticates_before_preparation() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        let preparation_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.install_observer(Arc::new(ExecPreparationCounter(Arc::clone(
            &preparation_count,
        ))));
        let (kernel, context, mut state) = typed_completion_fixture(72_404, dispatcher);
        let mut executable = tempfile::NamedTempFile::new().expect("synthetic executable");
        executable
            .write_all(&synthetic_elf(183))
            .expect("write synthetic ELF");
        let mut permissions = executable
            .as_file()
            .metadata()
            .expect("synthetic ELF metadata")
            .permissions();
        permissions.set_mode(0o700);
        executable
            .as_file()
            .set_permissions(permissions)
            .expect("mark synthetic ELF executable");
        let path = executable.path().to_string_lossy().into_owned();
        let mut engine = CrashCaptureTestEngine::default();

        let error = match state.prepare_execve(
            &kernel,
            &context,
            &mut engine,
            path.clone(),
            vec![path.into_bytes()],
            Vec::new(),
            ExecCompletionOrigin::GuestSyscall,
        ) {
            Ok(_) => panic!("guest exec without its completion token must fail before preparation"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("guest exec missing completion token")
        );
        assert_eq!(
            preparation_count.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "authentication must precede observer-visible exec preparation"
        );
        assert_eq!(engine.execve_installs, 0);
        assert!(engine.completed_syscalls.is_empty());
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 0);
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_errno, 0);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn typed_completion_ownership_internal_exec_failure_is_tokenless_and_nonpublishing() {
        let dispatcher = SyscallDispatcher::new();
        let (_runtime, _scheduler, kernel, root, process, _generation) =
            test_carrier_graph_with_dispatcher!(72_403, dispatcher);
        let this_tid = ThreadId::synthetic_for_tests(72_403);
        let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
        let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
        let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
            Arc::new(ThreadRegistry::new(this_tid)),
            Arc::new(FutexTable::new()),
            platform,
            platform_factory,
            kernel.process_fork_barrier.clone(),
            kernel.crash_capture.clone(),
            Some(Arc::clone(root.thread())),
            Some(process.pid()),
            root.thread().key().tid,
            kernel.fatal_signal.current_generation(),
            this_tid,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(carrick_hal::GenericVcpuRegistry::new()),
            carrick_hal::InGuestFlag::for_guest_thread(),
            1_000,
        );
        state.service_kernel_context = Some(root.retain_exact());
        state.begin_internal_control_exec().unwrap();
        let mut engine = CrashCaptureTestEngine::default();

        let result = state
            .prepare_execve(
                &kernel,
                &root,
                &mut engine,
                "/definitely/missing/carrick-control-exec".to_owned(),
                vec![b"missing".to_vec()],
                Vec::new(),
                ExecCompletionOrigin::InternalControl,
            )
            .unwrap();
        assert!(matches!(result, exec::ExecvePreparation::Complete(None)));
        assert!(state.syscall_completion.is_idle());
        assert!(engine.completed_syscalls.is_empty());
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_ok, 0);
        assert_eq!(kernel.reporter.snapshot().summary.syscall_returns_errno, 0);
    }

    #[test]
    fn owned_arm_process_return_is_observed_once() {
        use carrick_el1_linux::lifecycle::{
            LifecycleOutcome, LinuxWaitOptions, ProcessNative, ProcessWaitPid,
        };
        use carrick_guest_arch::UserVa;
        use carrick_personality_linux::abi::entry::SyscallResult;
        use std::sync::atomic::Ordering;

        struct NoCpu;
        impl carrick_el1::substrate::sched::ThreadCpu for NoCpu {
            fn save(
                &mut self,
                _: &carrick_el1_abi::TrapFrame,
                _: &mut carrick_el1_abi::Aarch64ParkedContext,
            ) {
                panic!("no scheduler venue")
            }
            fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
                let _ = sp;
                panic!("no scheduler venue")
            }
            fn load(
                &mut self,
                _: &mut carrick_el1_abi::TrapFrame,
                _: &carrick_el1_abi::Aarch64ParkedContext,
            ) {
                panic!("no scheduler venue")
            }
            fn set_translation(&mut self, _: u64, _: u64) {
                panic!("no scheduler venue")
            }
            fn live_ttbr0(&self) -> Option<u64> {
                None
            }
            fn invalidate_asid(&mut self, _: u64) {
                panic!("no scheduler venue")
            }
            fn now(&self) -> u64 {
                panic!("no scheduler venue")
            }
            fn freq(&self) -> u64 {
                panic!("no scheduler venue")
            }
            fn set_timer(&mut self, _: Option<u64>) {
                panic!("no scheduler venue")
            }
            fn send_sgi(&mut self, _: u64) {
                panic!("no scheduler venue")
            }
            fn ack_irq(&mut self) -> u32 {
                panic!("no scheduler venue")
            }
            fn end_irq(&mut self, _: u32) {
                panic!("no scheduler venue")
            }
            fn wait_for_interrupt(&mut self) {
                panic!("no scheduler venue")
            }
            fn spin(&mut self) {
                panic!("no scheduler venue")
            }
            fn own_sgi_target(&self) -> u64 {
                panic!("no scheduler venue")
            }
        }
        struct Venue;
        impl carrick_el1_linux::lifecycle::LifecycleVenue for Venue {
            fn thread<'a>(
                &'a self,
                _: &'a carrick_el1_abi::CurrentTask,
            ) -> Option<carrick_el1_linux::lifecycle::LifecycleThread<'a>> {
                None
            }
            fn born_slot(
                &self,
                _: &carrick_el1_abi::ThreadLifecyclePage,
                _: carrick_el1_abi::EntryRef,
            ) -> Option<&carrick_el1_abi::ThreadControlSlot> {
                None
            }
        }
        struct Owner {
            binding: carrick_el1_abi::ExecutionBinding,
            result: i64,
            calls: usize,
        }
        impl ProcessNative<'_, carrick_el1_abi::Aarch64ParkedContext> for Owner {
            fn wait_guest_copy(
                &mut self,
                _: carrick_core::user_copy::GuestCopyRequest,
            ) -> carrick_personality_linux::lifecycle::LifecycleOutcome {
                panic!("eager test venue cannot suspend guest memory")
            }

            fn is_root_process(&self) -> bool {
                true
            }
            fn binding(&self) -> carrick_el1_abi::ExecutionBinding {
                self.binding
            }
            fn fork(
                &mut self,
                _: carrick_personality_linux::lifecycle::ProcessForkChildTid,
            ) -> LifecycleOutcome {
                self.calls += 1;
                LifecycleOutcome::Returned {
                    result: SyscallResult::new(self.result),
                    work: false,
                }
            }
            fn wait4(
                &mut self,
                _: ProcessWaitPid,
                _: UserVa,
                _: LinuxWaitOptions,
                _: UserVa,
            ) -> LifecycleOutcome {
                self.fork(carrick_personality_linux::lifecycle::ProcessForkChildTid::NONE)
            }
            fn exit_group(&mut self, _: u8) -> LifecycleOutcome {
                panic!("a terminal call does not return")
            }
        }

        // Include the ordinary lifecycle route as well as native fork/wait
        // success and errno returns. No VM, global aperture or replay is used.
        for (number, value, owned, effects) in [
            (172, 1, true, 0),
            (172, 1, false, 0),
            (220, 42, true, 1),
            (220, -11, true, 1),
            (260, 42, true, 1),
            (260, -10, true, 1),
            (435, -38, true, 0),
            (95, -38, true, 0),
        ] {
            let audit = Arc::new(carrick_kernel::observe::AuditObserver::new());
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.install_observer(audit.clone());
            let (kernel, context, mut state) = typed_completion_fixture(72_497, dispatcher);
            let task = carrick_el1_abi::CurrentTask::new();
            task.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(72_497),
                carrick_el1_abi::SnapshotGeneration::from_raw(11),
                5,
            );
            task.mm.key.store(7, Ordering::Relaxed);
            task.mm.thread_generation.store(13, Ordering::Relaxed);
            task.publish_visible_pid(1);
            let mut owner = Owner {
                binding: carrick_el1_linux::common_entry::execution_binding(&task),
                result: value,
                calls: 0,
            };
            let mut frame = carrick_el1_abi::TrapFrame::default();
            frame.x[8] = number;
            frame.x[0] = if number == 220 { 17 } else { 0xfeed };
            let args = carrick_kernel::compat::SyscallArgs::from([frame.x[0], 0, 0, 0, 0, 0]);
            let syscall = PreparedSyscall {
                request: SyscallRequest::new(number, args),
                original_args: args,
            };
            state.syscall_completion =
                SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                    syscall,
                    context.retain_exact(),
                    kernel.dispatcher.observers().cloned(),
                ));
            let route = carrick_el1_linux::dispatch::dispatch_syscall_with_native::<
                _,
                NoCpu,
                carrick_el1::substrate::sched::HardwareUserWord,
                _,
                carrick_el1_abi::Aarch64ParkedContext,
            >(
                &mut frame,
                &carrick_el1_abi::Counters::default(),
                std::slice::from_ref(&task),
                &[],
                &[],
                &[],
                &[],
                &carrick_el1_abi::InotifyNameCache::new(),
                None,
                None,
                Some(&Venue),
                owned.then_some(&mut owner as &mut dyn ProcessNative<'_, _>),
                None,
                None,
                |_| core::ptr::null_mut(),
            );
            let mut engine = CrashCaptureTestEngine::default();
            if route == carrick_personality_linux::dispatch::CompletionRoute::WithWork {
                assert_eq!(
                    task.linux.take_served_boundary(),
                    Some(carrick_el1_abi::ServedBoundary::Completed)
                );
                assert_eq!(task.linux.orig_arg0.load(Ordering::Relaxed), args.0[0]);
                state
                    .complete_returned(&mut engine, &kernel, frame.x[0] as i64)
                    .unwrap();
            }
            let returns: Vec<_> = audit
                .events()
                .into_iter()
                .filter_map(|event| match event {
                    carrick_kernel::observe::AuditEvent::SyscallReturn {
                        syscall_number,
                        outcome,
                        ..
                    } => Some((syscall_number, outcome.value)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                returns.len(),
                1,
                "expected exactly one return event for owned ARM syscall {number}, route={route:?}"
            );
            assert_eq!(returns[0].1, value);
            assert_eq!(returns[0].0, number);
            assert_eq!(owner.calls, effects, "native effect must run exactly once");
            assert_eq!(engine.completed_syscalls, vec![value]);
            assert_eq!(task.linux.take_served_boundary(), None);
            assert!(
                state
                    .complete_returned(&mut engine, &kernel, value)
                    .is_err()
            );
            assert_eq!(
                kernel.reporter.snapshot().summary.syscall_returns_ok
                    + kernel.reporter.snapshot().summary.syscall_returns_errno,
                1
            );
        }
    }

    /// Row 3 at the ARM runtime's threaded service boundary: a stamped
    /// `ExecVenue::Refused` completes `execve` with counted `ENOSYS` before
    /// image replacement, and a subsequent direct service call still works.
    /// EL1 ForwardOriginal/ReplayOriginal and guest register return need a
    /// separate full-path witness (#3572).
    #[test]
    fn refused_exec_venue_counts_enosys_at_threaded_service_boundary() {
        // facts: Siblings, 1 CPU, 1 seat. Policies: KVM ARM's (fork native,
        // exec refused, signals/timers/job control served, host COW/file).
        let facts = (1u64 << 16) | (1 << 8) | 1;
        let kvm_arm = 1u64 | (2 << 4) | (1 << 8) | (1 << 12) | (1 << 16) | (2 << 20) | (2 << 24);
        let native_exec = (kvm_arm & !(0xf << 4)) | (1 << 4);
        let execve = |path: u64| carrick_hal::RawSyscall {
            current_guest_sp: Some(0x80_000),
            number: carrick_abi::syscall::nr::EXECVE,
            args: [path, 0, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::EXECVE.raw()),
        };
        for (pid, policies, refused) in [(72_531, kvm_arm, true), (72_532, native_exec, false)] {
            let (kernel, context, mut state) =
                typed_completion_fixture(pid, SyscallDispatcher::new());
            state.guest_execution = Some(
                kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        Some(Arc::clone(context.thread())),
                        Arc::clone(&state.kicker),
                        state.this_tid,
                        crate::vcpu_loop::test_execution_slot(),
                    )
                    .expect("MM executor admission"),
            );
            let mut engine = CrashCaptureTestEngine::default();
            // A zeroed region is a valid empty zone. The publication shares
            // its mapping with any reader still inside it (#4063).
            let region = carrick_test_support::TestEl1Region::zeroed();
            let host_globals = carrick_test_support::HostGlobalsLease::acquire();
            let published = host_globals.publish_el1_region(region.as_ptr());
            let zone = carrick_el1_abi::zone_tables().expect("recorded region");
            let record =
                carrick_core_abi::carrier_capabilities::CarrierCapabilities::decode_from_wire(
                    facts,
                    1_000_000_007,
                    policies,
                )
                .expect("decodable record");
            assert!(unsafe {
                zone.carrier_capabilities_slot()
                    .publish_carrier_capabilities_unchecked(record)
            });

            // A non-null path the guest never mapped: a served exec reaches
            // its own dispatch and fails there with a different errno.
            let outcome = state
                .service_threaded_syscall(&kernel, &mut engine, execve(0x7fff_0000_1000), None)
                .expect("execve service");
            let counted = |report: &carrick_observability::compat::CompatReport| {
                report
                    .unhandled_syscalls
                    .iter()
                    .chain(&report.deferred_syscalls)
                    .filter(|entry| entry.number == carrick_abi::syscall::nr::EXECVE.raw())
                    .map(|entry| entry.count)
                    .sum::<u64>()
            };
            let enosys = matches!(
                outcome,
                DispatchOutcome::Errno { errno } if errno == carrick_abi::LINUX_ENOSYS
            );
            assert_eq!(
                enosys, refused,
                "execve under policies {policies:#x}: {outcome:?}"
            );
            assert_eq!(
                counted(&kernel.reporter.snapshot()),
                u64::from(refused),
                "the refusal is counted exactly once"
            );
            state.retire_syscall().unwrap();

            if refused {
                // A subsequent direct service call is served normally.
                let getpid = carrick_hal::RawSyscall {
                    current_guest_sp: Some(0x80_000),
                    number: carrick_abi::syscall::nr::GETPID,
                    args: [0; 6],
                    guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                    native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::GETPID.raw()),
                };
                let outcome = state
                    .service_threaded_syscall(&kernel, &mut engine, getpid, None)
                    .expect("getpid service");
                assert!(
                    matches!(outcome, DispatchOutcome::Returned { value } if value > 0),
                    "the subsequent service call is served: {outcome:?}"
                );
                state.retire_syscall().unwrap();
            }
            drop(published);
            drop(region);
        }
    }

    #[test]
    fn el1_served_with_work_maps_negative_result_to_errno_outcome() {
        let (kernel, context, mut state) =
            typed_completion_fixture(72_498, SyscallDispatcher::new());
        state.guest_execution = Some(
            kernel
                .dispatcher
                .enter_mm_executor_for_thread(
                    Some(Arc::clone(context.thread())),
                    Arc::clone(&state.kicker),
                    state.this_tid,
                    crate::vcpu_loop::test_execution_slot(),
                )
                .expect("MM executor admission"),
        );
        let slot = 7;
        let mut engine = CrashCaptureTestEngine {
            mailbox_slot: Some(slot),
            ..Default::default()
        };

        let region = carrick_test_support::TestEl1Region::zeroed();
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let published = host_globals.publish_el1_region(region.as_ptr());

        let offset = carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
            + slot * std::mem::size_of::<carrick_el1_abi::CurrentTask>();
        let current_task = unsafe {
            &*((region.as_ptr() as usize + offset) as *const carrick_el1_abi::CurrentTask)
        };

        // Test 1: negative return value (-22, -EINVAL)
        current_task.linux.record_completed_with_work();
        let frame_err = carrick_hal::RawSyscall {
            current_guest_sp: Some(0x80_000),
            number: carrick_abi::CanonicalNr(carrick_abi::syscall::nr::READ.raw()),
            args: [-22i64 as u64, 0, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::READ.raw()),
        };
        let outcome = state
            .service_threaded_syscall(&kernel, &mut engine, frame_err, None)
            .expect("service negative return");
        match outcome {
            DispatchOutcome::Errno { errno } => {
                assert_eq!(errno.guest_retval(), -22);
            }
            other => panic!("expected DispatchOutcome::Errno, got {other:?}"),
        }
        state.retire_syscall().unwrap();

        // Test 2: non-negative return value (42)
        current_task.linux.record_completed_with_work();
        let frame_ok = carrick_hal::RawSyscall {
            current_guest_sp: Some(0x80_000),
            number: carrick_abi::CanonicalNr(carrick_abi::syscall::nr::READ.raw()),
            args: [42, 0, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(carrick_abi::syscall::nr::READ.raw()),
        };
        let outcome = state
            .service_threaded_syscall(&kernel, &mut engine, frame_ok, None)
            .expect("service positive return");
        match outcome {
            DispatchOutcome::Returned { value } => {
                assert_eq!(value, 42);
            }
            other => panic!("expected DispatchOutcome::Returned, got {other:?}"),
        }
        state.retire_syscall().unwrap();

        // Test 3: wait4(-4, ...) declined and rewound for owed work must
        // resume with no restart (`restart_eligible == false`) and leave no
        // completion token (no fake EINTR return published to observers).
        let neg_four = (-4_i64) as u64;
        current_task.linux.record_rerun_work(neg_four);
        let frame_wait4 = carrick_hal::RawSyscall {
            current_guest_sp: Some(0x80_000),
            number: carrick_abi::CanonicalNr(260),
            args: [neg_four, 0, 0, 0, 0, 0],
            guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
            native_number: carrick_abi::NativeNr(260),
        };
        let _ = state
            .service_threaded_syscall(&kernel, &mut engine, frame_wait4, None)
            .expect("service wait4(-4) rerun boundary");
        assert!(core::mem::take(&mut state.pending_rerun_after_work));
        assert!(
            state.syscall_completion.is_idle(),
            "RerunAfterWork must not mint a completion token or publish a fake return"
        );
        assert_eq!(engine.native_signal_returns, vec![(-4, false)]);
        assert!(engine.completed_syscalls.is_empty());

        drop(published);
        drop(region);
    }

    #[test]
    fn exec_rebinds_executable_thread_births_and_reopens_gate_for_new_image() {
        for (case_index, origin) in [
            ExecCompletionOrigin::GuestSyscall,
            ExecCompletionOrigin::InternalControl,
        ]
        .into_iter()
        .enumerate()
        {
            let pid = 74_800 + (case_index as i32) * 10;
            let (runtime, scheduler, kernel, context, process, _root_generation) =
                test_carrier_graph_with_dispatcher!(pid, SyscallDispatcher::new());
            let wait_service = runtime.continuation_services(context.kernel()).1;
            runtime
                .start_services_transaction(
                    &super::super::wait_wake::PreparedPersistentServices {
                        scheduler: Arc::clone(&scheduler),
                        wait_service,
                    },
                    || Ok(()),
                )
                .expect("publish persistent services");
            let executor = scheduler
                .register_executor(Arc::new(RuntimeTestExecutorKick::default()))
                .expect("post-exec birth witness executor");
            let mut running = scheduler
                .take(&executor)
                .expect("post-exec birth witness runnable root");
            let this_tid = ThreadId::synthetic_for_tests(pid);
            let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
            let platform: Arc<dyn PlatformFutex> = Arc::new(NoopPlatformFutex);
            let platform_factory: PlatformFutexFactory = Arc::new(|_| Arc::new(NoopPlatformFutex));
            let mut state = ThreadRuntimeState::<CrashCaptureTestEngine>::new(
                Arc::new(ThreadRegistry::new(this_tid)),
                Arc::new(FutexTable::new()),
                platform,
                platform_factory,
                kernel.process_fork_barrier.clone(),
                kernel.crash_capture.clone(),
                Some(Arc::clone(context.thread())),
                Some(process.pid()),
                context.thread().key().tid,
                kernel.fatal_signal.current_generation(),
                this_tid,
                Arc::new(Mutex::new(Vec::new())),
                Arc::clone(&kicker),
                carrick_hal::InGuestFlag::for_guest_thread(),
                1_000,
            );
            state.execution_lease.lock().set_lease(running.take_lease());
            state.service_kernel_context = Some(context.retain_exact());
            state.guest_execution = Some(
                kernel
                    .dispatcher
                    .enter_mm_executor_for_thread(
                        Some(Arc::clone(context.thread())),
                        kicker,
                        this_tid,
                        crate::vcpu_loop::test_execution_slot(),
                    )
                    .expect("post-exec birth witness MM participation"),
            );
            let mut initial_state = executor::tests::task_state(&context, 900);
            initial_state.asid_generation = process.asid_generation();
            let carrick_hal::threaded::GuestCpuState::Aarch64V1(initial_cpu) =
                &mut initial_state.cpu
            else {
                unreachable!()
            };
            Arc::make_mut(initial_cpu).asid_generation = process.asid_generation();
            super::super::thread_adoption::bind_test_thread_births(
                &kernel,
                &state,
                &context,
                initial_state,
            )
            .expect("bind initial root executable thread births");
            assert_eq!(
                context.lifecycle_page().gate(),
                carrick_el1_abi::GateState::Open
            );

            match origin {
                ExecCompletionOrigin::GuestSyscall => {
                    install_typed_guest_completion(&kernel, &context, &mut state);
                }
                ExecCompletionOrigin::InternalControl => {
                    state.begin_internal_control_exec().unwrap();
                }
            }
            let mut engine = CrashCaptureTestEngine::default();
            enable_exec_support_for_test(&mut engine, &context, pid as u64);
            let origin_token = state
                .authenticate_exec_completion_origin(origin)
                .expect("authenticate exec completion origin");
            let clone_admission = kernel
                .close_clone_admission_for_exec(state.this_tid)
                .expect("close clone admission for exec");
            let hvpatch_mm_reservation = Some(
                process
                    .reserve_exec_mm_eventual()
                    .expect("reserve exec mm eventual"),
            );
            let image =
                AddressSpace::load_elf_bytes_with_reader_for(&synthetic_elf(183), &|_| None, 183)
                    .expect("production-shaped ELF image");
            let executable = tempfile::NamedTempFile::new().expect("synthetic executable");
            let executable_source =
                carrick_kernel::dispatch::executable_authority::ExecSource::host(
                    executable.reopen().expect("reopen synthetic executable"),
                    "/fixture".to_owned(),
                )
                .expect("synthetic exec source");
            let runtime_region_count = image.regions().len() as u64;
            let runtime_mapped_bytes = image.regions().iter().map(|region| region.len()).sum();
            let prepared = PreparedExecve {
                origin: Some(origin_token),
                image,
                path: "/fixture".to_owned(),
                proc_argv: vec!["/fixture".to_owned()],
                proc_env: Vec::new(),
                executable_source,
                binfmt_argv: None,
                command_line: "/fixture".to_owned(),
                inventory_failure_injection: None,
                hvpatch_mm_reservation,
                terminal_context: Some(context.retain_exact()),
                clone_admission: Some(clone_admission),
                runtime_region_count,
                runtime_mapped_bytes,
                sibling_drain_started: std::time::Instant::now(),
            };
            let finished = state
                .finish_prepared_execve(&kernel, &mut engine, prepared)
                .expect("finish prepared execve");
            assert!(finished.outcome.is_none());

            let successor = state
                .service_kernel_context
                .as_ref()
                .expect("committed exec successor context")
                .retain_exact();
            assert_ne!(successor.shared().mm().id(), context.shared().mm().id());
            assert_eq!(
                successor.lifecycle_page().gate(),
                carrick_el1_abi::GateState::Open,
                "post-exec image must reopen thread birth gate through the shared birth-binding owner"
            );

            let thread_plan = carrick_kernel::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES
                    | carrick_abi::LinuxCloneFlags::FS,
            )
            .expect("thread clone plan");
            let first_child = successor
                .kernel()
                .reserve_thread_clone(&successor, thread_plan, None)
                .expect("reserve post-exec thread clone")
                .prepare(ThreadId::synthetic_for_tests(pid + 1))
                .expect("prepare post-exec thread clone")
                .commit_for_el1()
                .expect("first post-exec thread spawn must succeed and prime EL1 birth pool")
                .into_context()
                .expect("post-exec thread child context");
            assert_eq!(first_child.task().key(), successor.task().key());
            assert_eq!(first_child.shared().mm().id(), successor.shared().mm().id());
            assert_eq!(
                successor
                    .kernel()
                    .standing_thread_identities(successor.task().key().id)
                    .len(),
                4,
                "first post-exec host thread clone must replenish standing EL1 birth pool for the replacement image"
            );
            let claim = successor
                .lifecycle_page()
                .claim_any()
                .expect("post-exec EL1 birth pool must be claimable");
            successor.lifecycle_page().unclaim(claim).unwrap();
            scheduler.close();
        }
    }
}
