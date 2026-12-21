//! Typed syscall copyout: prepare every user output before the first side
//! effect, commit it after.
//!
//! An admitted EL1 owner may refuse a host copyout transiently: its editor is
//! busy with a sibling thread's edit (`OwnerWait`), the page needs a physical
//! grant or COW (`Supply`), or a retained writer must drain (`Physical`). Each
//! refusal asks the runtime to park and redispatch the saved syscall, so it is
//! only correct while the handler has done nothing irrevocable. A direct
//! `write_bytes` after side effects can only lower that refusal to EFAULT on a
//! valid pointer (#708, #711).
//!
//! This module makes the order a type: [`prepare`] is the only step that can
//! ask for a retry, and it returns a [`PreparedCopyout`] that borrows the
//! memory until [`PreparedCopyout::commit`]. A prepared permit cannot suspend.
//! On the legacy venue preparation costs nothing and the commit is the
//! existing direct write.
//!
//! An invalid pointer is not a retry: on both venues it surfaces at the
//! commit as [`CopyoutFault`] (EFAULT), after the side effect, which is where
//! Linux reports it (`pipe2` creates and then frees its files). Only a
//! retryable owner wait refuses preparation.
//!
//! The order relative to side effects is the handler's obligation: call
//! `prepare` before creating or installing anything, and treat a
//! [`CopyoutRefusal`] as "return now". Consuming syscalls require retained
//! operation authority; bounded array consumers reserve their whole-record
//! destination before dequeuing.
//! Side-effect-free handlers (stat, clock reads) may prepare immediately
//! before committing.

use carrick_abi::{KernelAbi, LINUX_EFAULT};
use carrick_guest_mem::{
    CurrentMmMemory, GuestVa, GuestWriteRange, PreparedGuestWrite, UserMemoryVenue,
};

use super::{DispatchError, DispatchOutcome};
use crate::kernel::KernelContext;
pub(crate) type OwnerEffect =
    carrick_core::cancellation::ProcessEffect<crate::kernel::objects::ThreadLifecycleLease>;

pub(crate) fn admit_effect(context: &KernelContext) -> Result<OwnerEffect, CopyoutRefusal> {
    use crate::kernel::continuation::OwnerWaitCancellation;
    use carrick_core::cancellation::ProcessCancellation;
    OwnerEffect::acquire(context.lifecycle_page()).map_err(|cause| {
        let reason = if context.thread().control_slot().native_signal_owner() {
            OwnerWaitCancellation::NativeFatal
        } else {
            match cause {
                ProcessCancellation::FatalSignal => OwnerWaitCancellation::Carrier,
                ProcessCancellation::GroupExit | ProcessCancellation::Exec => {
                    OwnerWaitCancellation::GroupExit
                }
            }
        };
        CopyoutRefusal(Box::new(DispatchOutcome::OwnerCancelled(reason)))
    })
}

/// The largest total output one copyout prepares: one owner portal permit.
/// Fixed records are checked at compile time; variable outputs must clamp
/// their capacity before preparing.
pub(crate) const COPYOUT_MAX_BYTES: usize = carrick_el1_abi::MM_PORTAL_MAX_BYTES as usize;

/// One guest output: an address and the most bytes the handler may commit
/// there. A zero capacity names no output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UserSlot {
    address: u64,
    capacity: usize,
}

impl UserSlot {
    pub(crate) const fn new(address: u64, capacity: usize) -> Self {
        Self { address, capacity }
    }

    /// The exact Linux wire size of one `T` at `address`.
    pub(crate) const fn of<T: KernelAbi>(address: u64) -> Self {
        Self::new(address, T::ABI_SIZE)
    }

    /// An optional out-parameter: a NULL pointer names no output.
    pub(crate) const fn optional(address: u64, capacity: usize) -> Option<Self> {
        if address == 0 {
            None
        } else {
            Some(Self::new(address, capacity))
        }
    }

    pub(crate) const fn guest_address(self) -> GuestVa {
        GuestVa::new(self.address)
    }

    pub(crate) const fn capacity(self) -> usize {
        self.capacity
    }
}

/// Typed owner-memory action extracted from a [`DispatchOutcome`],
/// [`carrick_guest_mem::MemoryError`], or [`carrick_guest_mem::MemoryPrepareError`].
///
/// This is the single canonical representation of the three retryable
/// owner-memory dependencies (`Supply`, `Wait`, `PhysicalWait`) plus the
/// byte progress already committed before the dependency stopped the call
/// (#3948). Shared kernel lowering produces it across both ISAs, and the
/// persistent runtime loop services all three actions through `owner_wait`
/// rather than matching `DispatchOutcome::*` variants inline.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "an owner-memory action must be serviced or parked before resuming the syscall"]
pub enum OwnerMemoryAction {
    Supply {
        request: carrick_guest_mem::MemorySupplyRequest,
        committed: u64,
    },
    Wait {
        wait: carrick_el1_abi::PortalOwnerWait,
        committed: u64,
    },
    PhysicalWait {
        wait: carrick_guest_mem::OwnedMemoryWait,
        committed: u64,
    },
}

impl OwnerMemoryAction {
    /// Bytes already committed before this dependency stopped the operation.
    pub const fn committed(&self) -> u64 {
        match self {
            Self::Supply { committed, .. }
            | Self::Wait { committed, .. }
            | Self::PhysicalWait { committed, .. } => *committed,
        }
    }

    /// Lower a typed read dependency into its canonical owner-memory action.
    /// Metadata supply requests always normalize to an owner metadata wait.
    pub fn from_read_wait(wait: carrick_guest_mem::MemoryReadWait) -> Self {
        use carrick_guest_mem::{MemoryReadWait, MemorySupplyRequest};
        match wait {
            MemoryReadWait::Owner(wait) => Self::Wait { wait, committed: 0 },
            MemoryReadWait::Physical(wait) => Self::PhysicalWait { wait, committed: 0 },
            MemoryReadWait::Supply(MemorySupplyRequest::Metadata { observed, .. }) => Self::Wait {
                wait: observed,
                committed: 0,
            },
            MemoryReadWait::Supply(request) => Self::Supply {
                request,
                committed: 0,
            },
        }
    }

    /// Lower a retryable memory error into its canonical owner-memory action;
    /// non-retryable errors (`OutOfBounds`, `HostMap`, `Unsupported`, etc.)
    /// return `None`.
    pub fn from_memory_error(error: carrick_guest_mem::MemoryError) -> Option<Self> {
        use carrick_guest_mem::{MemoryError, MemorySupplyRequest};
        let action = match error {
            MemoryError::ReadSuspended(suspension) => Self::from_read_wait(suspension.wait),
            MemoryError::OwnerWait(wait) => Self::Wait { wait, committed: 0 },
            MemoryError::Physical(wait) => Self::PhysicalWait { wait, committed: 0 },
            MemoryError::Supply(request) => match *request {
                MemorySupplyRequest::Metadata { observed, .. } => Self::Wait {
                    wait: observed,
                    committed: 0,
                },
                request => Self::Supply {
                    request,
                    committed: 0,
                },
            },
            _ => return None,
        };
        Some(action)
    }

    /// Lower a prepared-write refusal into its canonical owner-memory action.
    /// Returns `None` for a guest write fault (after firing the internal write
    /// fault probe); panics via `carrick_fatal!` on permit-limit violations.
    pub fn from_prepare_error(error: carrick_guest_mem::MemoryPrepareError) -> Option<Self> {
        crate::el1_delegation::owner_prepare_refusal(error)
            .into_owner_memory_action()
            .ok()
    }

    /// Convert back into the corresponding [`DispatchOutcome`] variant.
    pub fn into_dispatch_outcome(self) -> DispatchOutcome {
        match self {
            Self::Supply { request, committed } => {
                DispatchOutcome::OwnerMemorySupply { request, committed }
            }
            Self::Wait { wait, committed } => DispatchOutcome::OwnerMemoryWait { wait, committed },
            Self::PhysicalWait { wait, committed } => {
                DispatchOutcome::OwnerPhysicalWait { wait, committed }
            }
        }
    }
}

/// Retained copy-in or output operation extracted from a suspended
/// [`DispatchOutcome`] (`OutputSuspended`, `WriteCopyInSuspended`,
/// `PipeReadSuspended`, or `SleepCopyInSuspended`) (#3948).
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a suspended owner operation must be resumed or cancelled after its wait settles"]
pub enum SuspendedOwnerOperation {
    Output(Box<crate::kernel::continuation::output::RetainedOutputCompletion>),
    PreparedWrite(Box<super::OwnedWriteCopyIn>),
    PipeRead(Box<super::SuspendedPipeRead>),
    Sleep(Box<super::OwnedSleepCopyIn>),
}

/// One suspended copy-in or output operation split out of a [`DispatchOutcome`]
/// together with the canonical [`OwnerMemoryAction`] that must settle before
/// resuming it (#3948).
///
/// Fields are private so external crates cannot pair an arbitrary wait action
/// with an unrelated retained operation, and every suspended-outcome wrapper
/// constructor (including
/// [`SuspendedOutputCompletion`](crate::kernel::continuation::output::SuspendedOutputCompletion))
/// is private to `carrick-kernel`, so only kernel suspension sites can mint a
/// pair that [`DispatchOutcome::split_suspended_owner`] accepts.
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::SuspendedOwnerRoute;
///
/// fn forge(route: SuspendedOwnerRoute) {
///     let (action, operation) = route.into_parts();
///     let _ = SuspendedOwnerRoute { action, operation };
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::SuspendedOwnerRoute;
///
/// fn mutate(route: &mut SuspendedOwnerRoute) {
///     let _ = &mut route.action;
/// }
/// ```
///
/// ```compile_fail,E0624
/// #![forbid(unsafe_code)]
/// use carrick_kernel::dispatch::{DispatchOutcome, SuspendedOwnerRoute};
/// use carrick_kernel::kernel::continuation::output::SuspendedOutputCompletion as Output;
///
/// pub fn mispair(a: Output, b: Output) -> SuspendedOwnerRoute {
///     let (operation, _) = a.into_parts();
///     let (_, wait) = b.into_parts();
///     DispatchOutcome::OutputSuspended(Box::new(Output::new(operation, wait)))
///         .split_suspended_owner()
///         .unwrap()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a split suspended owner operation must settle its wait action before resuming"]
pub struct SuspendedOwnerRoute {
    action: OwnerMemoryAction,
    operation: SuspendedOwnerOperation,
}

impl SuspendedOwnerRoute {
    /// The canonical owner-memory wait/supply action that must settle first.
    pub fn action(&self) -> &OwnerMemoryAction {
        &self.action
    }

    /// The retained copy-in or output operation waiting to resume.
    pub fn operation(&self) -> &SuspendedOwnerOperation {
        &self.operation
    }

    /// Consume the route into its canonical wait action and retained operation.
    pub fn into_parts(self) -> (OwnerMemoryAction, SuspendedOwnerOperation) {
        (self.action, self.operation)
    }
}

/// Typed retryable contention extracted from a [`DispatchOutcome`] (#3948).
///
/// Contention is "not now", never an errno and never fatal: every variant
/// retains the exact lock wait, owner-memory dependency, or suspended copy-in/
/// output operation that must settle before resuming the syscall.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "retryable dispatch contention must settle its dependency, never surface as an errno"]
pub enum DispatchContention {
    /// Another party holds an IPC readiness-lane lock; enroll on its release
    /// and resume the exact retained operation.
    IpcLock(Box<crate::kernel::continuation::ipc_lock::RetainedIpcLockOperation>),
    /// An owner-memory supply, owner wait, or physical wait plus any already-
    /// committed byte progress.
    OwnerMemory(OwnerMemoryAction),
    /// A suspended copy-in or output operation paired with its canonical
    /// owner-memory wait action.
    SuspendedOwner(SuspendedOwnerRoute),
}

/// Failure when advancing, applying, or finalizing an [`OwnerReadProgress`]
/// accumulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerReadProgressError {
    /// Adding committed bytes overflowed `u64`.
    ProgressOverflow,
    /// Adding the accumulated prefix to a syscall's `Returned` count overflowed `i64`.
    ReturnOverflow,
    /// Non-zero owner-read progress was attached to a syscall other than `read`
    /// or `pread64`.
    UnsupportedSyscall(u64),
    /// Advancing the guest destination VA by the accumulated prefix overflowed `u64`.
    BufferVaOverflow,
    /// Subtracting the accumulated prefix from the remaining count underflowed `u64`.
    CountUnderflow,
    /// Advancing the `pread64` file offset by the accumulated prefix overflowed `u64`.
    PreadOffsetOverflow,
}

impl std::fmt::Display for OwnerReadProgressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProgressOverflow => f.write_str("owner read progress overflow"),
            Self::ReturnOverflow => f.write_str("owner read return overflow"),
            Self::UnsupportedSyscall(number) => {
                write!(
                    f,
                    "owner read progress belongs to unsupported syscall {number}"
                )
            }
            Self::BufferVaOverflow => f.write_str("owner read VA overflow"),
            Self::CountUnderflow => f.write_str("owner read count overflow"),
            Self::PreadOffsetOverflow => f.write_str("owner pread offset overflow"),
        }
    }
}

impl std::error::Error for OwnerReadProgressError {}

impl From<OwnerReadProgressError> for crate::run_result::RuntimeError {
    fn from(error: OwnerReadProgressError) -> Self {
        Self::Configuration(error.to_string())
    }
}

/// Accumulated committed-byte prefix for a regular-file `read` or `pread64`
/// syscall across retryable owner-memory waits (#3948).
///
/// The committed count is private so callers can only advance it through
/// checked arithmetic and consume it through validated return finalization.
///
/// ```compile_fail,E0451
/// use carrick_kernel::dispatch::OwnerReadProgress;
///
/// let _ = OwnerReadProgress { committed: 1 };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_kernel::dispatch::OwnerReadProgress;
///
/// let mut progress = OwnerReadProgress::new();
/// progress.committed = 1;
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnerReadProgress {
    committed: u64,
}

impl OwnerReadProgress {
    /// Start an empty prefix accumulator (zero bytes committed).
    pub const fn new() -> Self {
        Self { committed: 0 }
    }

    /// Bytes accumulated so far.
    pub const fn committed(&self) -> u64 {
        self.committed
    }

    /// Whether any prefix bytes have already been committed.
    pub const fn has_progress(&self) -> bool {
        self.committed > 0
    }

    /// Validate adding `committed` bytes without mutating `self`.
    pub fn checked_add(self, committed: u64) -> Result<Self, OwnerReadProgressError> {
        let committed = self
            .committed
            .checked_add(committed)
            .ok_or(OwnerReadProgressError::ProgressOverflow)?;
        Ok(Self { committed })
    }

    /// Validate adding `action.committed()` without mutating `self`.
    pub fn checked_add_action(
        self,
        action: &OwnerMemoryAction,
    ) -> Result<Self, OwnerReadProgressError> {
        self.checked_add(action.committed())
    }

    /// Reset accumulated progress to zero when retiring or cancelling the syscall.
    pub fn reset(&mut self) {
        self.committed = 0;
    }

    /// Advance a redispatched `read` or `pread64` request by this accumulated
    /// prefix. Validates the syscall number and every argument arithmetic bound
    /// before mutating `request`, so a refusal leaves `request` byte-identical.
    pub fn adjust_redispatch_request(
        &self,
        request: &mut super::SyscallRequest,
    ) -> Result<(), OwnerReadProgressError> {
        if self.committed == 0 {
            return Ok(());
        }
        let progress = self.committed;
        let number = request.number;
        if number != carrick_abi::syscall::nr::READ && number != carrick_abi::syscall::nr::PREAD64 {
            return Err(OwnerReadProgressError::UnsupportedSyscall(number.raw()));
        }
        let next_va = request.args.0[1]
            .checked_add(progress)
            .ok_or(OwnerReadProgressError::BufferVaOverflow)?;
        let next_count = request.args.0[2]
            .checked_sub(progress)
            .ok_or(OwnerReadProgressError::CountUnderflow)?;
        let next_offset = if number == carrick_abi::syscall::nr::PREAD64 {
            Some(
                request.args.0[3]
                    .checked_add(progress)
                    .ok_or(OwnerReadProgressError::PreadOffsetOverflow)?,
            )
        } else {
            None
        };
        request.args.0[1] = next_va;
        request.args.0[2] = next_count;
        if let Some(offset) = next_offset {
            request.args.0[3] = offset;
        }
        Ok(())
    }

    /// Fold a post-wait [`DispatchOutcome`] against this accumulated prefix:
    /// when bytes were already committed (`self.has_progress()`) and the
    /// remainder fails with `DispatchOutcome::Errno`, rewrite to
    /// `DispatchOutcome::Returned { value: 0 }` so the syscall reports its real
    /// committed prefix rather than discarding bytes already copied.
    ///
    /// When `self.committed == 0`, or for any non-`Errno` outcome, `outcome` is
    /// returned untouched.
    pub fn fold_errno_with_prefix(&self, outcome: DispatchOutcome) -> DispatchOutcome {
        if self.committed > 0 && matches!(outcome, DispatchOutcome::Errno { .. }) {
            // A later page fault does not undo bytes already copied from a
            // regular file. The prefix is the one syscall's real result.
            DispatchOutcome::Returned { value: 0 }
        } else {
            outcome
        }
    }

    /// Consume the accumulated prefix and add it to the final syscall return
    /// `value`, validating `i64` bounds before clearing `self`.
    pub fn take_and_add_return(&mut self, value: i64) -> Result<i64, OwnerReadProgressError> {
        let total = i64::try_from(self.committed)
            .ok()
            .and_then(|prefix| value.checked_add(prefix))
            .ok_or(OwnerReadProgressError::ReturnOverflow)?;
        self.committed = 0;
        Ok(total)
    }
}

/// A retryable owner refusal: the editor is busy, or the output needs physical
/// supply or a retained writer to drain. Nothing was written; the handler
/// returns this outcome before its first side effect and the runtime parks,
/// serves the dependency and redispatches the saved syscall.
///
/// Boxed: a refusal is the rare path, and the outcome is large.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a refused copyout must be returned before any side effect"]
pub(crate) struct CopyoutRefusal(Box<DispatchOutcome>);

impl DispatchOutcome {
    /// Split a suspended copy-in or output outcome (`OutputSuspended`,
    /// `WriteCopyInSuspended`, `PipeReadSuspended`, `SleepCopyInSuspended`)
    /// into its canonical [`OwnerMemoryAction`] and [`SuspendedOwnerOperation`],
    /// leaving every other outcome untouched in `Err(self)`.
    ///
    /// `OutputSuspended` consumes its wait receipt via `into_parts()` so the
    /// retained output operation never holds a duplicate memory dependency.
    #[allow(clippy::result_large_err)]
    pub fn split_suspended_owner(self) -> Result<SuspendedOwnerRoute, Self> {
        let (wait, operation) = match self {
            Self::OutputSuspended(pending) => {
                let (operation, wait) = pending.into_parts();
                (wait, SuspendedOwnerOperation::Output(Box::new(operation)))
            }
            Self::WriteCopyInSuspended(pending) => (
                pending.wait().clone(),
                SuspendedOwnerOperation::PreparedWrite(pending),
            ),
            Self::PipeReadSuspended(pending) => (
                pending.wait().clone(),
                SuspendedOwnerOperation::PipeRead(pending),
            ),
            Self::SleepCopyInSuspended(pending) => (
                pending.wait().clone(),
                SuspendedOwnerOperation::Sleep(pending),
            ),
            other => return Err(other),
        };
        Ok(SuspendedOwnerRoute {
            action: OwnerMemoryAction::from_read_wait(wait),
            operation,
        })
    }

    /// Extract a retained IPC lock contention operation (`IpcLockContended`),
    /// leaving every other outcome untouched in `Err(self)`.
    #[allow(clippy::result_large_err)]
    pub fn into_ipc_lock_contention(
        self,
    ) -> Result<Box<crate::kernel::continuation::ipc_lock::RetainedIpcLockOperation>, Self> {
        match self {
            Self::IpcLockContended(pending) => Ok(pending),
            other => Err(other),
        }
    }

    /// Extract an owner-memory dependency action (`OwnerMemorySupply`,
    /// `OwnerMemoryWait`, or `OwnerPhysicalWait`) from this outcome, leaving
    /// every other outcome untouched in `Err(self)`.
    #[allow(clippy::result_large_err)]
    pub fn into_owner_memory_action(self) -> Result<OwnerMemoryAction, Self> {
        match self {
            Self::OwnerMemorySupply { request, committed } => {
                Ok(OwnerMemoryAction::Supply { request, committed })
            }
            Self::OwnerMemoryWait { wait, committed } => {
                Ok(OwnerMemoryAction::Wait { wait, committed })
            }
            Self::OwnerPhysicalWait { wait, committed } => {
                Ok(OwnerMemoryAction::PhysicalWait { wait, committed })
            }
            other => Err(other),
        }
    }

    /// Extract an immediate effect-admission cancellation (`OwnerCancelled`),
    /// leaving every other outcome untouched in `Err(self)`.
    #[allow(clippy::result_large_err)]
    pub fn into_owner_cancellation(
        self,
    ) -> Result<crate::kernel::continuation::OwnerWaitCancellation, Self> {
        match self {
            Self::OwnerCancelled(cancellation) => Ok(cancellation),
            other => Err(other),
        }
    }

    /// Classify any retryable contention outcome (`IpcLockContended`,
    /// `OwnerMemorySupply` / `OwnerMemoryWait` / `OwnerPhysicalWait`, or
    /// suspended copy-in/output) into a single [`DispatchContention`], leaving
    /// non-contention outcomes untouched in `Err(self)`.
    #[allow(clippy::result_large_err)]
    pub fn into_contention(self) -> Result<DispatchContention, Self> {
        let other = match self.into_ipc_lock_contention() {
            Ok(pending) => return Ok(DispatchContention::IpcLock(pending)),
            Err(other) => other,
        };
        let other = match other.into_owner_memory_action() {
            Ok(action) => return Ok(DispatchContention::OwnerMemory(action)),
            Err(other) => other,
        };
        match other.split_suspended_owner() {
            Ok(route) => Ok(DispatchContention::SuspendedOwner(route)),
            Err(other) => Err(other),
        }
    }

    /// Preserve the owner preparation verdict across runtime copyout boundaries.
    pub fn from_owner_memory_prepare_error(error: carrick_guest_mem::MemoryPrepareError) -> Self {
        crate::el1_delegation::owner_prepare_refusal(error)
    }

    /// A typed read dependency always has a canonical suspension outcome.
    pub fn from_owner_memory_read_wait(wait: carrick_guest_mem::MemoryReadWait) -> Self {
        OwnerMemoryAction::from_read_wait(wait).into_dispatch_outcome()
    }

    /// Convert a retryable owner memory refusal into the canonical dispatch
    /// outcome that parks or supplies the dependency before redispatching.
    pub fn from_owner_memory_error(error: carrick_guest_mem::MemoryError) -> Option<Self> {
        OwnerMemoryAction::from_memory_error(error).map(OwnerMemoryAction::into_dispatch_outcome)
    }
}

impl CopyoutRefusal {
    pub(crate) fn retain(
        self,
        operation: crate::kernel::continuation::output::RetainedOutputCompletion,
    ) -> DispatchOutcome {
        use carrick_guest_mem::MemoryReadWait;
        let wait = match self.into_outcome().into_owner_memory_action() {
            Ok(OwnerMemoryAction::Wait { wait, .. }) => MemoryReadWait::Owner(wait),
            Ok(OwnerMemoryAction::Supply { request, .. }) => MemoryReadWait::Supply(request),
            Ok(OwnerMemoryAction::PhysicalWait { wait, .. }) => MemoryReadWait::Physical(wait),
            Err(other) => return other,
        };
        operation.suspend(wait)
    }

    pub(crate) fn into_outcome(self) -> DispatchOutcome {
        *self.0
    }

    pub(crate) fn from_read_error(error: carrick_guest_mem::MemoryError) -> Option<Self> {
        DispatchOutcome::from_owner_memory_error(error).map(|outcome| Self(Box::new(outcome)))
    }

    pub(crate) fn owner_wait(wait: carrick_el1_abi::PortalOwnerWait) -> Self {
        Self(Box::new(DispatchOutcome::OwnerMemoryWait {
            wait,
            committed: 0,
        }))
    }
}

impl From<CopyoutRefusal> for DispatchOutcome {
    fn from(refusal: CopyoutRefusal) -> Self {
        refusal.into_outcome()
    }
}

/// Read a 4-byte guest length (`socklen_t`) before any side effect: a
/// transient owner read suspension returns [`CopyoutRefusal`] so the runtime
/// parks and retries, while an invalid pointer returns [`CopyoutFault`].
pub(crate) fn read_u32_before_effects(
    memory: &impl CurrentMmMemory,
    address: u64,
) -> Result<Result<u32, CopyoutFault>, CopyoutRefusal> {
    if address == 0 {
        return Ok(Err(CopyoutFault));
    }
    match memory.read_bytes(address, 4) {
        Ok(bytes) => Ok(Ok(u32::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        Err(error) => match CopyoutRefusal::from_read_error(error) {
            Some(refusal) => Err(refusal),
            None => Ok(Err(CopyoutFault)),
        },
    }
}

/// A commit hit an invalid guest pointer: EFAULT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CopyoutFault;

impl CopyoutFault {
    pub(crate) fn outcome(self) -> DispatchOutcome {
        DispatchOutcome::errno(LINUX_EFAULT)
    }
}

impl From<CopyoutFault> for DispatchError {
    fn from(_: CopyoutFault) -> Self {
        DispatchError::Errno(LINUX_EFAULT)
    }
}

enum Venue<'m, M: CurrentMmMemory> {
    Owner {
        permit: Option<Box<dyn PreparedGuestWrite + 'm>>,
        valid_present: usize,
        faulted: bool,
    },
    Legacy(&'m mut M),
}

/// Destination authority for up to `N` outputs, obtained before any side
/// effect. It borrows the memory until it is committed or dropped; dropping it
/// unused cancels the owner permit.
pub(crate) type PreparedCopyout<'m, M, const N: usize> =
    PreparedOutputs<'m, M, [Option<UserSlot>; N]>;
pub(crate) type PreparedVectorCopyout<'m, M> = PreparedOutputs<'m, M, Vec<Option<UserSlot>>>;

#[must_use = "a prepared copyout writes nothing until it is committed"]
pub(crate) struct PreparedOutputs<'m, M: CurrentMmMemory, S> {
    slots: S,
    secured_until: usize,
    venue: Venue<'m, M>,
    effect: Option<OwnerEffect>,
}

#[derive(Clone, Copy)]
enum FaultPrefixPolicy {
    FixedRecords,
    Stream,
}
impl FaultPrefixPolicy {
    fn smaller(self, prefix: usize) -> usize {
        match self {
            Self::FixedRecords => prefix - 1,
            Self::Stream => prefix / 2,
        }
    }
}
#[derive(Clone, Copy)]
enum CommitScope {
    AllOutputs,
    SecuredPrefix,
}

/// Prepare every output of one syscall. `None` slots (a NULL optional
/// pointer) and zero-capacity slots write nothing.
pub(crate) fn prepare<'m, M: CurrentMmMemory, const N: usize>(
    context: &KernelContext,
    memory: &'m mut M,
    slots: [Option<UserSlot>; N],
) -> Result<PreparedCopyout<'m, M, N>, CopyoutRefusal> {
    prepare_outputs(
        context,
        memory,
        slots,
        |empty, _| [empty; N],
        FaultPrefixPolicy::FixedRecords,
    )
}

/// Secure a stream's scattered output before taking its consuming source lock.
/// A real fault selects a geometrically bounded valid prefix; valid ranges
/// need one preparation, independent of vector population.
pub(crate) fn prepare_vector<'m, M: CurrentMmMemory>(
    context: &KernelContext,
    memory: &'m mut M,
    slots: Vec<Option<UserSlot>>,
) -> Result<PreparedVectorCopyout<'m, M>, CopyoutRefusal> {
    prepare_outputs(
        context,
        memory,
        slots,
        |empty, count| vec![empty; count],
        FaultPrefixPolicy::Stream,
    )
}

fn prepare_outputs<'m, M, S, R>(
    context: &KernelContext,
    memory: &'m mut M,
    slots: S,
    ranges: impl FnOnce(GuestWriteRange, usize) -> R,
    fault_prefix: FaultPrefixPolicy,
) -> Result<PreparedOutputs<'m, M, S>, CopyoutRefusal>
where
    M: CurrentMmMemory,
    S: AsRef<[Option<UserSlot>]> + AsMut<[Option<UserSlot>]>,
    R: AsMut<[GuestWriteRange]>,
{
    let owner = memory.user_memory_venue() == UserMemoryVenue::Owner;
    let mut output = prepare_memory(memory, slots, ranges, fault_prefix)?;
    if owner {
        output.effect = Some(admit_effect(context)?);
    }
    Ok(output)
}

fn prepare_memory<M, S, R>(
    memory: &mut M,
    mut slots: S,
    ranges: impl FnOnce(GuestWriteRange, usize) -> R,
    fault_prefix: FaultPrefixPolicy,
) -> Result<PreparedOutputs<'_, M, S>, CopyoutRefusal>
where
    M: CurrentMmMemory,
    S: AsRef<[Option<UserSlot>]> + AsMut<[Option<UserSlot>]>,
    R: AsMut<[GuestWriteRange]>,
{
    for slot in slots.as_mut() {
        *slot = slot.filter(|slot| slot.capacity > 0);
    }
    // The legacy venue has no permit and prepares nothing: a guest-sized
    // output commits exactly as the direct write it replaces and never meets
    // the owner bound below.
    if memory.user_memory_venue() == UserMemoryVenue::Legacy {
        return Ok(PreparedOutputs {
            slots,
            secured_until: 0,
            effect: None,
            venue: Venue::Legacy(memory),
        });
    }
    let Some(empty) = GuestWriteRange::new(GuestVa::new(0), 0) else {
        return Ok(PreparedOutputs {
            slots,
            secured_until: 0,
            effect: None,
            venue: Venue::Owner {
                permit: None,
                valid_present: 0,
                faulted: true,
            },
        });
    };
    let mut ranges = ranges(empty, slots.as_ref().len());
    let ranges = ranges.as_mut();
    let mut count = 0usize;
    let mut total = 0usize;
    let mut faulted = false;
    for slot in slots.as_ref().iter().flatten() {
        let Some(next_total) = total.checked_add(slot.capacity) else {
            debug_assert!(false, "owner copyout overflows permit size");
            faulted = true;
            break;
        };
        if next_total > COPYOUT_MAX_BYTES {
            // Owner capacities are fixed records (checked at compile time) or
            // carrick-sized values, so no guest length reaches this. A larger permit would be refused as a Limit,
            // which the owner refusal path treats as fatal; report EFAULT at
            // the commit instead and never abort the carrier.
            debug_assert!(
                false,
                "owner copyout exceeds one permit: {next_total} bytes"
            );
            faulted = true;
            break;
        }
        let Some(range) = GuestWriteRange::new(GuestVa::new(slot.address), slot.capacity) else {
            faulted = true;
            break;
        };
        ranges[count] = range;
        count += 1;
        total = next_total;
    }
    if count == 0 {
        return Ok(PreparedOutputs {
            slots,
            secured_until: 0,
            effect: None,
            venue: Venue::Owner {
                permit: None,
                valid_present: 0,
                faulted,
            },
        });
    }
    // Preserve sequential valid-prefix writes when a later slot is invalid:
    // if preparing the full prefix faults (`EFAULT`), step back to the longest
    // valid prefix so earlier slots still commit before reporting `EFAULT`,
    // matching the legacy venue and Linux (`wait4`, `gettimeofday`, `sockaddr`,
    // `getsockopt`). Stream windows reduce geometrically to bound fault work.
    // Any transient refusal returns immediately before effects.
    let memory_ptr: *mut M = memory;
    let mut prefix = count;
    while prefix > 0 {
        // SAFETY: NLL Problem Case #3 workaround: on `Err`, `prepare_write`
        // drops its borrow of `*memory` before returning `Err`, so no borrow
        // escapes a failed iteration; on `Ok`, the function returns immediately
        // with the single active `PreparedGuestWrite` tied to `'m`.
        let attempt = unsafe { &mut *memory_ptr }.prepare_write(&ranges[..prefix]);
        match attempt {
            Ok(permit) => {
                return Ok(PreparedOutputs {
                    secured_until: slots
                        .as_ref()
                        .iter()
                        .enumerate()
                        .filter(|(_, slot)| slot.is_some())
                        .take(prefix)
                        .map(|(index, _)| index + 1)
                        .last()
                        .unwrap_or(0),
                    slots,
                    effect: None,
                    venue: Venue::Owner {
                        permit: Some(permit),
                        valid_present: prefix,
                        faulted,
                    },
                });
            }
            Err(error) => match crate::el1_delegation::owner_prepare_refusal(error) {
                outcome if outcome == DispatchOutcome::errno(LINUX_EFAULT) => {
                    faulted = true;
                    prefix = fault_prefix.smaller(prefix);
                }
                outcome => return Err(CopyoutRefusal(Box::new(outcome))),
            },
        }
    }
    Ok(PreparedOutputs {
        slots,
        secured_until: 0,
        effect: None,
        venue: Venue::Owner {
            permit: None,
            valid_present: 0,
            faulted: true,
        },
    })
}

impl<M: CurrentMmMemory, S: AsRef<[Option<UserSlot>]>> PreparedOutputs<'_, M, S> {
    pub(crate) fn slot(&self, index: usize) -> Option<UserSlot> {
        self.slots.as_ref().get(index).copied().flatten()
    }
    /// The prepared capacity of output `index` (0 for an absent slot).
    pub(crate) fn capacity(&self, index: usize) -> usize {
        self.slots
            .as_ref()
            .get(index)
            .copied()
            .flatten()
            .map_or(0, UserSlot::capacity)
    }

    /// Capacity already secured for a consuming operation. A faulted owner
    /// slot accepts no bytes: the source must not consume on a failed copy.
    pub(crate) fn secured_capacity(&self, index: usize) -> usize {
        match &self.venue {
            Venue::Owner { .. } => {
                if index >= self.secured_until {
                    0
                } else {
                    self.capacity(index)
                }
            }
            Venue::Legacy(_) => self.capacity(index),
        }
    }

    /// Release an unused destination while retaining metadata-effect custody.
    /// EOF and would-block never access the destination, even if it is invalid.
    pub(crate) fn cancel_retaining(mut self) -> Option<OwnerEffect> {
        self.effect.take()
    }
}

impl<M: CurrentMmMemory, const N: usize> PreparedOutputs<'_, M, [Option<UserSlot>; N]> {
    /// Keep effect custody through metadata publication following copyout.
    pub(crate) fn commit_retaining(
        mut self,
        outputs: [&[u8]; N],
    ) -> (Result<(), CopyoutFault>, Option<OwnerEffect>) {
        let effect = self.effect.take();
        (self.commit(outputs), effect)
    }
    pub(crate) fn commit(self, outputs: [&[u8]; N]) -> Result<(), CopyoutFault> {
        let mut present = [&[] as &[u8]; N];
        self.commit_outputs(&outputs, &mut present, CommitScope::AllOutputs)
    }
}

impl<M: CurrentMmMemory> PreparedOutputs<'_, M, Vec<Option<UserSlot>>> {
    /// A consuming stream supplies only bytes within secured capacities.
    /// A later bad range cannot turn a delivered prefix into EFAULT.
    pub(crate) fn commit_prefix_retaining(
        mut self,
        outputs: &[&[u8]],
    ) -> (Result<(), CopyoutFault>, Option<OwnerEffect>) {
        let effect = self.effect.take();
        let mut present = vec![&[] as &[u8]; self.slots.len()];
        (
            self.commit_outputs(outputs, &mut present, CommitScope::SecuredPrefix),
            effect,
        )
    }
}

impl<M: CurrentMmMemory, S: AsRef<[Option<UserSlot>]>> PreparedOutputs<'_, M, S> {
    fn commit_outputs<'b>(
        self,
        outputs: &[&'b [u8]],
        present: &mut [&'b [u8]],
        scope: CommitScope,
    ) -> Result<(), CopyoutFault> {
        if outputs.len() != self.slots.as_ref().len() || present.len() < outputs.len() {
            return Err(CopyoutFault);
        }
        if matches!(scope, CommitScope::SecuredPrefix)
            && outputs
                .iter()
                .enumerate()
                .any(|(index, output)| output.len() > self.secured_capacity(index))
        {
            return Err(CopyoutFault);
        }
        for (slot, output) in self.slots.as_ref().iter().zip(outputs.iter().copied()) {
            let Some(capacity) = slot.map(UserSlot::capacity) else {
                continue;
            };
            if output.len() > capacity {
                // A handler bug, never guest-sized: write nothing and report
                // EFAULT rather than overrun the prepared range.
                debug_assert!(
                    false,
                    "copyout output of {} bytes exceeds its prepared {capacity}",
                    output.len()
                );
                return Err(CopyoutFault);
            }
        }
        match self.venue {
            Venue::Owner {
                permit,
                valid_present,
                faulted,
            } => {
                if let Some(permit) = permit {
                    let mut count = 0;
                    for (slot, output) in self.slots.as_ref().iter().zip(outputs.iter().copied()) {
                        if slot.is_some() {
                            if count == valid_present {
                                break;
                            }
                            present[count] = output;
                            count += 1;
                        }
                    }
                    permit.commit(&present[..count]);
                }
                if faulted && matches!(scope, CommitScope::AllOutputs) {
                    Err(CopyoutFault)
                } else {
                    Ok(())
                }
            }
            Venue::Legacy(memory) => {
                for (slot, output) in self.slots.as_ref().iter().zip(outputs.iter().copied()) {
                    if let Some(slot) = slot
                        && !output.is_empty()
                    {
                        memory
                            .write_bytes(slot.address, output)
                            .map_err(|_| CopyoutFault)?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// A bounded destination for whole records. The secured capacity is the
/// consumption budget; no source may be advanced beyond it.
pub(crate) struct PreparedArrayOut<'m, M: CurrentMmMemory> {
    inner: PreparedCopyout<'m, M, 1>,
    records: usize,
}

impl<M: CurrentMmMemory> PreparedArrayOut<'_, M> {
    pub(crate) fn records(&self) -> usize {
        self.records
    }

    pub(crate) fn commit(self, bytes: &[u8]) -> Result<(), CopyoutFault> {
        self.commit_retaining(bytes).0
    }

    /// Keep cancellation custody through source/cursor publication after copyout.
    pub(crate) fn commit_retaining(
        self,
        bytes: &[u8],
    ) -> (Result<(), CopyoutFault>, Option<OwnerEffect>) {
        if bytes.is_empty() {
            return (Ok(()), self.inner.cancel_retaining());
        }
        self.inner.commit_retaining([bytes])
    }
}

/// Secure a writable whole-record prefix, bounded by one portal.
/// Valid destinations require one prepare. Real faults reduce the attempted
/// window geometrically. Retain the first valid permit: releasing it to probe
/// again would cache stale authority if a sibling changes the mapping.
/// Transient refusals escape immediately, including during prefix selection.
pub(crate) fn prepare_array<'m, M: CurrentMmMemory>(
    context: &KernelContext,
    memory: &'m mut M,
    address: GuestVa,
    records: usize,
    record_size: usize,
) -> Result<PreparedArrayOut<'m, M>, CopyoutRefusal> {
    let address = address.raw();
    assert!((1..=COPYOUT_MAX_BYTES).contains(&record_size));
    let mut records = records.min(COPYOUT_MAX_BYTES / record_size);
    // Each failed probe drops its borrow before the next attempt. Only the
    // final successful permit escapes, exactly as in `prepare_memory`.
    let memory_ptr: *mut M = memory;
    loop {
        // SAFETY: previous probes are dropped before another borrow; returning
        // transfers the sole live borrow to the returned prepared destination.
        let memory = unsafe { &mut *memory_ptr };
        let legacy_valid = if memory.user_memory_venue() == UserMemoryVenue::Legacy {
            memory
                .guest_range_is_writable(address, records * record_size)
                .map_err(CopyoutRefusal::owner_wait)?
        } else {
            true
        };
        let out = prepare(
            context,
            memory,
            [Some(UserSlot::new(address, records * record_size))],
        )?;
        if records == 0 || (legacy_valid && out.secured_capacity(0) == records * record_size) {
            return Ok(PreparedArrayOut {
                inner: out,
                records,
            });
        }
        drop(out);
        records /= 2;
    }
}

/// Copy bytes from a side-effect-free query, preserving transient refusals.
pub(crate) fn copyout_bytes(
    context: &KernelContext,
    memory: &mut impl CurrentMmMemory,
    address: GuestVa,
    bytes: &[u8],
    success: DispatchOutcome,
) -> DispatchOutcome {
    let address = address.raw();
    for (index, chunk) in bytes.chunks(COPYOUT_MAX_BYTES).enumerate() {
        let Some(address) = address.checked_add((index * COPYOUT_MAX_BYTES) as u64) else {
            return CopyoutFault.outcome();
        };
        let out = match prepare(context, memory, [Some(UserSlot::new(address, chunk.len()))]) {
            Ok(out) => out,
            Err(refusal) => return refusal.into_outcome(),
        };
        if let Err(fault) = out.commit([chunk]) {
            return fault.outcome();
        }
    }
    success
}

/// One typed output record: exactly `T::ABI_SIZE` bytes at a guest address.
pub(crate) struct UserOut<T: KernelAbi> {
    slot: UserSlot,
    _record: core::marker::PhantomData<fn(&T)>,
}

impl<T: KernelAbi> UserOut<T> {
    pub(crate) const fn new(address: u64) -> Self {
        const {
            assert!(T::ABI_SIZE <= COPYOUT_MAX_BYTES);
        }
        Self {
            slot: UserSlot::of::<T>(address),
            _record: core::marker::PhantomData,
        }
    }

    pub(crate) fn prepare<'m, M: CurrentMmMemory>(
        self,
        context: &KernelContext,
        memory: &'m mut M,
    ) -> Result<PreparedOut<'m, M, T>, CopyoutRefusal> {
        Ok(PreparedOut {
            inner: prepare(context, memory, [Some(self.slot)])?,
            _record: core::marker::PhantomData,
        })
    }
}

/// A prepared [`UserOut`]: commit the record after side effects.
#[must_use = "a prepared copyout writes nothing until it is committed"]
pub(crate) struct PreparedOut<'m, M: CurrentMmMemory, T: KernelAbi> {
    inner: PreparedCopyout<'m, M, 1>,
    _record: core::marker::PhantomData<fn(&T)>,
}

impl<M: CurrentMmMemory, T: KernelAbi> PreparedOut<'_, M, T> {
    pub(crate) fn commit(self, value: &T) -> Result<(), CopyoutFault> {
        self.inner.commit([value.abi_bytes()])
    }

    /// Commit, then report `success`; a legacy fault reports EFAULT.
    pub(crate) fn commit_returning(self, value: &T, success: DispatchOutcome) -> DispatchOutcome {
        match self.commit(value) {
            Ok(()) => success,
            Err(fault) => fault.outcome(),
        }
    }
}

/// Prepare and commit one record from a handler with nothing irrevocable
/// behind it: a refusal or fault is the whole syscall's answer.
pub(crate) fn copyout_record<T: KernelAbi>(
    context: &KernelContext,
    memory: &mut impl CurrentMmMemory,
    address: u64,
    value: &T,
    success: DispatchOutcome,
) -> DispatchOutcome {
    match UserOut::<T>::new(address).prepare(context, memory) {
        Ok(out) => out.commit_returning(value, success),
        Err(refusal) => refusal.into_outcome(),
    }
}

/// An admitted-owner test memory that, like `Aarch64EngineCore`, routes every
/// user write through one prepared permit, and refuses the first prepare with
/// an Editor `OwnerWait`. An unmigrated direct write therefore sees the
/// refusal as a `MemoryError` and lowers it to EFAULT, which is the defect;
/// a migrated handler reports the wait, writes nothing and retries cleanly.
#[cfg(test)]
pub(crate) mod owner_fixture {
    use super::super::LinearMemory;
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{
        CurrentMmMemory, GuestMemory, GuestVa, GuestWriteRange, MemoryError, MemoryPrepareError,
        PreparedGuestWrite, UserMemoryVenue,
    };
    use std::num::NonZeroU64;

    pub(crate) fn editor_wait() -> PortalOwnerWait {
        // SAFETY: the fixture models the exact admitted owner whose editor a
        // sibling's edit holds at this revision.
        unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    ReservationMm::new(2).unwrap(),
                    NonZeroU64::new(3).unwrap(),
                ),
                PortalWaitCause::Editor,
                7,
            )
        }
    }

    pub(crate) struct OwnerRefusingMemory {
        pub(crate) inner: LinearMemory,
        refuse: Option<PortalOwnerWait>,
        refuse_after: usize,
        supply: Option<carrick_guest_mem::MemorySupplyRequest>,
        refuse_read: std::cell::Cell<Option<PortalOwnerWait>>,
        readonly: Vec<(u64, usize)>,
        pub(crate) prepares: usize,
        pub(crate) reads: std::cell::Cell<usize>,
        pub(crate) resumes: std::cell::Cell<usize>,
        pub(crate) commits: Vec<(u64, Vec<u8>)>,
    }

    impl OwnerRefusingMemory {
        /// Every byte starts as `fill` so an untouched output is visible.
        pub(crate) fn new(base: u64, len: usize, fill: u8) -> Self {
            Self {
                inner: LinearMemory::new(base, vec![fill; len]),
                refuse: None,
                refuse_after: 0,
                supply: None,
                refuse_read: std::cell::Cell::new(None),
                readonly: Vec::new(),
                prepares: 0,
                reads: std::cell::Cell::new(0),
                resumes: std::cell::Cell::new(0),
                commits: Vec::new(),
            }
        }

        /// Refuse the next prepare with an Editor wait.
        pub(crate) fn refuse_next(&mut self) -> PortalOwnerWait {
            self.refuse_after_prepares(0)
        }

        /// Refuse after `count` further preparation calls, for multi-window copies.
        pub(crate) fn refuse_after_prepares(&mut self, count: usize) -> PortalOwnerWait {
            let wait = editor_wait();
            self.refuse = Some(wait);
            self.refuse_after = count;
            wait
        }

        /// Model first-touch backing supply for an untouched private page.
        pub(crate) fn refuse_next_supply_grant(
            &mut self,
        ) -> carrick_guest_mem::MemorySupplyRequest {
            let request = carrick_guest_mem::MemorySupplyRequest::Grant(
                carrick_el1_abi::PortalGrantWindow::decode([
                    1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
                ])
                .unwrap(),
            );
            self.supply = Some(request);
            request
        }

        /// Refuse the next guest read with an Editor wait.
        pub(crate) fn refuse_next_read(&self) -> PortalOwnerWait {
            let wait = editor_wait();
            self.refuse_read.set(Some(wait));
            wait
        }

        /// Mark `[address, address + len)` readable but not writable (`PROT_READ`).
        pub(crate) fn protect_readonly(&mut self, address: u64, len: usize) {
            self.readonly.push((address, len));
        }

        /// Write fixture input without consuming a refusal.
        pub(crate) fn seed(&mut self, address: u64, bytes: &[u8]) {
            self.inner.write_bytes_raw(address, bytes).unwrap();
        }
    }

    struct Permit<'a> {
        memory: &'a mut LinearMemory,
        ranges: Vec<GuestWriteRange>,
        commits: &'a mut Vec<(u64, Vec<u8>)>,
    }

    impl PreparedGuestWrite for Permit<'_> {
        fn commit(self: Box<Self>, outputs: &[&[u8]]) {
            assert_eq!(outputs.len(), self.ranges.len(), "one prefix per range");
            for (range, output) in self.ranges.iter().zip(outputs) {
                assert!(output.len() <= range.len(), "prefix exceeds its range");
                self.commits.push((range.address().raw(), output.to_vec()));
                self.memory
                    .write_bytes_raw(range.address().raw(), output)
                    .expect("prepared range is inside the fixture");
            }
        }
    }

    impl GuestMemory for OwnerRefusingMemory {
        fn atomic_load_user_u32(&self, address: u64) -> Result<u32, MemoryError> {
            self.reads.set(self.reads.get() + 1);
            if let Some(wait) = self.refuse_read.take() {
                return Err(MemoryError::ReadSuspended(Box::new(
                    carrick_guest_mem::MemoryReadSuspension {
                        wait: carrick_guest_mem::MemoryReadWait::Owner(wait),
                        continuation: carrick_guest_mem::OwnedReadContinuation::new((address, 4)),
                    },
                )));
            }
            self.inner.atomic_load_user_u32(address)
        }

        fn atomic_compare_exchange_user_u32(
            &mut self,
            address: u64,
            expected: u32,
            desired: u32,
        ) -> Result<u32, MemoryError> {
            self.prepares += 1;
            if self.refuse_after != 0 {
                self.refuse_after -= 1;
            } else if let Some(wait) = self.refuse.take() {
                return Err(MemoryError::OwnerWait(wait));
            }
            if let Some(request) = self.supply.take() {
                return Err(MemoryError::Supply(Box::new(request)));
            }
            match self.guest_range_is_writable(address, 4) {
                Ok(true) => {}
                Ok(false) => return Err(MemoryError::OutOfBounds { address, length: 4 }),
                Err(wait) => return Err(MemoryError::OwnerWait(wait)),
            }
            self.inner
                .atomic_compare_exchange_user_u32(address, expected, desired)
        }

        fn user_memory_venue(&self) -> UserMemoryVenue {
            UserMemoryVenue::Owner
        }

        fn prepare_write(
            &mut self,
            ranges: &[GuestWriteRange],
        ) -> Result<Box<dyn PreparedGuestWrite + '_>, MemoryPrepareError> {
            self.prepares += 1;
            if self.refuse_after != 0 {
                self.refuse_after -= 1;
            } else if let Some(wait) = self.refuse.take() {
                return Err(MemoryPrepareError::OwnerWait(wait));
            }
            if let Some(request) = self.supply.take() {
                return Err(MemoryPrepareError::Supply(request));
            }
            for range in ranges {
                match self.guest_range_is_writable(range.address().raw(), range.len()) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(MemoryPrepareError::Fault(MemoryError::OutOfBounds {
                            address: range.address().raw(),
                            length: range.len(),
                        }));
                    }
                    Err(wait) => return Err(MemoryPrepareError::OwnerWait(wait)),
                }
            }
            Ok(Box::new(Permit {
                memory: &mut self.inner,
                ranges: ranges.to_vec(),
                commits: &mut self.commits,
            }))
        }

        fn guest_range_is_writable(
            &self,
            address: u64,
            length: usize,
        ) -> Result<bool, carrick_el1_abi::PortalOwnerWait> {
            if !self.inner.guest_range_is_writable(address, length)? {
                return Ok(false);
            }
            let Some(end) = address.checked_add(length as u64) else {
                return Ok(false);
            };
            Ok(!self.readonly.iter().any(|&(ro_addr, ro_len)| {
                let ro_end = ro_addr.saturating_add(ro_len as u64);
                address < ro_end && ro_addr < end
            }))
        }

        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            self.reads.set(self.reads.get() + 1);
            if let Some(wait) = self.refuse_read.take() {
                return Err(MemoryError::ReadSuspended(Box::new(
                    carrick_guest_mem::MemoryReadSuspension {
                        wait: carrick_guest_mem::MemoryReadWait::Owner(wait),
                        continuation: carrick_guest_mem::OwnedReadContinuation::new((
                            address, length,
                        )),
                    },
                )));
            }
            self.inner.read_bytes_raw(address, length)
        }

        fn resume_read(
            &self,
            continuation: carrick_guest_mem::OwnedReadContinuation,
        ) -> Result<Vec<u8>, MemoryError> {
            self.resumes.set(self.resumes.get() + 1);
            let (address, length) = continuation
                .take::<(u64, usize)>()
                .expect("fixture read continuation belongs to this memory");
            self.read_bytes_raw(address, length)
        }

        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            let range = GuestWriteRange::new(GuestVa::new(address), bytes.len()).ok_or(
                MemoryError::OutOfBounds {
                    address,
                    length: bytes.len(),
                },
            )?;
            match self.prepare_write(&[range]) {
                Ok(permit) => {
                    permit.commit(&[bytes]);
                    Ok(())
                }
                Err(MemoryPrepareError::OwnerWait(wait)) => Err(MemoryError::OwnerWait(wait)),
                Err(MemoryPrepareError::Fault(error)) => Err(error),
                Err(MemoryPrepareError::Supply(request)) => {
                    Err(MemoryError::Supply(Box::new(request)))
                }
                Err(_) => Err(MemoryError::Unsupported),
            }
        }
    }

    impl CurrentMmMemory for OwnerRefusingMemory {}
}

#[cfg(test)]
mod tests {
    use super::owner_fixture::OwnerRefusingMemory;
    use super::{
        COPYOUT_MAX_BYTES, CopyoutFault, CurrentMmMemory, DispatchOutcome, GuestVa,
        GuestWriteRange, KernelAbi, PreparedGuestWrite, UserMemoryVenue, UserOut, UserSlot,
        prepare, prepare_array,
    };
    use crate::dispatch::LinearMemory;
    use carrick_abi::LinuxTimespec;
    use carrick_guest_mem::GuestMemory;

    const BASE: u64 = 0x1_0000;

    fn context() -> crate::kernel::KernelContext {
        crate::dispatch::SyscallDispatcher::new()
            .capture_one_task_context()
            .unwrap()
    }

    #[test]
    fn s1_array_keeps_first_valid_permit_across_mapping_changes() {
        struct ShrinkingMemory(OwnerRefusingMemory);
        impl GuestMemory for ShrinkingMemory {
            fn user_memory_venue(&self) -> UserMemoryVenue {
                UserMemoryVenue::Owner
            }
            fn prepare_write(
                &mut self,
                ranges: &[GuestWriteRange],
            ) -> Result<Box<dyn PreparedGuestWrite + '_>, carrick_guest_mem::MemoryPrepareError>
            {
                assert!(
                    self.0.prepares < 12,
                    "prefix selection must not revisit released authority indefinitely"
                );
                if self.0.prepares >= 2 {
                    // An editor retires the previously valid prefix after its
                    // permit was released to probe a larger destination.
                    self.0.protect_readonly(BASE, 64);
                }
                self.0.prepare_write(ranges)
            }
            fn read_bytes_raw(
                &self,
                address: u64,
                length: usize,
            ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
                self.0.read_bytes_raw(address, length)
            }
            fn write_bytes_raw(
                &mut self,
                address: u64,
                bytes: &[u8],
            ) -> Result<(), carrick_guest_mem::MemoryError> {
                self.0.write_bytes_raw(address, bytes)
            }
        }
        impl CurrentMmMemory for ShrinkingMemory {}
        let mut memory = ShrinkingMemory(OwnerRefusingMemory::new(BASE, 64, 0xa5));
        let out = prepare_array(&context(), &mut memory, GuestVa::new(BASE), 8, 16).unwrap();
        assert_eq!(out.records(), 4);
        out.commit(&[7; 64]).unwrap();
        assert_eq!(
            memory.0.prepares, 2,
            "retain the first valid permit instead of releasing it to probe again"
        );
    }

    #[test]
    fn s1_arrays_secure_only_whole_records_and_bound_preparation_work() {
        for size in [12, 16, 32, 128] {
            let mut memory = OwnerRefusingMemory::new(BASE, COPYOUT_MAX_BYTES * 2, 0xa5);
            let out = prepare_array(
                &context(),
                &mut memory,
                GuestVa::new(BASE),
                usize::MAX,
                size,
            )
            .unwrap();
            assert_eq!(out.records(), COPYOUT_MAX_BYTES / size);
            out.commit(&vec![7; (COPYOUT_MAX_BYTES / size) * size])
                .unwrap();
            assert_eq!(
                memory.prepares, 1,
                "valid bounded window uses exactly one permit"
            );
            let mut memory = OwnerRefusingMemory::new(BASE, COPYOUT_MAX_BYTES, 0xa5);
            memory.protect_readonly(BASE + (3 * size) as u64, COPYOUT_MAX_BYTES - 3 * size);
            let out = prepare_array(
                &context(),
                &mut memory,
                GuestVa::new(BASE),
                usize::MAX,
                size,
            )
            .unwrap();
            assert_eq!(out.records(), 2);
            out.commit(&vec![7; 2 * size]).unwrap();
            assert!(
                memory.prepares <= 12,
                "fault selection is logarithmic in the bounded record count"
            );
            assert_eq!(
                memory
                    .inner
                    .read_bytes(BASE + (3 * size) as u64, size)
                    .unwrap(),
                vec![0xa5; size]
            );
        }
    }

    #[test]
    fn s1_arrays_preserve_empty_and_faulted_destinations() {
        let mut memory = OwnerRefusingMemory::new(BASE, 128, 0xa5);
        let _ = memory.refuse_next();
        prepare_array(&context(), &mut memory, GuestVa::new(0), 0, 128)
            .unwrap()
            .commit(&[])
            .unwrap();
        assert_eq!(memory.prepares, 0);
        // The zero-output reservation did not consume the refusal.
        assert!(prepare_array(&context(), &mut memory, GuestVa::new(BASE), 1, 128).is_err());
        let out =
            prepare_array(&context(), &mut memory, GuestVa::new(BASE + 0x2000), 1, 128).unwrap();
        assert_eq!(out.records(), 0);
        out.commit(&[]).unwrap();
        let mut legacy = LinearMemory::new(BASE, vec![0; 128]);
        let out =
            prepare_array(&context(), &mut legacy, GuestVa::new(BASE + 0x2000), 1, 128).unwrap();
        assert_eq!(out.records(), 0);
    }

    #[test]
    fn owner_refusal_is_the_wait_outcome_and_writes_nothing() {
        let mut memory = OwnerRefusingMemory::new(BASE, 0x1000, 0xa5);
        let wait = memory.refuse_next();
        let refused = UserOut::<LinuxTimespec>::new(BASE + 0x10)
            .prepare(&context(), &mut memory)
            .err()
            .expect("first prepare is refused");
        assert_eq!(
            refused.into_outcome(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(memory.read_bytes(BASE + 0x10, 16).unwrap(), [0xa5; 16]);

        let value = LinuxTimespec::new(5, 7);
        UserOut::new(BASE + 0x10)
            .prepare(&context(), &mut memory)
            .unwrap()
            .commit(&value)
            .unwrap();
        assert_eq!(
            memory.read_bytes(BASE + 0x10, 16).unwrap(),
            value.abi_bytes()
        );
    }

    #[test]
    fn owner_fault_surfaces_at_commit_like_legacy() {
        let mut memory = OwnerRefusingMemory::new(BASE, 0x1000, 0);
        let Ok(prepared) =
            UserOut::<LinuxTimespec>::new(BASE + 0x2000).prepare(&context(), &mut memory)
        else {
            panic!("an invalid pointer is not a retryable refusal");
        };
        assert_eq!(
            prepared.commit(&LinuxTimespec::new(1, 1)),
            Err(CopyoutFault)
        );
    }

    #[test]
    fn absent_slots_are_skipped_on_both_venues() {
        let mut owner = OwnerRefusingMemory::new(BASE, 0x1000, 0xa5);
        prepare(
            &context(),
            &mut owner,
            [UserSlot::optional(0, 4), UserSlot::optional(BASE, 4)],
        )
        .unwrap()
        .commit([&[], &[1, 2, 3, 4]])
        .unwrap();
        assert_eq!(owner.read_bytes(BASE, 4).unwrap(), [1, 2, 3, 4]);

        let mut legacy = LinearMemory::new(BASE, vec![0xa5; 0x1000]);
        let prepared = prepare(
            &context(),
            &mut legacy,
            [UserSlot::optional(BASE, 4), UserSlot::optional(0, 4)],
        )
        .unwrap();
        assert_eq!((prepared.capacity(0), prepared.capacity(1)), (4, 0));
        prepared.commit([&[9, 9], &[]]).unwrap();
        assert_eq!(legacy.read_bytes(BASE, 4).unwrap(), [9, 9, 0xa5, 0xa5]);
    }

    #[test]
    fn legacy_fault_surfaces_at_commit_as_before() {
        let mut legacy = LinearMemory::new(BASE, vec![0; 0x100]);
        let prepared = UserOut::<LinuxTimespec>::new(BASE + 0x1000)
            .prepare(&context(), &mut legacy)
            .expect("legacy preparation is free");
        assert_eq!(
            prepared.commit(&LinuxTimespec::new(1, 1)),
            Err(CopyoutFault)
        );
    }

    #[test]
    fn zero_outputs_make_zero_owner_prepares_and_never_suspend() {
        let mut owner = OwnerRefusingMemory::new(BASE, 0x1000, 0xa5);
        let _wait = owner.refuse_next();
        prepare(
            &context(),
            &mut owner,
            [UserSlot::optional(0, 8), Some(UserSlot::new(BASE, 0))],
        )
        .expect("no-output preparation must not touch the owner or suspend")
        .commit([&[], &[]])
        .unwrap();
        assert_eq!(
            owner.prepares, 0,
            "all-None / zero-capacity copyout must issue zero prepare_write calls"
        );
    }

    #[test]
    fn later_invalid_slot_commits_valid_prefix_on_both_venues() {
        let mut owner = OwnerRefusingMemory::new(BASE, 0x1000, 0xa5);
        let prepared = prepare(
            &context(),
            &mut owner,
            [
                Some(UserSlot::new(BASE + 0x10, 4)),
                Some(UserSlot::new(BASE + 0x2000, 8)),
            ],
        )
        .expect("invalid second slot is reported at commit, not as a retry");
        assert_eq!(prepared.commit([&[1, 2, 3, 4], &[5; 8]]), Err(CopyoutFault));
        assert_eq!(
            owner.read_bytes(BASE + 0x10, 4).unwrap(),
            [1, 2, 3, 4],
            "owner venue must commit the valid prefix before reporting EFAULT on the later slot",
        );

        let mut legacy = LinearMemory::new(BASE, vec![0xa5; 0x1000]);
        let prepared = prepare(
            &context(),
            &mut legacy,
            [
                Some(UserSlot::new(BASE + 0x10, 4)),
                Some(UserSlot::new(BASE + 0x2000, 8)),
            ],
        )
        .unwrap();
        assert_eq!(prepared.commit([&[1, 2, 3, 4], &[5; 8]]), Err(CopyoutFault));
        assert_eq!(legacy.read_bytes(BASE + 0x10, 4).unwrap(), [1, 2, 3, 4]);
    }
}

// BEGIN S2 value-result output admission.
/// Addresses of a Linux length-prefixed output pair.
#[derive(Clone, Copy)]
pub(crate) struct ValueResultAddresses {
    pub(crate) value: GuestVa,
    pub(crate) length: GuestVa,
}

impl ValueResultAddresses {
    pub(crate) const fn new(value: GuestVa, length: GuestVa) -> Self {
        Self { value, length }
    }
}

/// Ordinary value-result errors must complete before output admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ValueResultFault {
    Memory(CopyoutFault),
    NegativeLength,
}

impl ValueResultFault {
    pub(crate) fn outcome(self) -> DispatchOutcome {
        match self {
            Self::Memory(fault) => fault.outcome(),
            Self::NegativeLength => DispatchOutcome::errno(carrick_abi::LINUX_EINVAL),
        }
    }
}

/// Both destinations are secured by one permit before either is published.
pub(crate) struct PreparedValueResult<'m, M: CurrentMmMemory> {
    inner: PreparedCopyout<'m, M, 2>,
}

/// Read the input length before preparing exactly the available value prefix
/// and its length. An unreadable length is a real fault, distinct from refusal.
/// `value_len` is a bounded kernel wire size, never the caller's capacity.
pub(crate) fn prepare_value_result<'m, M: CurrentMmMemory>(
    context: &KernelContext,
    memory: &'m mut M,
    addresses: ValueResultAddresses,
    value_len: usize,
) -> Result<Result<PreparedValueResult<'m, M>, ValueResultFault>, CopyoutRefusal> {
    let capacity = match ValueResultCapacity::capture(memory, addresses.length)? {
        Ok(capacity) => capacity,
        Err(fault) => return Ok(Err(fault)),
    };
    capacity
        .prepare(context, memory, addresses, value_len)
        .map(Ok)
}

/// A validated input snapshot shared by a query and its output admission.
/// Preparing from it never consults the caller's mutable length word again.
pub(crate) struct ValueResultCapacity(usize);

impl ValueResultCapacity {
    pub(crate) fn capture<M: CurrentMmMemory>(
        memory: &M,
        length: GuestVa,
    ) -> Result<Result<Self, ValueResultFault>, CopyoutRefusal> {
        Ok(match read_u32_before_effects(memory, length.raw())? {
            Ok(capacity) if (capacity as i32) < 0 => Err(ValueResultFault::NegativeLength),
            Ok(capacity) => Ok(Self(capacity as usize)),
            Err(fault) => Err(ValueResultFault::Memory(fault)),
        })
    }

    pub(crate) fn bounded_len(&self, value_len: usize) -> usize {
        self.0.min(value_len)
    }

    pub(crate) fn prepare<'m, M: CurrentMmMemory>(
        self,
        context: &KernelContext,
        memory: &'m mut M,
        addresses: ValueResultAddresses,
        value_len: usize,
    ) -> Result<PreparedValueResult<'m, M>, CopyoutRefusal> {
        Ok(PreparedValueResult {
            inner: prepare(
                context,
                memory,
                [
                    Some(UserSlot::new(
                        addresses.value.raw(),
                        self.bounded_len(value_len),
                    )),
                    Some(UserSlot::new(
                        addresses.length.raw(),
                        std::mem::size_of::<u32>(),
                    )),
                ],
            )?,
        })
    }
}

impl<M: CurrentMmMemory> PreparedValueResult<'_, M> {
    pub(crate) fn capacity(&self) -> usize {
        self.inner.capacity(0)
    }

    /// Values are published before the length, including overlapping buffers.
    /// A genuine later fault preserves the valid prefix; a refusal wrote nothing.
    pub(crate) fn commit(self, value: &[u8], reported_len: u32) -> Result<(), CopyoutFault> {
        let written = self.capacity().min(value.len());
        self.inner
            .commit([&value[..written], &reported_len.to_ne_bytes()])
    }

    pub(crate) fn commit_clamped(self, value: &[u8]) -> Result<(), CopyoutFault> {
        let written = self.capacity().min(value.len()) as u32;
        self.commit(value, written)
    }
}
// END S2 value-result output admission.

#[cfg(test)]
mod owner_memory_action_tests {
    use super::{DispatchOutcome, OwnerMemoryAction, owner_fixture};
    use carrick_el1_abi::PortalGrantWindow;
    use carrick_guest_mem::{
        MemoryError, MemoryPrepareError, MemoryReadWait, MemorySupplyRequest, OwnedMemoryWait,
        PhysicalMemoryWait,
    };
    use std::sync::Arc;

    #[derive(Debug)]
    struct DummyPhysicalWait;

    impl PhysicalMemoryWait for DummyPhysicalWait {
        fn is_ready(&self) -> bool {
            false
        }

        fn enroll(
            &self,
            _wake: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), false)
        }
    }

    fn grant_window() -> PortalGrantWindow {
        PortalGrantWindow::decode([1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0])
            .expect("valid test portal grant window")
    }

    fn grant_request() -> MemorySupplyRequest {
        MemorySupplyRequest::Grant(grant_window())
    }

    #[test]
    fn owner_memory_action_round_trips_with_dispatch_outcome_and_refuses_non_owner_outcomes() {
        let wait = owner_fixture::editor_wait();
        let request = grant_request();
        let physical = OwnedMemoryWait(Arc::new(DummyPhysicalWait));
        let committed = 0x1000_0000_0000_002a_u64;

        for action in [
            OwnerMemoryAction::Supply { request, committed },
            OwnerMemoryAction::Wait { wait, committed },
            OwnerMemoryAction::PhysicalWait {
                wait: physical.clone(),
                committed,
            },
        ] {
            assert_eq!(action.committed(), committed);
            let outcome = action.clone().into_dispatch_outcome();
            assert_eq!(outcome.into_owner_memory_action(), Ok(action));
        }

        for non_owner in [
            DispatchOutcome::Returned { value: 42 },
            DispatchOutcome::errno(carrick_abi::LINUX_EFAULT),
            DispatchOutcome::SchedulerYield,
        ] {
            let expected = format!("{non_owner:?}");
            let returned = non_owner
                .into_owner_memory_action()
                .expect_err("non-owner dispatch outcome must not lower to OwnerMemoryAction");
            assert_eq!(format!("{returned:?}"), expected);
        }

        for cancellation in [
            crate::kernel::continuation::OwnerWaitCancellation::GroupExit,
            crate::kernel::continuation::OwnerWaitCancellation::NativeFatal,
            crate::kernel::continuation::OwnerWaitCancellation::Carrier,
        ] {
            assert_eq!(
                DispatchOutcome::OwnerCancelled(cancellation).into_owner_cancellation(),
                Ok(cancellation)
            );
        }
        assert!(matches!(
            DispatchOutcome::Returned { value: 42 }.into_owner_cancellation(),
            Err(DispatchOutcome::Returned { value: 42 })
        ));
    }

    #[test]
    fn owner_memory_action_normalizes_metadata_supply_and_refuses_faults() {
        let wait = owner_fixture::editor_wait();
        let request = grant_request();
        let physical = OwnedMemoryWait(Arc::new(DummyPhysicalWait));
        let metadata = MemorySupplyRequest::Metadata {
            operation: grant_window().operation,
            observed: wait,
        };

        assert_eq!(
            OwnerMemoryAction::from_read_wait(MemoryReadWait::Supply(metadata)),
            OwnerMemoryAction::Wait { wait, committed: 0 }
        );
        assert_eq!(
            OwnerMemoryAction::from_memory_error(MemoryError::Supply(Box::new(metadata))),
            Some(OwnerMemoryAction::Wait { wait, committed: 0 })
        );
        assert_eq!(
            OwnerMemoryAction::from_prepare_error(MemoryPrepareError::Supply(metadata)),
            Some(OwnerMemoryAction::Wait { wait, committed: 0 })
        );
        assert_eq!(
            OwnerMemoryAction::from_prepare_error(MemoryPrepareError::Supply(request)),
            Some(OwnerMemoryAction::Supply {
                request,
                committed: 0
            })
        );
        assert_eq!(
            OwnerMemoryAction::from_prepare_error(MemoryPrepareError::OwnerWait(wait)),
            Some(OwnerMemoryAction::Wait { wait, committed: 0 })
        );
        assert_eq!(
            OwnerMemoryAction::from_prepare_error(MemoryPrepareError::Physical(physical.clone())),
            Some(OwnerMemoryAction::PhysicalWait {
                wait: physical,
                committed: 0
            })
        );
        assert_eq!(
            OwnerMemoryAction::from_memory_error(MemoryError::OutOfBounds {
                address: 0xdead_beef,
                length: 4,
            }),
            None
        );
        assert_eq!(
            OwnerMemoryAction::from_prepare_error(MemoryPrepareError::Fault(
                MemoryError::OutOfBounds {
                    address: 0xdead_beef,
                    length: 4,
                },
            )),
            None
        );
    }

    #[test]
    fn owner_read_progress_accumulates_adjusts_folds_and_refuses_overflow_without_mutating() {
        use super::{OwnerReadProgress, OwnerReadProgressError};
        use crate::compat::SyscallArgs;
        use crate::dispatch::SyscallRequest;
        use carrick_abi::syscall::nr;

        let mut progress = OwnerReadProgress::new();
        assert_eq!(progress.committed(), 0);
        assert!(!progress.has_progress());

        // Zero progress never rewrites Errno and leaves non-read requests untouched.
        assert_eq!(
            progress.fold_errno_with_prefix(DispatchOutcome::errno(carrick_abi::LINUX_EFAULT)),
            DispatchOutcome::errno(carrick_abi::LINUX_EFAULT),
            "zero progress must never rewrite Errno into Returned(0)"
        );
        let mut getpid_req =
            SyscallRequest::new(nr::GETPID.raw(), SyscallArgs::from([1, 2, 3, 4, 5, 6]));
        let getpid_before = getpid_req;
        progress
            .adjust_redispatch_request(&mut getpid_req)
            .expect("zero progress leaves unrelated syscall untouched");
        assert_eq!(getpid_req, getpid_before);

        // High-bit accumulation preserves all 64 bits and refuses overflow without mutating.
        let high_prefix = 0x1000_0000_0000_002a_u64;
        let wait = owner_fixture::editor_wait();
        let advanced = progress
            .checked_add_action(&OwnerMemoryAction::Wait {
                wait,
                committed: high_prefix,
            })
            .expect("high-bit addition must fit u64");
        assert_eq!(advanced.committed(), high_prefix);
        assert!(advanced.has_progress());
        assert_eq!(
            advanced.checked_add(u64::MAX),
            Err(OwnerReadProgressError::ProgressOverflow)
        );
        assert_eq!(advanced.committed(), high_prefix);

        // Non-zero progress rewrites Errno -> Returned(0), leaving non-Errno untouched.
        assert_eq!(
            advanced.fold_errno_with_prefix(DispatchOutcome::errno(carrick_abi::LINUX_EFAULT)),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            advanced.fold_errno_with_prefix(DispatchOutcome::Returned { value: 9 }),
            DispatchOutcome::Returned { value: 9 }
        );
        assert_eq!(
            advanced.fold_errno_with_prefix(DispatchOutcome::SchedulerYield),
            DispatchOutcome::SchedulerYield
        );

        // take_and_add_return preserves 64-bit high bits and clears on success.
        let mut high_take = advanced;
        assert_eq!(
            high_take.take_and_add_return(5),
            Ok(0x1000_0000_0000_002f_i64)
        );
        assert_eq!(high_take.committed(), 0);

        // take_and_add_return refuses high-bit > i64::MAX and i64 addition overflow
        // WITHOUT clearing committed progress (validate-before-mutate).
        let mut unrepresentable = OwnerReadProgress::new()
            .checked_add(0x8000_0000_0000_0000_u64)
            .expect("high bit fits u64");
        assert_eq!(
            unrepresentable.take_and_add_return(0),
            Err(OwnerReadProgressError::ReturnOverflow)
        );
        assert_eq!(
            unrepresentable.committed(),
            0x8000_0000_0000_0000_u64,
            "refused return overflow must leave progress byte-identical"
        );
        let mut sum_overflow = OwnerReadProgress::new()
            .checked_add(10)
            .expect("small prefix");
        assert_eq!(
            sum_overflow.take_and_add_return(i64::MAX - 3),
            Err(OwnerReadProgressError::ReturnOverflow)
        );
        assert_eq!(
            sum_overflow.committed(),
            10,
            "refused sum overflow must leave progress byte-identical"
        );

        // adjust_redispatch_request advances READ (buf, count; leaves arg3) and PREAD64 (buf, count, offset).
        let step = OwnerReadProgress::new().checked_add(17).expect("step");
        let mut read_req = SyscallRequest::new(
            nr::READ.raw(),
            SyscallArgs::from([3, 0x0000_7fff_8000_1000, 100, 0xdead_beef, 0, 0]),
        );
        step.adjust_redispatch_request(&mut read_req)
            .expect("READ adjustment");
        assert_eq!(read_req.args.0[1], 0x0000_7fff_8000_1011);
        assert_eq!(read_req.args.0[2], 83);
        assert_eq!(read_req.args.0[3], 0xdead_beef);

        let mut pread_req = SyscallRequest::new(
            nr::PREAD64.raw(),
            SyscallArgs::from([3, 0x0000_7fff_8000_1000, 100, 0x0000_0001_0000_0200, 0, 0]),
        );
        step.adjust_redispatch_request(&mut pread_req)
            .expect("PREAD64 adjustment");
        assert_eq!(pread_req.args.0[1], 0x0000_7fff_8000_1011);
        assert_eq!(pread_req.args.0[2], 83);
        assert_eq!(pread_req.args.0[3], 0x0000_0001_0000_0211);

        // Negative + validate-before-mutate witnesses for every adjust_redispatch_request refusal.
        let mut bad_nr = SyscallRequest::new(
            nr::WRITE.raw(),
            SyscallArgs::from([1, 0x1000, 100, 0, 0, 0]),
        );
        let bad_nr_before = bad_nr;
        assert_eq!(
            step.adjust_redispatch_request(&mut bad_nr),
            Err(OwnerReadProgressError::UnsupportedSyscall(nr::WRITE.raw()))
        );
        assert_eq!(bad_nr, bad_nr_before);

        let mut bad_va = SyscallRequest::new(
            nr::READ.raw(),
            SyscallArgs::from([3, u64::MAX - 5, 100, 0, 0, 0]),
        );
        let bad_va_before = bad_va;
        assert_eq!(
            step.adjust_redispatch_request(&mut bad_va),
            Err(OwnerReadProgressError::BufferVaOverflow)
        );
        assert_eq!(bad_va, bad_va_before);

        let mut bad_count = SyscallRequest::new(
            nr::READ.raw(),
            SyscallArgs::from([3, 0x1000, 5, 0xbeef, 0, 0]),
        );
        let bad_count_before = bad_count;
        assert_eq!(
            step.adjust_redispatch_request(&mut bad_count),
            Err(OwnerReadProgressError::CountUnderflow)
        );
        assert_eq!(
            bad_count, bad_count_before,
            "count underflow must not leave mutated VA behind"
        );

        let mut bad_offset = SyscallRequest::new(
            nr::PREAD64.raw(),
            SyscallArgs::from([3, 0x1000, 100, u64::MAX - 5, 0, 0]),
        );
        let bad_offset_before = bad_offset;
        assert_eq!(
            step.adjust_redispatch_request(&mut bad_offset),
            Err(OwnerReadProgressError::PreadOffsetOverflow)
        );
        assert_eq!(
            bad_offset, bad_offset_before,
            "pread offset overflow must not leave mutated VA or count behind"
        );

        progress = step;
        progress.reset();
        assert_eq!(progress.committed(), 0);
    }

    #[test]
    fn into_contention_and_split_refuse_non_contention_outcomes() {
        use super::DispatchContention;

        let wait = owner_fixture::editor_wait();
        let request = grant_request();
        let physical = OwnedMemoryWait(Arc::new(DummyPhysicalWait));

        for action in [
            OwnerMemoryAction::Supply {
                request,
                committed: 3,
            },
            OwnerMemoryAction::Wait { wait, committed: 4 },
            OwnerMemoryAction::PhysicalWait {
                wait: physical.clone(),
                committed: 5,
            },
        ] {
            assert_eq!(
                action.clone().into_dispatch_outcome().into_contention(),
                Ok(DispatchContention::OwnerMemory(action))
            );
        }

        for non_contention in [
            DispatchOutcome::Returned { value: 77 },
            DispatchOutcome::errno(carrick_abi::LINUX_EAGAIN),
            DispatchOutcome::SchedulerYield,
            DispatchOutcome::Exit { code: 0 },
        ] {
            let expected = format!("{non_contention:?}");
            let other = non_contention
                .split_suspended_owner()
                .expect_err("non-suspended outcome must not split");
            assert_eq!(format!("{other:?}"), expected);
            let other = other
                .into_ipc_lock_contention()
                .expect_err("non-ipc-lock outcome must not extract");
            assert_eq!(format!("{other:?}"), expected);
            let other = other
                .into_contention()
                .expect_err("non-contention outcome must not classify as contention");
            assert_eq!(format!("{other:?}"), expected);
        }
    }

    #[test]
    fn guest_range_writable_busy_propagates_owner_wait_across_legacy_callers() {
        use super::{owner_fixture, prepare_array};
        use crate::dispatch::LinearMemory;
        use carrick_guest_mem::{CurrentMmMemory, GuestMemory, GuestVa, MemoryError};
        use std::cell::Cell;
        use zerocopy::IntoBytes as _;

        struct LegacyBusyWriteProbe {
            wait: carrick_el1_abi::PortalOwnerWait,
            busy_once: Cell<bool>,
            inner: LinearMemory,
        }
        impl GuestMemory for LegacyBusyWriteProbe {
            fn guest_range_is_writable(
                &self,
                address: u64,
                length: usize,
            ) -> Result<bool, carrick_el1_abi::PortalOwnerWait> {
                if self.busy_once.replace(false) {
                    return Err(self.wait);
                }
                self.inner.guest_range_is_writable(address, length)
            }
            fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
                self.inner.read_bytes_raw(address, length)
            }
            fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
                self.inner.write_bytes_raw(address, bytes)
            }
        }
        impl CurrentMmMemory for LegacyBusyWriteProbe {}

        let wait = owner_fixture::editor_wait();
        let mut dispatcher = crate::dispatch::SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = crate::compat::CompatReporter::default();
        let base = 0x10_0000u64;
        let mut memory = LegacyBusyWriteProbe {
            wait,
            busy_once: Cell::new(true),
            inner: LinearMemory::new(base, vec![0u8; 0x4000]),
        };

        // 1. prepare_array must return OwnerMemoryWait instead of shrinking records.
        let Err(refusal) = prepare_array(&context, &mut memory, GuestVa::new(base), 8, 8) else {
            panic!("prepare_array must return Err(CopyoutRefusal) on Busy");
        };
        assert_eq!(
            refusal.into_outcome(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        let prepared = prepare_array(&context, &mut memory, GuestVa::new(base), 8, 8).unwrap();
        assert_eq!(prepared.records(), 8);
        drop(prepared);

        // 2. LINUX_TCGETA ioctl must return OwnerMemoryWait instead of EFAULT.
        memory.busy_once.set(true);
        let ioctl_req = crate::dispatch::SyscallRequest::new(
            carrick_abi::syscall::nr::IOCTL.raw(),
            crate::dispatch::SyscallArgs::from([
                0,
                carrick_abi::LINUX_TCGETA as u64,
                base + 0x100,
                0,
                0,
                0,
            ]),
        );
        assert_eq!(
            dispatcher
                .dispatch(&context, ioctl_req, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );

        // 3. clone3 with CLONE_PIDFD must return OwnerMemoryWait instead of EFAULT.
        let mut args: carrick_abi::LinuxCloneArgs = zerocopy::FromZeros::new_zeroed();
        args.flags = carrick_abi::LinuxCloneFlags::PIDFD.bits();
        args.pidfd = base + 0x200;
        let args_addr = base + 0x1000;
        memory.write_bytes(args_addr, args.as_bytes()).unwrap();
        memory.busy_once.set(true);
        let clone3_req = crate::dispatch::SyscallRequest::new(
            carrick_abi::syscall::nr::CLONE3.raw(),
            crate::dispatch::SyscallArgs::from([
                args_addr,
                core::mem::size_of::<carrick_abi::LinuxCloneArgs>() as u64,
                0,
                0,
                0,
                0,
            ]),
        );
        assert_eq!(
            dispatcher
                .dispatch(&context, clone3_req, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
    }
}
