//! Settlement of an internal owner-memory wait, independent of its venue.
//!
//! Readiness never authorizes a syscall by itself. Both an enrollment shortcut
//! and a scheduled wake must settle through this owner. Dependencies (including
//! physical writer exclusion) are released before the retained operation is
//! returned for re-preparation. Fatal state is sampled again after release.

use carrick_kernel::kernel::continuation::OwnerWaitCancellation;

pub(super) struct OwnerWait<D, R> {
    dependency: D,
    resume: R,
}

pub(super) enum Settlement<D, R> {
    Waiting(OwnerWait<D, R>),
    Resume(R),
    Cancelled(OwnerWaitCancellation),
}

impl<D, R> OwnerWait<D, R> {
    pub(super) fn new(dependency: D, resume: R) -> Self {
        Self { dependency, resume }
    }

    pub(super) fn map_resume<R2>(self, map: impl FnOnce(R) -> R2) -> OwnerWait<D, R2> {
        OwnerWait {
            dependency: self.dependency,
            resume: map(self.resume),
        }
    }

    /// The cancellation query must read the process's fatal obligation, not
    /// attempt to reserve delivery for this particular waiter. Ordinary signals
    /// and stops are absent from that query's result type.
    pub(super) fn settle(
        self,
        mut cancellation: impl FnMut() -> Option<OwnerWaitCancellation>,
        ready: impl FnOnce(&D) -> bool,
    ) -> Settlement<D, R> {
        if let Some(cancelled) = cancellation() {
            return Settlement::Cancelled(cancelled);
        }
        if !ready(&self.dependency) {
            return Settlement::Waiting(self);
        }
        let Self { dependency, resume } = self;
        drop(dependency);
        if let Some(cancelled) = cancellation() {
            return Settlement::Cancelled(cancelled);
        }
        Settlement::Resume(resume)
    }
}

/// Transfer a proven `NativeFatal` owner-wait obligation to native signal
/// custody, the one shared step every carrier takes (#3918): publish the
/// loaded task's host-signal ingress first, so native ingress owns the kill,
/// then hand the wait's completion origin to the engine's native cancel.
/// This is never a syscall completion and never a thread exit: another
/// member may already be draining the group, and the fatal signal decides
/// the terminal status.
///
/// HVF (`ProductionHvpatchLoopJob::cancel_native_owner_wait`) and Soft A64
/// (`SoftA64ExitService::settle_ipc_drive_outcome`) both call this; each
/// keeps only its own completion bookkeeping.
pub(super) fn transfer_native_fatal<E: carrick_hal::threaded::ThreadedEngine>(
    engine: &mut E,
    origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ingress: &mut super::signal_ingress_producer::HostSignalIngressProducer,
    context: Option<&carrick_kernel::kernel::KernelContext>,
    host_signal: &dyn carrick_hal::HostSignalBridge,
) -> Result<(), carrick_kernel::run_result::RuntimeError> {
    super::signal_ingress_producer::publish_loaded_ingress(ingress, context, host_signal)?;
    engine
        .cancel_native_owner_wait(origin)
        .map_err(carrick_kernel::run_result::RuntimeError::Trap)
}
