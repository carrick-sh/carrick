//! Settlement of an internal owner-memory wait, independent of its venue.
//!
//! Readiness never authorizes a syscall by itself. Both an enrollment shortcut
//! and a scheduled wake must settle through this owner. Dependencies (including
//! physical writer exclusion) are released before the retained operation is
//! returned for re-preparation. Fatal state is sampled again after release.

use carrick_kernel::kernel::continuation::OwnerWaitCancellation;
use carrick_sched_core::seat::op::{ObserveDecision, Parked, SettleDecision};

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
        match Parked::observe(cancellation(), || ready(&self.dependency)) {
            ObserveDecision::Cancelled(cause) => Settlement::Cancelled(cause),
            ObserveDecision::Waiting => Settlement::Waiting(self),
            ObserveDecision::ReleaseDependency(ready) => {
                let Self { dependency, resume } = self;
                drop(dependency);
                match ready.after_release(cancellation()) {
                    SettleDecision::Cancelled(cause) => Settlement::Cancelled(cause),
                    SettleDecision::Resume => Settlement::Resume(resume),
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{OwnerWait, OwnerWaitCancellation, Settlement};

    struct Dependency(Arc<AtomicUsize>);

    impl Drop for Dependency {
        fn drop(&mut self) {
            self.0.store(1, Ordering::Release);
        }
    }

    #[test]
    fn ready_owner_wait_rechecks_typed_cancellation_after_dependency_release() {
        let released = Arc::new(AtomicUsize::new(0));
        let wait = OwnerWait::new(Dependency(Arc::clone(&released)), 0x8abc_def0_u64);
        let mut samples = 0;
        let result = wait.settle(
            || {
                samples += 1;
                match samples {
                    1 => {
                        assert_eq!(released.load(Ordering::Acquire), 0);
                        None
                    }
                    2 => {
                        assert_eq!(released.load(Ordering::Acquire), 1);
                        Some(OwnerWaitCancellation::GroupExit)
                    }
                    _ => panic!("a ready owner wait sampled cancellation more than twice"),
                }
            },
            |_| {
                assert_eq!(released.load(Ordering::Acquire), 0);
                true
            },
        );
        assert!(matches!(
            result,
            Settlement::Cancelled(OwnerWaitCancellation::GroupExit)
        ));
        assert_eq!(samples, 2);
        assert_eq!(released.load(Ordering::Acquire), 1);
    }

    #[test]
    fn cancelled_owner_wait_never_probes_readiness() {
        let result = OwnerWait::new((), 0x8abc_def1_u64).settle(
            || Some(OwnerWaitCancellation::NativeFatal),
            |_| panic!("a cancelled operation probed its dependency"),
        );
        assert!(matches!(
            result,
            Settlement::Cancelled(OwnerWaitCancellation::NativeFatal)
        ));
    }

    #[test]
    fn unready_owner_wait_retains_itself_then_releases_before_resume() {
        let released = Arc::new(AtomicUsize::new(0));
        let wait = OwnerWait::new(Dependency(Arc::clone(&released)), 0x8abc_def2_u64);
        let wait = match wait.settle(|| None, |_| false) {
            Settlement::Waiting(wait) => wait,
            _ => panic!("unready operation did not retain its dependency"),
        };
        assert_eq!(released.load(Ordering::Acquire), 0);
        let mut samples = 0;
        let result = wait.settle(
            || {
                samples += 1;
                assert_eq!(released.load(Ordering::Acquire), usize::from(samples == 2));
                None
            },
            |_| true,
        );
        assert!(matches!(result, Settlement::Resume(0x8abc_def2)));
        assert_eq!(samples, 2);
        assert_eq!(released.load(Ordering::Acquire), 1);
    }
}
