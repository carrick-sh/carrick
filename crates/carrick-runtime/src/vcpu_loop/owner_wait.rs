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

/// Route a suspended copy-in or output outcome (`OutputSuspended`,
/// `WriteCopyInSuspended`, `PipeReadSuspended`, `SleepCopyInSuspended`) onto
/// its canonical owner-memory wait outcome and retained resume operation
/// (#3948).
///
/// Uses [`carrick_kernel::dispatch::DispatchOutcome::split_suspended_owner`]
/// so no carrier matches `DispatchOutcome::*` variants directly.
pub(super) fn owner_copyin_route(
    outcome: carrick_kernel::dispatch::DispatchOutcome,
) -> (
    carrick_kernel::dispatch::DispatchOutcome,
    Option<super::binding::OwnedSyscallResume>,
) {
    match outcome.split_suspended_owner() {
        Ok(route) => {
            let (action, operation) = route.into_parts();
            (
                action.into_dispatch_outcome(),
                Some(super::binding::OwnedSyscallResume::from_suspended_owner(
                    operation,
                )),
            )
        }
        Err(other) => (other, None),
    }
}

/// Shared service-boundary routing verdict for retryable dispatch contention
/// (`IpcLockContended`, `OwnerMemoryAction`, or direct `SuspendedOwnerRoute`)
/// (#3948).
#[derive(Debug)]
#[must_use = "retryable service contention must park or service its dependency before resuming"]
pub(super) enum ServiceContentionRoute<R> {
    /// Enroll on the held IPC readiness-lane lock's release and surrender the executor.
    IpcLock(Box<carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation>),
    /// Service an owner-memory dependency and park or resume with `resume`.
    OwnerMemory {
        action: carrick_kernel::dispatch::OwnerMemoryAction,
        resume: R,
    },
    /// Not a service-level contention outcome; continue ordinary dispatch servicing.
    Other(carrick_kernel::dispatch::DispatchOutcome),
}

/// Classify retryable contention at the shared service boundary through
/// [`carrick_kernel::dispatch::DispatchOutcome::into_contention`] (#3948).
///
/// Rejects `IpcLockContended` (and direct `SuspendedOwner`) when `resume`
/// already holds another retained operation so contention can never silently
/// displace active retained state.
pub(super) fn classify_service_contention<R>(
    outcome: carrick_kernel::dispatch::DispatchOutcome,
    resume: Option<R>,
    default_resume: impl FnOnce() -> R,
    from_suspended: impl FnOnce(carrick_kernel::dispatch::SuspendedOwnerOperation) -> R,
) -> Result<ServiceContentionRoute<R>, carrick_kernel::run_result::RuntimeError> {
    match outcome.into_contention() {
        Ok(carrick_kernel::dispatch::DispatchContention::IpcLock(pending)) => {
            if resume.is_some() {
                return Err(carrick_kernel::run_result::RuntimeError::Configuration(
                    "IPC lock wait would displace another retained operation".to_owned(),
                ));
            }
            Ok(ServiceContentionRoute::IpcLock(pending))
        }
        Ok(carrick_kernel::dispatch::DispatchContention::OwnerMemory(action)) => {
            Ok(ServiceContentionRoute::OwnerMemory {
                action,
                resume: resume.unwrap_or_else(default_resume),
            })
        }
        Ok(carrick_kernel::dispatch::DispatchContention::SuspendedOwner(route)) => {
            if resume.is_some() {
                return Err(carrick_kernel::run_result::RuntimeError::Configuration(
                    "suspended owner wait would displace another retained operation".to_owned(),
                ));
            }
            let (action, operation) = route.into_parts();
            Ok(ServiceContentionRoute::OwnerMemory {
                action,
                resume: from_suspended(operation),
            })
        }
        Err(other) => Ok(ServiceContentionRoute::Other(other)),
    }
}

/// The single next step after resolving a typed
/// [`carrick_kernel::dispatch::OwnerMemoryAction`] through progress accounting
/// and optional host supply (#3948).
#[derive(Debug, PartialEq, Eq)]
#[must_use = "an owner-memory resolution must be resumed or parked"]
pub(super) enum OwnerMemoryResolution {
    Ready,
    ParkOwner(carrick_el1_abi::PortalOwnerWait),
    ParkPhysical(carrick_guest_mem::OwnedMemoryWait),
}

/// Advance a typed [`carrick_kernel::dispatch::OwnerMemoryAction`] through
/// progress accounting and optional host supply, producing the single next
/// step (`Ready`, `ParkOwner`, or `ParkPhysical`) (#3948).
///
/// Validates `owner_read_progress` overflow before calling `supply` or
/// mutating `*owner_read_progress`, so a refused overflow leaves both progress
/// and backing memory untouched.
pub(super) fn resolve_owner_memory_action<E>(
    owner_read_progress: &mut carrick_kernel::dispatch::OwnerReadProgress,
    action: carrick_kernel::dispatch::OwnerMemoryAction,
    supply: impl FnOnce(
        carrick_guest_mem::MemorySupplyRequest,
    ) -> Result<Option<super::binding::OwnerSupplyWait>, E>,
) -> Result<OwnerMemoryResolution, E>
where
    E: From<carrick_kernel::run_result::RuntimeError>,
{
    let next_progress = owner_read_progress
        .checked_add_action(&action)
        .map_err(carrick_kernel::run_result::RuntimeError::from)?;
    let resolution = match action {
        carrick_kernel::dispatch::OwnerMemoryAction::Supply { request, .. } => {
            match supply(request)? {
                None => OwnerMemoryResolution::Ready,
                Some(super::binding::OwnerSupplyWait::Owner(wait)) => {
                    OwnerMemoryResolution::ParkOwner(wait)
                }
                Some(super::binding::OwnerSupplyWait::Physical(wait)) => {
                    OwnerMemoryResolution::ParkPhysical(wait)
                }
            }
        }
        carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, .. } => {
            OwnerMemoryResolution::ParkOwner(wait)
        }
        carrick_kernel::dispatch::OwnerMemoryAction::PhysicalWait { wait, .. } => {
            OwnerMemoryResolution::ParkPhysical(wait)
        }
    };
    *owner_read_progress = next_progress;
    Ok(resolution)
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

    #[derive(Debug)]
    struct TestPhysicalWait;

    impl carrick_guest_mem::PhysicalMemoryWait for TestPhysicalWait {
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

    fn test_owner_wait() -> carrick_el1_abi::PortalOwnerWait {
        // SAFETY: synthetic admitted owner handle for unit tests only.
        unsafe {
            carrick_el1_abi::PortalOwnerWait::from_owner(
                carrick_el1_abi::El1MmHandle::from_admitted_owner(
                    std::num::NonZeroU64::new(1).expect("non-zero"),
                    carrick_el1_abi::ReservationMm::new(2).expect("non-zero"),
                    std::num::NonZeroU64::new(3).expect("non-zero"),
                ),
                carrick_el1_abi::PortalWaitCause::Editor,
                9,
            )
        }
    }

    fn test_supply_request() -> carrick_guest_mem::MemorySupplyRequest {
        carrick_guest_mem::MemorySupplyRequest::Grant(
            carrick_el1_abi::PortalGrantWindow::decode([
                1, 2, 3, 1, 1, 0x1000, 0x2000, 3, 0x1000, 0, 0, 0, 0,
            ])
            .expect("valid grant window"),
        )
    }

    #[test]
    fn resolve_owner_memory_action_handles_supply_wait_and_physical_wait() {
        use super::{OwnerMemoryResolution, resolve_owner_memory_action};
        use crate::vcpu_loop::binding::OwnerSupplyWait;
        use carrick_kernel::dispatch::{OwnerMemoryAction, OwnerReadProgress};
        use carrick_kernel::run_result::RuntimeError;

        let request = test_supply_request();
        let owner = test_owner_wait();
        let physical = carrick_guest_mem::OwnedMemoryWait(Arc::new(TestPhysicalWait));

        let mut progress = OwnerReadProgress::new()
            .checked_add(10)
            .expect("initial progress");
        let res = resolve_owner_memory_action::<RuntimeError>(
            &mut progress,
            OwnerMemoryAction::Supply {
                request,
                committed: 5,
            },
            |seen| {
                assert_eq!(seen, request);
                Ok(None)
            },
        )
        .expect("supply ready must succeed");
        assert_eq!(res, OwnerMemoryResolution::Ready);
        assert_eq!(progress.committed(), 15);

        let res = resolve_owner_memory_action::<RuntimeError>(
            &mut progress,
            OwnerMemoryAction::Supply {
                request,
                committed: 7,
            },
            |_| Ok(Some(OwnerSupplyWait::Owner(owner))),
        )
        .expect("supply returning owner wait must park on owner");
        assert_eq!(res, OwnerMemoryResolution::ParkOwner(owner));
        assert_eq!(progress.committed(), 22);

        let res = resolve_owner_memory_action::<RuntimeError>(
            &mut progress,
            OwnerMemoryAction::Supply {
                request,
                committed: 3,
            },
            |_| Ok(Some(OwnerSupplyWait::Physical(physical.clone()))),
        )
        .expect("supply returning physical wait must park on physical");
        assert_eq!(res, OwnerMemoryResolution::ParkPhysical(physical.clone()));
        assert_eq!(progress.committed(), 25);

        let res = resolve_owner_memory_action::<RuntimeError>(
            &mut progress,
            OwnerMemoryAction::Wait {
                wait: owner,
                committed: 4,
            },
            |_| panic!("Wait action must not invoke supply"),
        )
        .expect("Wait action must park on owner");
        assert_eq!(res, OwnerMemoryResolution::ParkOwner(owner));
        assert_eq!(progress.committed(), 29);

        let res = resolve_owner_memory_action::<RuntimeError>(
            &mut progress,
            OwnerMemoryAction::PhysicalWait {
                wait: physical.clone(),
                committed: 6,
            },
            |_| panic!("PhysicalWait action must not invoke supply"),
        )
        .expect("PhysicalWait action must park on physical");
        assert_eq!(res, OwnerMemoryResolution::ParkPhysical(physical));
        assert_eq!(progress.committed(), 35);
    }

    #[test]
    fn resolve_owner_memory_action_refuses_overflow_before_calling_supply_or_mutating_progress() {
        use super::resolve_owner_memory_action;
        use carrick_kernel::dispatch::{OwnerMemoryAction, OwnerReadProgress};
        use carrick_kernel::run_result::RuntimeError;

        let request = test_supply_request();
        let initial = OwnerReadProgress::new()
            .checked_add(u64::MAX - 3)
            .expect("initial progress");
        let mut progress = initial;
        let err = resolve_owner_memory_action::<RuntimeError>(
            &mut progress,
            OwnerMemoryAction::Supply {
                request,
                committed: 10,
            },
            |_| panic!("overflow must be rejected before invoking supply"),
        )
        .expect_err("progress overflow must fail closed");
        assert!(
            matches!(err, RuntimeError::Configuration(ref msg) if msg == "owner read progress overflow"),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            progress, initial,
            "refused overflow must leave owner_read_progress byte-identical"
        );
    }

    #[test]
    fn classify_service_contention_routes_ipc_lock_owner_memory_suspended_and_refuses_displacement()
    {
        use super::{ServiceContentionRoute, classify_service_contention};
        use carrick_guest_mem::{
            CurrentMmMemory, GuestMemory, MemoryError, MemoryReadSuspension, MemoryReadWait,
            OwnedReadContinuation,
        };
        use carrick_kernel::dispatch::{
            DispatchOutcome, OwnerMemoryAction, SuspendedOwnerOperation, SyscallDispatcher,
            SyscallRequest,
        };
        use carrick_kernel::run_result::RuntimeError;

        let owner = test_owner_wait();

        // 1. IpcLockContended with resume=None -> Park IpcLock.
        let ipc_op = crate::vcpu_loop::ipc_lock_park_tests::contended_pipe2();
        let routed = classify_service_contention::<u64>(
            DispatchOutcome::IpcLockContended(ipc_op),
            None,
            || 99,
            |_| 88,
        )
        .expect("unoccupied IpcLockContended must route to IpcLock");
        assert!(matches!(routed, ServiceContentionRoute::IpcLock(_)));

        // 2. Negative witness: IpcLockContended with resume=Some -> fail closed.
        let ipc_op = crate::vcpu_loop::ipc_lock_park_tests::contended_pipe2();
        let err = classify_service_contention::<u64>(
            DispatchOutcome::IpcLockContended(ipc_op),
            Some(42),
            || 99,
            |_| 88,
        )
        .expect_err("IpcLockContended with retained resume must fail closed");
        assert!(
            matches!(err, RuntimeError::Configuration(ref msg) if msg == "IPC lock wait would displace another retained operation"),
            "unexpected displacement error: {err:?}"
        );

        // 3. OwnerMemoryAction preserves explicit resume and falls back to default when None.
        let action = OwnerMemoryAction::Wait {
            wait: owner,
            committed: 7,
        };
        match classify_service_contention::<u64>(
            action.clone().into_dispatch_outcome(),
            Some(123),
            || 99,
            |_| 88,
        )
        .expect("OwnerMemory with explicit resume")
        {
            ServiceContentionRoute::OwnerMemory {
                action: got,
                resume,
            } => {
                assert_eq!(got, action);
                assert_eq!(resume, 123);
            }
            _ => panic!("expected OwnerMemory"),
        }
        match classify_service_contention::<u64>(
            action.clone().into_dispatch_outcome(),
            None,
            || 99,
            |_| 88,
        )
        .expect("OwnerMemory with default resume")
        {
            ServiceContentionRoute::OwnerMemory {
                action: got,
                resume,
            } => {
                assert_eq!(got, action);
                assert_eq!(resume, 99);
            }
            _ => panic!("expected OwnerMemory"),
        }

        // 4. Direct SuspendedOwner outcome (WriteCopyInSuspended) routes when unoccupied
        //    and fails closed when resume=Some.
        struct SuspendedWrite(carrick_el1_abi::PortalOwnerWait);
        impl GuestMemory for SuspendedWrite {
            fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
                Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.0),
                    continuation: OwnedReadContinuation::new(b"abcd".to_vec()),
                })))
            }
            fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
                unreachable!()
            }
        }
        impl CurrentMmMemory for SuspendedWrite {}

        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = carrick_kernel::compat::CompatReporter::default();
        let req = SyscallRequest::new(
            carrick_abi::syscall::nr::WRITE.raw(),
            carrick_kernel::compat::SyscallArgs::from([1, 0x2000, 4, 0, 0, 0]),
        );
        let mut mem = SuspendedWrite(owner);
        let first = dispatcher
            .dispatch(&context, req, &mut mem, &reporter)
            .unwrap();
        match classify_service_contention::<u64>(
            first,
            None,
            || 99,
            |op| match op {
                SuspendedOwnerOperation::PreparedWrite(_) => 777,
                _ => panic!("expected PreparedWrite"),
            },
        )
        .expect("direct SuspendedOwner with resume=None must route")
        {
            ServiceContentionRoute::OwnerMemory {
                action: got,
                resume,
            } => {
                assert_eq!(
                    got,
                    OwnerMemoryAction::Wait {
                        wait: owner,
                        committed: 0
                    }
                );
                assert_eq!(resume, 777);
            }
            _ => panic!("expected OwnerMemory"),
        }
        let second = dispatcher
            .dispatch(&context, req, &mut mem, &reporter)
            .unwrap();
        let err = classify_service_contention::<u64>(second, Some(55), || 99, |_| 88)
            .expect_err("direct SuspendedOwner with resume=Some must fail closed");
        assert!(
            matches!(err, RuntimeError::Configuration(ref msg) if msg == "suspended owner wait would displace another retained operation"),
            "unexpected suspended displacement error: {err:?}"
        );

        // 5. Non-contention outcomes pass through untouched.
        for outcome in [
            DispatchOutcome::Returned { value: 42 },
            DispatchOutcome::errno(carrick_abi::LINUX_EFAULT),
        ] {
            let expected = format!("{outcome:?}");
            match classify_service_contention::<u64>(outcome, None, || 99, |_| 88)
                .expect("non-contention must pass through")
            {
                ServiceContentionRoute::Other(got) => assert_eq!(format!("{got:?}"), expected),
                _ => panic!("expected Other"),
            }
        }
    }
}
