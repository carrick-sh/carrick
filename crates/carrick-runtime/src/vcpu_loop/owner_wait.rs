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
/// Production routing passes `DispatchOutcome` straight into
/// [`classify_service_contention`] so all three contention families lower in
/// one pass without a pre-split round-trip; this test helper preserves the
/// legacy `(DispatchOutcome, Option<OwnedSyscallResume>)` tuple for existing
/// unit witnesses.
#[cfg(test)]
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
/// Validates non-displacement BEFORE mutating `pending_resume`: if
/// `pending_resume` already holds a retained operation (such as an IPC owner
/// wait), `IpcLockContended` and `SuspendedOwner` fail closed and leave
/// `*pending_resume` intact so its live token is neither displaced nor dropped.
/// Only `OwnerMemory` takes `*pending_resume`; non-contention outcomes leave it
/// untouched so cancellation paths (`OwnerCancelled`) can release it explicitly.
pub(super) fn classify_service_contention<P, R>(
    outcome: carrick_kernel::dispatch::DispatchOutcome,
    pending_resume: &mut Option<P>,
    from_pending: impl FnOnce(P) -> R,
    default_resume: impl FnOnce() -> R,
    from_suspended: impl FnOnce(carrick_kernel::dispatch::SuspendedOwnerOperation) -> R,
) -> Result<ServiceContentionRoute<R>, carrick_kernel::run_result::RuntimeError> {
    match outcome.into_contention() {
        Ok(carrick_kernel::dispatch::DispatchContention::IpcLock(pending)) => {
            if pending_resume.is_some() {
                return Err(carrick_kernel::run_result::RuntimeError::Configuration(
                    "IPC lock wait would displace another retained operation".to_owned(),
                ));
            }
            Ok(ServiceContentionRoute::IpcLock(pending))
        }
        Ok(carrick_kernel::dispatch::DispatchContention::OwnerMemory(action)) => {
            let resume = pending_resume
                .take()
                .map(from_pending)
                .unwrap_or_else(default_resume);
            Ok(ServiceContentionRoute::OwnerMemory { action, resume })
        }
        Ok(carrick_kernel::dispatch::DispatchContention::SuspendedOwner(route)) => {
            if pending_resume.is_some() {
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

/// Resume a suspended owner-venue output completion (`RetainedOutputCompletion`)
/// after authenticating `lease` against `context`. Shared by HVF
/// (`vcpu_loop/mod.rs`) and Soft A64 (`SoftA64ExitService`).
pub(super) fn resume_retained_output<M: carrick_guest_mem::CurrentMmMemory>(
    context: &carrick_kernel::kernel::KernelContext,
    lease: &carrick_kernel::kernel::objects::ThreadExecutionLease,
    memory: &mut M,
    pending: Box<carrick_kernel::kernel::continuation::output::RetainedOutputCompletion>,
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
) -> Result<carrick_kernel::dispatch::DispatchOutcome, carrick_kernel::run_result::RuntimeError> {
    use carrick_kernel::dispatch::DispatchError;
    use carrick_kernel::kernel::continuation::CompletionFoldError;
    let resume = || -> Result<carrick_kernel::dispatch::DispatchOutcome, DispatchError> {
        context
            .thread()
            .validate_running_execution_lease(lease)
            .map_err(|_| {
                DispatchError::CompletionInvariant(CompletionFoldError::ExecutionAuthority)
            })?;
        let identity = lease.task_state_authority().map_err(|_| {
            DispatchError::CompletionInvariant(CompletionFoldError::ExecutionAuthority)
        })?;
        pending.resume(context, memory, identity, &dispatcher.fs_view())
    };
    resume().map_err(carrick_kernel::run_result::RuntimeError::Dispatch)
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

        // 1. IpcLockContended with pending_resume=None -> Park IpcLock.
        let ipc_op = crate::vcpu_loop::ipc_lock_park_tests::contended_pipe2();
        let mut none_pending: Option<u64> = None;
        let routed = classify_service_contention::<u64, u64>(
            DispatchOutcome::IpcLockContended(ipc_op),
            &mut none_pending,
            |p| p,
            || 99,
            |_| 88,
        )
        .expect("unoccupied IpcLockContended must route to IpcLock");
        assert!(matches!(routed, ServiceContentionRoute::IpcLock(_)));
        assert_eq!(none_pending, None);

        // 2. Negative + validate-before-mutate witness: IpcLockContended with
        //    pending_resume=Some fails closed AND leaves pending_resume untouched.
        let ipc_op = crate::vcpu_loop::ipc_lock_park_tests::contended_pipe2();
        let mut held = Some(42_u64);
        let err = classify_service_contention::<u64, u64>(
            DispatchOutcome::IpcLockContended(ipc_op),
            &mut held,
            |p| p,
            || 99,
            |_| 88,
        )
        .expect_err("IpcLockContended with retained resume must fail closed");
        assert!(
            matches!(err, RuntimeError::Configuration(ref msg) if msg == "IPC lock wait would displace another retained operation"),
            "unexpected displacement error: {err:?}"
        );
        assert_eq!(
            held,
            Some(42),
            "refused IPC lock displacement must leave pending_resume untouched"
        );

        // 3. OwnerMemoryAction consumes explicit pending_resume and falls back to default when None.
        let action = OwnerMemoryAction::Wait {
            wait: owner,
            committed: 7,
        };
        let mut explicit = Some(123_u64);
        match classify_service_contention::<u64, u64>(
            action.clone().into_dispatch_outcome(),
            &mut explicit,
            |p| p + 1000,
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
                assert_eq!(resume, 1123);
            }
            _ => panic!("expected OwnerMemory"),
        }
        assert_eq!(
            explicit, None,
            "OwnerMemory must consume pending_resume once routed"
        );
        let mut absent = None;
        match classify_service_contention::<u64, u64>(
            action.clone().into_dispatch_outcome(),
            &mut absent,
            |p| p,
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
        assert_eq!(absent, None);

        // 4. Direct SuspendedOwner outcome (WriteCopyInSuspended) routes when unoccupied
        //    and fails closed WITHOUT mutating pending_resume when occupied.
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
        let mut empty = None;
        match classify_service_contention::<u64, u64>(
            first,
            &mut empty,
            |p| p,
            || 99,
            |op| match op {
                SuspendedOwnerOperation::PreparedWrite(_) => 777,
                _ => panic!("expected PreparedWrite"),
            },
        )
        .expect("direct SuspendedOwner with pending_resume=None must route")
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
        assert_eq!(empty, None);
        let second = dispatcher
            .dispatch(&context, req, &mut mem, &reporter)
            .unwrap();
        let mut occupied = Some(55_u64);
        let err =
            classify_service_contention::<u64, u64>(second, &mut occupied, |p| p, || 99, |_| 88)
                .expect_err("direct SuspendedOwner with pending_resume=Some must fail closed");
        assert!(
            matches!(err, RuntimeError::Configuration(ref msg) if msg == "suspended owner wait would displace another retained operation"),
            "unexpected suspended displacement error: {err:?}"
        );
        assert_eq!(
            occupied,
            Some(55),
            "refused suspended displacement must leave pending_resume untouched"
        );

        // 5. Non-contention outcomes (including immediate OwnerCancelled) pass
        // through untouched without consuming or dropping pending_resume.
        #[derive(Debug)]
        struct LivePendingToken {
            id: u64,
            dropped: Arc<AtomicBool>,
        }
        impl Drop for LivePendingToken {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }
        for outcome in [
            DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::NativeFatal),
            DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::GroupExit),
            DispatchOutcome::OwnerCancelled(OwnerWaitCancellation::Carrier),
            DispatchOutcome::Returned { value: 42 },
            DispatchOutcome::errno(carrick_abi::LINUX_EFAULT),
        ] {
            let expected = format!("{outcome:?}");
            let dropped = Arc::new(AtomicBool::new(false));
            let mut preserved = Some(LivePendingToken {
                id: 33,
                dropped: Arc::clone(&dropped),
            });
            match classify_service_contention::<LivePendingToken, u64>(
                outcome,
                &mut preserved,
                |p| p.id,
                || 99,
                |_| 88,
            )
            .expect("non-contention must pass through")
            {
                ServiceContentionRoute::Other(got) => assert_eq!(format!("{got:?}"), expected),
                _ => panic!("expected Other"),
            }
            assert!(
                !dropped.load(Ordering::Acquire),
                "non-contention passthrough ({expected}) must not prematurely drop pending_resume"
            );
            assert_eq!(
                preserved.as_ref().map(|token| token.id),
                Some(33),
                "non-contention passthrough ({expected}) must leave pending_resume untouched"
            );
            drop(preserved.take());
            assert!(
                dropped.load(Ordering::Acquire),
                "explicit caller release must drop the preserved token"
            );
        }
    }
}
