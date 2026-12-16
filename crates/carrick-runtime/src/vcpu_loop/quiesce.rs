#![cfg_attr(
    not(target_os = "macos"),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! MEM concern: fork / page-table quiesce of the vCPU run loop.
//!
//! Split out of `vcpu_loop/mod.rs` (Task A2). The page-table pause is a
//! transactional typed gate: timeout rolls the request back before dispatch;
//! fork quiesce remains the separate process-topology protocol below.

use super::*;
use carrick_fatal::carrick_fatal;
#[cfg(test)]
use carrick_kernel::dispatch::mm_quiesce::PtPauseBudget;

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
enum ForkMemoryAuthority<'a> {
    Setup(carrick_kernel::dispatch::mm_mutation::MmMutationGuard<'a>),
    Owner(carrick_kernel::dispatch::mm_mutation::OwnerMmTopologyGuard<'a>),
}
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
impl ForkMemoryAuthority<'_> {
    fn host_alias_permit(&self) -> carrick_kernel::dispatch::mm_mutation::HostAliasPermit<'_> {
        match self {
            Self::Setup(guard) => guard.host_alias_permit(),
            Self::Owner(guard) => guard.host_alias_permit(),
        }
    }
    fn begin_transaction(&self) -> carrick_kernel::dispatch::mm_mutation::MmTransactionGuard<'_> {
        match self {
            Self::Setup(guard) => guard.begin_transaction(),
            Self::Owner(guard) => guard.begin_transaction(),
        }
    }
    fn fork_commit<'fork>(
        &'fork self,
        transaction: &'fork carrick_kernel::dispatch::mm_mutation::MmTransactionGuard<'_>,
        child: &'fork carrick_kernel::dispatch::SyscallDispatcher,
    ) -> Result<
        carrick_kernel::dispatch::mm_mutation::ForkCommit<'fork>,
        carrick_kernel::dispatch::mm_mutation::ForkCommitRefusal,
    > {
        match self {
            Self::Setup(guard) => guard.fork_commit(transaction, child),
            Self::Owner(guard) => guard.fork_commit(transaction, child),
        }
    }
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
enum PreparedHvpatchProcessMm {
    Copied(crate::hvpatch::PreparedStage1Mm),
    Shared {
        parent_task: carrick_kernel::kernel::TaskKey,
        lease: Arc<crate::hvpatch::Stage1MmLease>,
        /// Admission against the shared generation's exec reservations, held
        /// until `publish_shared_child` so an exec cannot freeze the owner
        /// set between admission and publication.
        hold: crate::hvpatch::OwnerSetEditHold,
    },
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
impl PreparedHvpatchProcessMm {
    fn binding(&self) -> carrick_kernel::kernel::MmBinding {
        match self {
            Self::Copied(mm) => mm.binding(),
            Self::Shared { lease, .. } => lease.binding(),
        }
    }

    fn asid_generation(&self) -> u64 {
        match self {
            Self::Copied(mm) => mm.asid_generation().generation(),
            Self::Shared { lease, .. } => lease.asid_generation().generation(),
        }
    }
}

/// Publish guest entry and re-check the page-table pause before crossing into
/// the engine. Together with the coordinator's SeqCst `quiescing` publication
/// and exact in-guest reads, this is the other half of the Dekker handshake:
/// either the executor observes the pause and parks, or the coordinator
/// observes the executor and kicks/drains it before editing.
#[cfg_attr(all(target_os = "macos", target_arch = "aarch64"), allow(dead_code))]
pub(super) fn enter_guest_or_park(
    in_guest: &carrick_hal::InGuestFlag,
    barrier: &crate::fork_quiesce::PtQuiesce,
) -> bool {
    in_guest.enter_guest();
    if !barrier.is_quiescing() {
        return true;
    }
    in_guest.leave_guest();
    barrier.park();
    false
}

/// Enter the guest for the loaded task, or park while its MM is paused.
///
/// The in-guest flag is stored before the fence is read (the occupancy
/// ordering in `carrick_kernel::kernel::mm_occupancy`). Before the vCPU runs
/// the MM, any foreign-COW invalidation published for it and not yet covered
/// by a broadcast is serviced here, on this vCPU: a vCPU that ran the MM
/// before the publication may still cache its old translations, and one
/// broadcast `TLBI ASIDE1IS` removes them from every PE.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(super) fn enter_hvpatch_guest_or_service_invalidation(
    in_guest: &carrick_hal::InGuestFlag,
    barrier: &crate::fork_quiesce::PtQuiesce,
    engine: &mut dyn std::any::Any,
    control: &crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
) -> Result<bool, carrick_hal::TrapError> {
    enter_hvpatch_guest_or_service_invalidation_inner(
        in_guest,
        barrier,
        control.cow_invalidation_binding(),
        |asid| {
            let engine = engine
                .downcast_mut::<carrick_vmm_hvf::hvf_aarch64_engine::HvfAarch64Engine>()
                .ok_or_else(|| {
                    carrick_hal::TrapError::Hypervisor(
                        "foreign COW invalidation reached a non-HVF owner engine".to_owned(),
                    )
                })?;
            <carrick_vmm_hvf::hvf_aarch64_engine::HvfAarch64Vmm as carrick_aarch64::persistent::Aarch64PersistentCarrier>::invalidate_loaded_asid(engine, asid)
        },
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn enter_hvpatch_guest_or_service_invalidation_inner(
    in_guest: &carrick_hal::InGuestFlag,
    barrier: &crate::fork_quiesce::PtQuiesce,
    cow_binding: Option<(
        &Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding>,
        &crate::hvpatch::CowInvalidationObserver,
    )>,
    mut invalidate: impl FnMut(u16) -> Result<(), carrick_hal::TrapError>,
) -> Result<bool, carrick_hal::TrapError> {
    in_guest.enter_guest();
    if !barrier.is_quiescing() {
        if let Some((binding, observer)) = cow_binding {
            binding.service_pending_cow_invalidation(observer, |generation| {
                invalidate(generation.raw())
            })?;
        } else {
            #[cfg(not(test))]
            return Err(carrick_hal::TrapError::Hypervisor(
                "HVPatch guest entry lacks its MM invalidation binding".to_owned(),
            ));
        }
        if !barrier.is_quiescing() {
            return Ok(true);
        }
    }
    in_guest.leave_guest();
    barrier.park();
    Ok(false)
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn enter_hvpatch_guest_or_service_invalidation_for_test(
    in_guest: &carrick_hal::InGuestFlag,
    barrier: &crate::fork_quiesce::PtQuiesce,
    binding: &Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding>,
    observer: &crate::hvpatch::CowInvalidationObserver,
    invalidate: impl FnMut(u16) -> Result<(), carrick_hal::TrapError>,
) -> Result<bool, carrick_hal::TrapError> {
    enter_hvpatch_guest_or_service_invalidation_inner(
        in_guest,
        barrier,
        Some((binding, observer)),
        invalidate,
    )
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn foreign_cow_task_binding_for_test(
    stage1: Arc<crate::hvpatch::Stage1MmLease>,
    mm: carrick_kernel::kernel::MmId,
) -> Result<Arc<crate::vcpu_loop::continuation::HvpatchTaskBinding>, carrick_hal::TrapError> {
    struct ExitJob;

    impl crate::vcpu_loop::continuation::PersistentQuantumJob for ExitJob {
        fn poll_quantum_with_engine(
            &mut self,
            _engine: &mut dyn std::any::Any,
            _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
        ) -> crate::vcpu_loop::executor::ExecutorExit {
            crate::vcpu_loop::executor::ExecutorExit::Exited
        }
    }

    crate::vcpu_loop::continuation::HvpatchTaskBinding::new_with_stage1_mm(
        crate::vcpu_loop::executor::TaskLoadIdentity {
            abi: carrick_abi::LinuxGuestAbi::Aarch64,
            version: 1,
            mm,
            asid_generation: stage1.asid_generation().generation(),
        },
        Arc::new(crate::vcpu_loop::continuation::HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            crate::vcpu_loop::continuation::LogicalJobCompletion::pending(),
        )),
        Box::new(()),
        stage1,
    )
    .map(Arc::new)
}

#[cfg(test)]
pub(crate) fn foreign_cow_handshake_test_lock() -> parking_lot::MutexGuard<'static, ()> {
    static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    LOCK.lock()
}

/// Keeps runtime provenance live while a non-cloneable reservation is owned
/// by the backend. Every pre-publication return abandons the authority record;
/// successful application has already consumed it, making Drop a no-op.
///
/// A slot is `None` when that half of the operation was never reserved — an
/// exec whose old mm stays owned by a live sharer arms no retirement — so the
/// guard covers a partially armed operation without inventing a transaction id.
pub(super) struct InventoryAbandon<'a, const N: usize> {
    authority: &'a carrick_kernel::kernel::FrameInventoryAuthority,
    transactions: [Option<carrick_hal::KernelTransactionId>; N],
}

impl<'a, const N: usize> InventoryAbandon<'a, N> {
    pub(super) const fn new(
        authority: &'a carrick_kernel::kernel::FrameInventoryAuthority,
        transactions: [Option<carrick_hal::KernelTransactionId>; N],
    ) -> Self {
        Self {
            authority,
            transactions,
        }
    }
}

impl<const N: usize> Drop for InventoryAbandon<'_, N> {
    fn drop(&mut self) {
        for transaction in self.transactions.into_iter().flatten() {
            self.authority.abandon(transaction);
        }
    }
}

enum ProcessForkStart {
    Busy,
    /// Exec or exit closed admission for good: `EAGAIN`.
    AdmissionClosed,
    /// A sibling process fork's transient close; retry when it lifts.
    AdmissionDeferred {
        observed_epoch: u64,
    },
    Admitted {
        admission: CloneAdmissionPermit,
    },
}

/// Serialize process forks before enrolling the winner in clone admission.
///
/// A losing forker is a registered sibling that the winner must quiesce. It
/// must therefore own no admission permit while it parks behind the process
/// barrier; otherwise the winner's admission drain cancels the loser and leaks
/// an internal arbitration event to Linux as `EAGAIN`.
fn try_begin_hvpatch_process_fork_with_admission(
    barrier: &crate::fork_quiesce::QuiesceBarrier,
    tid: ThreadId,
    admission_gate: &Arc<CloneAdmissionGate>,
) -> ProcessForkStart {
    if !barrier.try_begin_fork() {
        return ProcessForkStart::Busy;
    }
    match admission_gate.enroll_process_fork(tid) {
        CloneEnrollment::Admitted(admission) => ProcessForkStart::Admitted { admission },
        CloneEnrollment::Deferred { observed_epoch } => {
            barrier.end_fork();
            ProcessForkStart::AdmissionDeferred { observed_epoch }
        }
        CloneEnrollment::Refused => {
            barrier.end_fork();
            ProcessForkStart::AdmissionClosed
        }
    }
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub(super) struct ForkRequest {
    pub(super) flags: u64,
    pub(super) pidfd_out: Option<u64>,
    pub(super) clone_parent: bool,
    pub(super) parent_tid_addr: Option<u64>,
    pub(super) child_tid_addr: Option<u64>,
    pub(super) exit_signal: u32,
    pub(super) child_stack: u64,
    pub(super) vfork: Option<u64>,
}

pub(super) struct ProcessForkAttempt {
    pub(super) request: ForkRequest,
    pub(super) coordinator: Option<ProcessForkCoordinator>,
    pub(super) external_exec: Option<carrick_kernel::kernel::control::ExecWork>,
}

pub(super) struct PreparedVforkSuspension {
    pub(super) child_pid: i32,
    pub(super) request: SyscallRequest,
    pub(super) child: carrick_kernel::kernel::TaskKey,
    pub(super) wait: carrick_kernel::kernel::VforkParentWait,
    pub(super) activation: executor::PreparedVforkChildActivation,
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(super) fn rollback_and_settle_fork_prepare_error(
    kernel: &Kernel,
    parent_context: &carrick_kernel::kernel::KernelContext,
    installed_pidfd: Option<i32>,
    child_key: carrick_kernel::kernel::TaskKey,
    error: RuntimeError,
) -> Result<PreparedInProcessFork, RuntimeError> {
    if let Some(fd) = installed_pidfd {
        let _ =
            kernel
                .dispatcher
                .remove_installed_hvpatch_child_pidfd(parent_context, fd, child_key);
    }
    if let RuntimeError::Trap(carrick_hal::TrapError::OwnerForkWait(wait)) = error {
        return Ok(PreparedInProcessFork::ParkOnOwner(wait));
    }
    if let RuntimeError::Trap(carrick_hal::TrapError::OwnerForkRefused { errno }) = &error {
        let errno = if *errno == carrick_abi::LINUX_EBUSY || *errno == carrick_abi::LINUX_ESTALE {
            crate::linux_abi::LINUX_EAGAIN
        } else {
            *errno
        };
        return Ok(PreparedInProcessFork::Complete(Some(errno.guest_retval())));
    }
    Err(error)
}

pub(super) enum PreparedInProcessFork {
    ParkOnOwner(carrick_el1_abi::PortalOwnerWait),
    Complete(Option<i64>),
    SuspendVfork(PreparedVforkSuspension),
    Retry {
        request: ForkRequest,
        coordinator: Option<ProcessForkCoordinator>,
        external_exec: Option<carrick_kernel::kernel::control::ExecWork>,
        _subscription: ProcessForkRetrySubscription,
    },
}

pub(super) enum ProcessForkRetrySubscription {
    Barrier {
        _subscription: carrick_thread::fork_quiesce::QuiesceSubscription,
    },
    Lease {
        _subscription: carrick_hal::VcpuLeaseChangeSubscription,
    },
    Reservation {
        _subscription: Option<carrick_kernel::kernel::ReservationChangeSubscription>,
    },
    /// A process fork that found a sibling fork's transient clone-admission
    /// close; woken when that close lifts.
    Admission {
        _subscription: Option<super::CloneAdmissionChangeSubscription>,
    },
    /// A shared-MM fork refused while a sibling's exec reservation owns the
    /// parent's generation; woken when that reservation settles.
    ExecSettlement {
        _subscription: crate::hvpatch::ExecSettlementSubscription,
    },
}

struct ProcessForkRelease {
    barrier: Arc<crate::fork_quiesce::QuiesceBarrier>,
    quiesced: bool,
    drain: Option<carrick_hal::VcpuLeaseDrainGuard>,
    active: bool,
}

impl ProcessForkRelease {
    fn new(
        barrier: Arc<crate::fork_quiesce::QuiesceBarrier>,
        quiesced: bool,
        drain: carrick_hal::VcpuLeaseDrainGuard,
    ) -> Self {
        Self {
            barrier,
            quiesced,
            drain: Some(drain),
            active: true,
        }
    }

    fn release(&mut self) {
        if !self.active {
            return;
        }
        if self.quiesced {
            self.barrier.end_quiesce();
        }
        self.barrier.end_fork();
        drop(self.drain.take());
        self.active = false;
    }
}

impl Drop for ProcessForkRelease {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) struct ProcessForkCoordinator {
    barrier: Arc<crate::fork_quiesce::QuiesceBarrier>,
    process_admission: Option<CloneAdmissionPermit>,
    clone_admission: Option<ForkCloneAdmission>,
    drain: Option<carrick_hal::VcpuLeaseDrainGuard>,
    quiesced: bool,
    active: bool,
}

impl ProcessForkCoordinator {
    fn new(
        barrier: Arc<crate::fork_quiesce::QuiesceBarrier>,
        process_admission: CloneAdmissionPermit,
    ) -> Self {
        Self {
            barrier,
            process_admission: Some(process_admission),
            clone_admission: None,
            drain: None,
            quiesced: false,
            active: true,
        }
    }

    fn into_parts(mut self) -> (CloneAdmissionPermit, ForkCloneAdmission, ProcessForkRelease) {
        let release = ProcessForkRelease::new(
            Arc::clone(&self.barrier),
            self.quiesced,
            self.drain.take().unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::quiesce_coordinator",
                    "ProcessForkCoordinator missing unique vCPU lease-drain guard during decomposition"
                )
            }),
        );
        self.active = false;
        (
            self.process_admission.take().unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::quiesce_coordinator",
                    "ProcessForkCoordinator missing process admission token during decomposition"
                )
            }),
            self.clone_admission.take().unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::quiesce_coordinator",
                    "ProcessForkCoordinator missing clone admission token during decomposition"
                )
            }),
            release,
        )
    }
}

impl Drop for ProcessForkCoordinator {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if self.quiesced {
            self.barrier.end_quiesce();
        }
        self.barrier.end_fork();
        drop(self.drain.take());
    }
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E>
where
    E::SiblingSpec: 'static,
    E::ProcessSpec: 'static,
{
    pub(super) fn prepare_in_process_fork<M, O>(
        &mut self,
        kernel: &Kernel,
        parent_context: &carrick_kernel::kernel::KernelContext,
        memory: &mut M,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        ops: &mut O,
        attempt: ProcessForkAttempt,
    ) -> Result<PreparedInProcessFork, RuntimeError>
    where
        M: carrick_kernel::dispatch::CurrentMmMemory + 'static,
        O: HvpatchProcessBackendOps<E, M>,
    {
        let ProcessForkAttempt {
            request,
            coordinator,
            mut external_exec,
        } = attempt;
        let is_external_exec = external_exec.is_some();
        let Some(parent_process) = kernel.hvpatch_process.as_ref() else {
            return Err(RuntimeError::Configuration(
                "in-process fork requested without hvpatch process context".to_owned(),
            ));
        };
        let process_barrier = kernel.process_fork_barrier.as_ref().ok_or_else(|| {
            RuntimeError::Configuration(
                "in-process fork requested without a process-local barrier".to_owned(),
            )
        })?;
        let clone_flags = carrick_abi::LinuxCloneFlags::from_bits_retain(request.flags);
        // `request.exit_signal` is authoritative for both clone spellings: the
        // legacy `CSIGNAL` byte was already lowered out of `flags` by dispatch
        // and `clone3` never carries one there.
        let clone_plan = match carrick_kernel::kernel::ClonePlan::from_flags(clone_flags) {
            Ok(plan) => plan.with_exit_signal(
                carrick_kernel::kernel::ChildExitSignal::for_clone_request(request.exit_signal),
            ),
            Err(_) => {
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EINVAL.guest_retval(),
                )));
            }
        };
        let scheduler = kernel
            .hvpatch_runtime
            .as_ref()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "kernel::runtime_binding",
                    "KernelState missing HVPatch runtime reference during fork barrier subscription setup: task_key={:?}",
                    parent_context.task().key()
                )
            })
            .continuation_services(parent_context.kernel())
            .0;
        let wake_thread = parent_context.thread().key();
        // A losing forker waits for the fork TOKEN (`end_fork`), not for a
        // quiesce: the winner raises `quiescing` only part-way through its
        // fork, so a quiesce-oriented subscription answers `Ready` in that
        // window and looping on it spun the loser on its executor forever,
        // holding the clone reservation the winner was waiting to close
        // (forkexecstorm, 2026-09-12). `None` means the token was free at the
        // subscribe instant: retry `try_begin_fork` instead of parking.
        let subscribe_barrier = || {
            let observed = process_barrier.publication_generation();
            let wake_scheduler = Arc::clone(&scheduler);
            match process_barrier.subscribe_fork_release(
                observed,
                Arc::new(move |_| {
                    let _ = if is_external_exec {
                        wake_scheduler.wake_control(wake_thread)
                    } else {
                        wake_scheduler.wake(wake_thread)
                    };
                }),
            ) {
                carrick_thread::fork_quiesce::QuiesceEnrollment::Ready(_) => None,
                carrick_thread::fork_quiesce::QuiesceEnrollment::Subscribed(subscription) => {
                    Some(ProcessForkRetrySubscription::Barrier {
                        _subscription: subscription,
                    })
                }
            }
        };
        // A losing process forker becomes a blocked logical task. It owns no
        // admission permit, pthread, or vCPU while waiting for the current
        // coordinator's exact barrier publication.
        // A fork that finds a sibling fork's transient admission close is
        // ordering, not exhaustion: Linux runs the two forks back to back.
        // Park on the close's change epoch and start over.
        let defer_on_admission = |observed_epoch, request, external_exec| {
            let wake_scheduler = Arc::clone(&scheduler);
            let subscription = kernel.clone_admission.subscribe_change(
                observed_epoch,
                Arc::new(move || {
                    let _ = if is_external_exec {
                        wake_scheduler.wake_control(wake_thread)
                    } else {
                        wake_scheduler.wake(wake_thread)
                    };
                }),
            );
            tracing::debug!("hvpatch fork deferred behind a sibling fork's admission close");
            PreparedInProcessFork::Retry {
                request,
                coordinator: None,
                external_exec,
                _subscription: ProcessForkRetrySubscription::Admission {
                    _subscription: subscription,
                },
            }
        };
        let mut coordinator = match coordinator {
            Some(coordinator) => coordinator,
            None => match try_begin_hvpatch_process_fork_with_admission(
                process_barrier,
                self.this_tid,
                &kernel.clone_admission,
            ) {
                ProcessForkStart::Admitted { admission } => {
                    ProcessForkCoordinator::new(Arc::clone(process_barrier), admission)
                }
                ProcessForkStart::AdmissionClosed => {
                    return Ok(PreparedInProcessFork::Complete(Some(
                        crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                    )));
                }
                ProcessForkStart::AdmissionDeferred { observed_epoch } => {
                    return Ok(defer_on_admission(observed_epoch, request, external_exec));
                }
                ProcessForkStart::Busy => loop {
                    // Subscribe, THEN retry the token: a release published
                    // between the two consumes the subscription and wakes us.
                    let subscription = subscribe_barrier();
                    match try_begin_hvpatch_process_fork_with_admission(
                        process_barrier,
                        self.this_tid,
                        &kernel.clone_admission,
                    ) {
                        ProcessForkStart::Admitted { admission } => {
                            drop(subscription);
                            break ProcessForkCoordinator::new(
                                Arc::clone(process_barrier),
                                admission,
                            );
                        }
                        ProcessForkStart::AdmissionClosed => {
                            return Ok(PreparedInProcessFork::Complete(Some(
                                crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                            )));
                        }
                        ProcessForkStart::AdmissionDeferred { observed_epoch } => {
                            drop(subscription);
                            return Ok(defer_on_admission(observed_epoch, request, external_exec));
                        }
                        ProcessForkStart::Busy => match subscription {
                            Some(subscription) => {
                                return Ok(PreparedInProcessFork::Retry {
                                    request,
                                    coordinator: None,
                                    external_exec,
                                    _subscription: subscription,
                                });
                            }
                            // The token was free when we looked and another
                            // forker took it since; its `end_fork` publishes,
                            // so the next subscription parks.
                            None => continue,
                        },
                    }
                },
            },
        };
        let process_fork_admission = coordinator.process_admission.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "vcpu_loop::quiesce_coordinator",
                "ProcessForkCoordinator missing process admission token during cancellation check: task_key={:?}",
                parent_context.task().key()
            )
        });
        if kernel.process_exiting() || process_fork_admission.is_cancelled() {
            return Ok(PreparedInProcessFork::Complete(Some(
                crate::linux_abi::LINUX_EAGAIN.guest_retval(),
            )));
        }
        // The process-fork coordinator above serializes competing forks, but
        // thread clones can still enroll against the same parent task. Close
        // clone admission before reserving the kernel transaction, then let
        // every clone which enrolled before this close finish publication.
        // Otherwise a new clone can take the task reservation after this fork
        // starts and then remain registered while waiting for the reservation,
        // forming a circular wait with sibling quiescence.
        if coordinator.clone_admission.is_none() {
            match process_fork_admission.try_close_for_fork(self.this_tid) {
                Ok(super::ForkCloseAttempt::Closed(admission)) => {
                    coordinator.clone_admission = Some(admission);
                }
                // Park on the ADMISSION gate's epoch: the permits we yield to
                // publish that epoch when they release, and a clone that
                // backs off (task busy, publication busy) publishes nothing
                // else. Parking on the kernel reservation epoch here stranded
                // the winner, and with it the loser on the fork token and the
                // deferred clone behind the close (forkexecstorm hang at the
                // first vfork, `fes3cap/cap-1-7`, 2026-09-12).
                Ok(super::ForkCloseAttempt::PermitsInFlight { observed_epoch }) => {
                    let wake_scheduler = Arc::clone(&scheduler);
                    let subscription = kernel.clone_admission.subscribe_change(
                        observed_epoch,
                        Arc::new(move || {
                            let _ = if is_external_exec {
                                wake_scheduler.wake_control(wake_thread)
                            } else {
                                wake_scheduler.wake(wake_thread)
                            };
                        }),
                    );
                    return Ok(PreparedInProcessFork::Retry {
                        request,
                        coordinator: Some(coordinator),
                        external_exec,
                        _subscription: ProcessForkRetrySubscription::Admission {
                            _subscription: subscription,
                        },
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "hvpatch fork lost clone-admission ownership; fork(2) = EAGAIN");
                    return Ok(PreparedInProcessFork::Complete(Some(
                        crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                    )));
                }
            }
        }
        let parent_pid = parent_process.pid();
        let forking_tid = self.this_tid.raw();
        let emit_fork_runtime_stage =
            |phase: carrick_observability::probes::HvpatchForkRuntimeStagePhase,
             started: Instant,
             child_pid: i32| {
                let elapsed_ns = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                crate::probes::hvpatch_fork_runtime_stage(
                    carrick_observability::probes::HvpatchForkRuntimeStage::new(
                        phase,
                        parent_pid,
                        child_pid,
                        forking_tid,
                        elapsed_ns,
                    ),
                );
            };
        let fork_total_started = Instant::now();
        let mut fork_stage_started = fork_total_started;
        // Raise the barrier whenever this process has ANOTHER thread that can
        // execute guest code. Live vCPU leases omit every sibling parked in a
        // futex / epoll / fd wait, so lease membership cannot authorize
        // skipping the barrier: those siblings may wake independently through
        // a host fd, `EVFILT_TIMER`, cross-process shared-futex wake, or the
        // signal pump. The identity-aware drain below separately freezes lease
        // registration once all current sibling leases have withdrawn.
        //
        // What matters here is that `quiescing` is RAISED from durable task
        // membership, so a lease-less sibling woken mid-transaction parks at
        // the barrier instead of resuming into it.
        // Kernel thread membership is durable across block/preempt/queue
        // boundaries. Address-space occupancy is deliberately transient and
        // can be empty while a same-task sibling is wakeable, so it cannot
        // authorize skipping the COW barrier. (Which vCPUs run the parent MM
        // right now is the COW pause's question below: it drains every vCPU
        // running it, including one whose executor loaded another process's
        // thread.)
        let fork_participants = match parent_context
            .task()
            .fork_barrier_participants(parent_context.thread().key())
        {
            Ok(participants) => participants,
            Err(error) => {
                tracing::warn!(%error, "hvpatch fork participant witness minting failed; fork(2) = EAGAIN");
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )));
            }
        };
        let quiesce_required = fork_participants.requires_quiesce();
        let quiesce_poll_iterations = 0_u64;
        if quiesce_required && !coordinator.quiesced {
            process_barrier.set_quiescing();
            coordinator.quiesced = true;
            fork_participants.kick_participants(&*self.kicker);
            self.futex.notify_signal_pending();
            self.platform_futex.notify_signal_pending();
            kernel.signal_arrival.wake_all_waiters();
        }
        let wake_scheduler = Arc::clone(&scheduler);
        match self.kicker.subscribe_lease_drain(
            self.this_tid,
            Arc::new(move || {
                let _ = if is_external_exec {
                    wake_scheduler.wake_control(wake_thread)
                } else {
                    wake_scheduler.wake(wake_thread)
                };
            }),
        ) {
            carrick_hal::VcpuLeaseDrainEnrollment::Frozen(guard) => {
                if coordinator.drain.is_some() {
                    carrick_fatal!(
                        "vcpu_loop::quiesce_coordinator",
                        "publishing a second unique vCPU lease-drain guard into one ProcessForkCoordinator: task_key={:?}",
                        parent_context.task().key()
                    );
                }
                coordinator.drain = Some(guard);
            }
            carrick_hal::VcpuLeaseDrainEnrollment::Waiting { subscription, .. } => {
                if process_fork_admission.is_cancelled() {
                    return Ok(PreparedInProcessFork::Complete(Some(
                        crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                    )));
                }
                fork_participants.kick_participants(&*self.kicker);
                self.futex.notify_signal_pending();
                self.platform_futex.notify_signal_pending();
                kernel.signal_arrival.wake_all_waiters();
                return Ok(PreparedInProcessFork::Retry {
                    request,
                    coordinator: Some(coordinator),
                    external_exec,
                    _subscription: ProcessForkRetrySubscription::Lease {
                        _subscription: subscription,
                    },
                });
            }
            carrick_hal::VcpuLeaseDrainEnrollment::Busy { subscription, .. } => {
                if process_fork_admission.is_cancelled() {
                    return Ok(PreparedInProcessFork::Complete(Some(
                        crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                    )));
                }
                return Ok(PreparedInProcessFork::Retry {
                    request,
                    coordinator: Some(coordinator),
                    external_exec,
                    _subscription: ProcessForkRetrySubscription::Lease {
                        _subscription: subscription,
                    },
                });
            }
        }
        let (process_fork_admission, fork_clone_admission, mut process_fork_release) =
            coordinator.into_parts();
        let quiesce_elapsed_ns = fork_stage_started
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64;
        crate::probes::hvpatch_fork_quiesce(
            carrick_observability::probes::HvpatchForkQuiesce::new(
                parent_pid,
                forking_tid,
                fork_participants.initial_sibling_count_for_probe(),
                quiesce_poll_iterations,
                quiesce_elapsed_ns,
            ),
        );
        crate::probes::hvpatch_fork_runtime_stage(
            carrick_observability::probes::HvpatchForkRuntimeStage::new(
                carrick_observability::probes::HvpatchForkRuntimeStagePhase::Quiesce,
                parent_pid,
                0,
                forking_tid,
                quiesce_elapsed_ns,
            ),
        );

        fork_stage_started = Instant::now();
        if process_fork_admission.is_cancelled() {
            return Ok(PreparedInProcessFork::Complete(Some(
                crate::linux_abi::LINUX_EAGAIN.guest_retval(),
            )));
        }
        // Reserve carrier job custody before any Kernel/backend child
        // publication. Container close rejects a new reservation, while a
        // reservation which won before close remains valid through the
        // transaction and may activate its exact completion during the drain.
        let process_job_reservation = match kernel.reserve_hvpatch_persistent_process_job() {
            Ok(reservation) => reservation,
            Err(RuntimeError::CarrierClosing | RuntimeError::CarrierClosed) => {
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )));
            }
            Err(error) => return Err(error),
        };
        // Clone admission is closed and all previously enrolled clone
        // publications have drained before quiescence. Take the authoritative
        // task transaction only after every sibling has either parked or
        // completed its exit transaction. Reserving it before quiescence forms
        // a cycle with a sibling which starts exit concurrently: the fork owns
        // the task and waits for the sibling registration, while the sibling
        // remains registered waiting for the task reservation.
        let observed_reservation_epoch = parent_process.kernel_graph().reservation_epoch();
        let reservation_result = if is_external_exec {
            parent_process.kernel_graph().reserve_external_peer_root(
                parent_context,
                clone_plan,
                format!("carrier-exec-peer-of-{}", parent_process.pid()),
            )
        } else {
            parent_process.kernel_graph().reserve_fork(
                parent_context,
                clone_plan,
                format!("hvpatch-child-of-{}", parent_process.pid()),
                None,
            )
        };
        let reservation = match reservation_result {
            Ok(reservation) => reservation,
            Err(carrick_kernel::kernel::KernelOperationError::TaskBusy(busy)) => {
                // Another kernel transaction (a sibling's exit, a wait, an
                // exec) holds one of the tasks this fork reserves. That is
                // ordering, not exhaustion: wait for the reservation epoch to
                // move, as the clone-admission close above does, instead of
                // handing the guest `EAGAIN` for a condition it cannot act on.
                let wake_scheduler = Arc::clone(&scheduler);
                let subscription = parent_process.kernel_graph().subscribe_reservation_change(
                    observed_reservation_epoch,
                    Arc::new(move || {
                        let _ = if is_external_exec {
                            wake_scheduler.wake_control(wake_thread)
                        } else {
                            wake_scheduler.wake(wake_thread)
                        };
                    }),
                );
                tracing::debug!(
                    ?busy,
                    "hvpatch fork deferred behind a kernel task reservation"
                );
                return Ok(PreparedInProcessFork::Retry {
                    request,
                    coordinator: None,
                    external_exec,
                    _subscription: ProcessForkRetrySubscription::Reservation {
                        _subscription: subscription,
                    },
                });
            }
            Err(
                error @ carrick_kernel::kernel::KernelOperationError::ProcessLimitExceeded {
                    ..
                },
            ) => {
                // Reaching RLIMIT_NPROC is an expected guest-visible resource
                // result, not a degraded carrier condition.  Keep the detail
                // available to opt-in diagnostics without leaking a host WARN
                // into the guest's stderr stream.
                tracing::debug!(%error, "hvpatch fork reached the guest process limit");
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )));
            }
            Err(error) => {
                tracing::warn!(%error, "hvpatch kernel child reservation failed; fork(2) = EAGAIN");
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )));
            }
        };
        let shares_mm = clone_plan.mm() == carrick_kernel::kernel::CloneObjectMode::Share;
        let child_id = reservation.child_id();
        let guest_child_pid = reservation.visible_child_id();
        let child_pid = child_id.raw();
        let parent_task = parent_context.task().key();
        let prepared_mm = if shares_mm {
            // A shared-MM child joins the parent's owner set, which an exec on
            // ANY task sharing that generation freezes for its duration (the
            // reservation pins RetainOldMm/RetireOldMm). The per-process
            // clone-admission gate cannot see that exec: it belongs to the
            // sibling vfork child's own `KernelState`. Admit against the MM
            // scope instead, BEFORE kernel publication, so a conflict is a
            // woken retry (Go os/exec vforks concurrently from several
            // threads) and never the post-publication abort it used to be.
            let hold = loop {
                let settlement = parent_process.mm_resources().exec_settlement_epoch();
                match parent_process
                    .mm_resources()
                    .hold_owner_set_edit(parent_task)
                {
                    Ok(hold) => break hold,
                    Err(crate::hvpatch::MmResourcesError::ExecReservationConflict(conflict)) => {
                        let wake_scheduler = Arc::clone(&scheduler);
                        match parent_process.mm_resources().subscribe_exec_settlement(
                            settlement,
                            Arc::new(move |_| {
                                let _ = if is_external_exec {
                                    wake_scheduler.wake_control(wake_thread)
                                } else {
                                    wake_scheduler.wake(wake_thread)
                                };
                            }),
                        ) {
                            crate::hvpatch::ExecSettlementEnrollment::Ready => continue,
                            crate::hvpatch::ExecSettlementEnrollment::Subscribed(subscription) => {
                                tracing::debug!(
                                    ?conflict,
                                    "shared-MM fork deferred behind a sibling exec reservation"
                                );
                                return Ok(PreparedInProcessFork::Retry {
                                    request,
                                    coordinator: None,
                                    external_exec,
                                    _subscription: ProcessForkRetrySubscription::ExecSettlement {
                                        _subscription: subscription,
                                    },
                                });
                            }
                        }
                    }
                    Err(error) => {
                        return Err(RuntimeError::Configuration(format!(
                            "admit exact shared HVPatch MM for vfork: {error}"
                        )));
                    }
                }
            };
            match parent_process.mm_resources().lease(parent_task) {
                Ok(lease) => PreparedHvpatchProcessMm::Shared {
                    parent_task,
                    lease,
                    hold,
                },
                Err(error) => {
                    return Err(RuntimeError::Configuration(format!(
                        "retain exact shared HVPatch MM for vfork: {error}"
                    )));
                }
            }
        } else {
            match parent_process.mm_resources().prepare_child() {
                Ok(prepared) => PreparedHvpatchProcessMm::Copied(prepared),
                Err(error) => {
                    tracing::warn!(%error, "hvpatch stage-1 root-slot preparation failed; fork(2) = EAGAIN");
                    return Ok(PreparedInProcessFork::Complete(Some(
                        crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                    )));
                }
            }
        };
        let child_binding = prepared_mm.binding();
        let root_slot = match &prepared_mm {
            PreparedHvpatchProcessMm::Copied(prepared) => {
                let Some(root_slot) = prepared.root_slot() else {
                    return Err(RuntimeError::Configuration(
                        "hvpatch prepared child has no stage-1 root slot".to_owned(),
                    ));
                };
                Some(root_slot)
            }
            PreparedHvpatchProcessMm::Shared { .. } => None,
        };
        let child_tid = ThreadId::from_guest_supplied_tid(child_pid);
        // The kernel mm association follows Linux clone semantics even while
        // the K1 execution adapter still prepares a stage-1 root slot for the
        // vCPU. CLONE_VM (including vfork) shares the exact parent `Mm`; plain
        // fork publishes the prepared root-slot backend as the child's copied mm.
        let prepared_result = if clone_plan.mm() == carrick_kernel::kernel::CloneObjectMode::Share {
            reservation.prepare_shared_mm(child_tid)
        } else {
            let PreparedHvpatchProcessMm::Copied(prepared) = &prepared_mm else {
                carrick_fatal!(
                    "hvpatch::mm_preparation",
                    "PreparedHvpatchProcessMm variant mismatch: expected Copied MM preparation for unshared child MM, child_tid={child_tid}"
                );
            };
            reservation.prepare_with_mm_backend(prepared.backend(), child_tid)
        };
        let mut prepared_fork = match prepared_result {
            Ok(prepared) => prepared,
            Err(error) => {
                return Err(RuntimeError::Configuration(format!(
                    "prepare authoritative hvpatch child: {error}"
                )));
            }
        };
        if is_external_exec {
            prepared_fork.retain_stdio_only().map_err(|error| {
                RuntimeError::Configuration(format!(
                    "prepare logical exec selected file table: {error}"
                ))
            })?;
        }
        let child_mm_id = prepared_fork.child_mm_id();
        // Page-table authority over the PARENT MM comes FIRST, before the
        // frame-inventory reservation and the mm transaction, so fork
        // orders P -> transaction exactly like the mmap/munmap/mprotect editors
        // (`SyscallMmPhase::Mutation` pauses, then `unmap_range` takes the
        // mm transaction for alias teardown). Taking a topology transaction first
        // and pausing later inverted that order: a sibling `munmap` holding
        // the pt-barrier coordinator blocked on the transaction this forker held
        // while the forker parked in the election, and only the 30 s election
        // budget turned the cycle into fork(2) = EAGAIN instead of a hang (`bt all` of the
        // stalled carrier, 2026-09-02).
        //
        // Sole exact-MM authority is the cheap arm, but it is only ever
        // instantaneous: the process fork barrier parks siblings by DURABLE
        // task membership, while slot occupancy is transient, so a
        // sibling that withdrew its vCPU lease into a lease-releasing host
        // wait, or is between wake and park, still counts. A multithreaded
        // parent (every Go program) therefore lost sole authority on a
        // steady fraction of forks and lowered fork(2) to EAGAIN -- 27-33
        // per go os/exec run under four concurrent lanes -- for a condition
        // Linux never reports. Pause-modify-resume is the same authority the
        // editors use against live siblings, so take it here too; only a
        // real pause failure remains EAGAIN. Every early return below drops
        // the authority (ending the pause) before the retry re-enters.
        let mut admitted_mm_executor = None;
        let mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation =
            match self.guest_execution.as_mut() {
                Some(participation) => participation,
                None => admitted_mm_executor.insert(
                    kernel.dispatcher.enter_mm_executor().map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "admit exact-MM fork publication authority: {error}"
                        ))
                    })?,
                ),
            };
        let parent_mm_id = parent_context.shared().mm().id();
        let owner_mm = mm_executor.has_admitted_el1_owner();
        let parent_mutation = if owner_mm {
            ForkMemoryAuthority::Owner(
                carrick_kernel::dispatch::mm_mutation::from_owner_executor(mm_executor)
                    .ok_or_else(|| {
                        RuntimeError::Configuration(
                            "admitted fork lost owner task/custody authority".into(),
                        )
                    })?,
            )
        } else {
            ForkMemoryAuthority::Setup(
                match carrick_kernel::dispatch::mm_mutation::from_executor(mm_executor) {
                    Ok(mutation) => mutation,
                    Err(install_failure) => {
                        tracing::warn!(?install_failure, "setup fork could not pause parent MM");
                        return Ok(PreparedInProcessFork::Complete(Some(
                            crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                        )));
                    }
                },
            )
        };
        if let ForkMemoryAuthority::Setup(setup) = &parent_mutation {
            if let Some(engine) = (memory as &dyn std::any::Any).downcast_ref::<E>() {
                super::signal::reconcile_guest_frame_commits(&kernel.dispatcher, engine, setup)?;
            }
            if !shares_mm {
                let permit = setup.host_alias_permit();
                if let Err(error) = kernel.dispatcher.with_kernel_resources(parent_context, || {
                    kernel
                        .dispatcher
                        .reconcile_el1_deferred_returns(&permit, memory)
                }) {
                    tracing::warn!(
                        ?error,
                        "setup fork could not settle EL1 stock and owed returns"
                    );
                    return Ok(PreparedInProcessFork::Complete(Some(
                        crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                    )));
                }
            }
            if (memory as &dyn std::any::Any).is::<E>() {
                carrick_hal::host_residency::with_host_residency(|table| {
                    table.retire_overlapping(parent_mm_id.raw(), 0, u64::MAX);
                });
            }
        }
        let mut inventory_transaction = None;
        let mut inventory_reserve =
            |frame_candidates: usize,
             mapping_candidates: usize,
             capacity: carrick_hal::FrameEventCapacity|
             -> Result<carrick_hal::FrameInventoryReservation, RuntimeError> {
                let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
                    carrick_observability::probes::HvpatchTopologyOperation::InProcessFork,
                    parent_process.pid(),
                    self.this_tid.raw(),
                );
                let reservation = parent_process
                    .kernel_graph()
                    .reserve_frame_inventory(frame_candidates, mapping_candidates, capacity)
                    .map_err(|error| {
                        RuntimeError::Configuration(format!(
                            "reserve HVPatch child frame inventory: {error}"
                        ))
                    })?;
                inventory_transaction = Some(reservation.transaction());
                drop(registry);
                Ok(reservation)
            };
        let inventory_preparation = if shares_mm {
            HvpatchProcessInventoryPreparation::SharedMm {
                kernel_mm: child_mm_id.raw(),
            }
        } else {
            HvpatchProcessInventoryPreparation::Copied(&mut inventory_reserve)
        };
        // The reservation and its complete bounded storage exist before this
        // MM transaction. Keep it local until every guest-pointer/pidfd preflight
        // succeeds, so EFAULT cannot occupy the backend's one process slot.
        let mut topology = parent_mutation.begin_transaction();
        topology.set_identity(parent_process.pid(), self.this_tid.raw());
        emit_fork_runtime_stage(
            carrick_observability::probes::HvpatchForkRuntimeStagePhase::ProcessAllocate,
            fork_stage_started,
            child_pid,
        );
        let child_key = prepared_fork.child_key();

        let mut owner_parent_admission = if matches!(parent_mutation, ForkMemoryAuthority::Owner(_))
        {
            use carrick_hal::stage1_mm::Stage1MmProjection;
            let lease = parent_process
                .mm_resources()
                .lease(parent_context.task().key())
                .map_err(|error| {
                    RuntimeError::Configuration(format!("fork parent ASID admission: {error}"))
                })?;
            Some(lease.admit_borrowed_ttbr0().ok_or_else(|| {
                RuntimeError::Configuration("fork parent ASID generation closed".into())
            })?)
        } else {
            None
        };
        let Some(parent_tid_original) = ops.read_optional_fork_output(
            memory,
            request.parent_tid_addr,
            &mut owner_parent_admission,
        ) else {
            return Ok(PreparedInProcessFork::Complete(Some(
                crate::linux_abi::LINUX_EFAULT.guest_retval(),
            )));
        };
        let Some(pidfd_original) =
            ops.read_optional_fork_output(memory, request.pidfd_out, &mut owner_parent_admission)
        else {
            return Ok(PreparedInProcessFork::Complete(Some(
                crate::linux_abi::LINUX_EFAULT.guest_retval(),
            )));
        };
        let Some(_child_tid_original) = ops.read_optional_fork_output(
            memory,
            request.child_tid_addr,
            &mut owner_parent_admission,
        ) else {
            return Ok(PreparedInProcessFork::Complete(Some(
                crate::linux_abi::LINUX_EFAULT.guest_retval(),
            )));
        };
        fork_stage_started = Instant::now();
        let installed_pidfd = if request.pidfd_out.is_some() {
            match kernel
                .dispatcher
                .install_reserved_hvpatch_child_pidfd(parent_context, &mut prepared_fork)
            {
                Ok(fd) => Some(fd),
                Err(errno) => {
                    return Ok(PreparedInProcessFork::Complete(Some(errno.guest_retval())));
                }
            }
        } else {
            None
        };
        let rollback_pidfd = |fd: Option<i32>| {
            if let Some(fd) = fd {
                let _ = kernel.dispatcher.remove_installed_hvpatch_child_pidfd(
                    parent_context,
                    fd,
                    child_key,
                );
            }
        };
        emit_fork_runtime_stage(
            carrick_observability::probes::HvpatchForkRuntimeStagePhase::PidfdParent,
            fork_stage_started,
            child_pid,
        );

        fork_stage_started = Instant::now();
        let (task_key, thread_key, _, generation) = prepared_fork.prepared_execution_identity();
        let asid_generation = prepared_mm.asid_generation();
        let identity = carrick_aarch64::task_only::CarrierTaskIdentity {
            task_serial: task_key.serial.raw(),
            thread_serial: thread_key.serial.raw(),
            execution_generation: generation.raw(),
            linux_pid: child_pid,
            linux_tid: child_pid,
            asid: child_binding.asid.raw(),
        };
        let prepared_dispatch_mm = match kernel.dispatcher.prepare_fork_mm(
            parent_context.shared().mm().id(),
            child_mm_id,
            clone_plan.mm(),
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "dispatcher fork preparation rejected semantic MM projection; fork(2) = EAGAIN"
                );
                rollback_pidfd(installed_pidfd);
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )));
            }
        };
        let table_arena_source = match &prepared_mm {
            PreparedHvpatchProcessMm::Copied(prepared) => Some(prepared.table_arena_source()),
            PreparedHvpatchProcessMm::Shared { .. } => None,
        };
        // Publish only a closed owner root. Its contents are built by Fork;
        // no host child rows are imported before or after the portal service.
        let mut owner_child_publication =
            if matches!(parent_mutation, ForkMemoryAuthority::Owner(_)) && !shares_mm {
                Some(
                    prepared_dispatch_mm
                        .publish_owner_child_address_space(
                            child_binding.ttbr0.raw(),
                            child_binding.ttbr0.raw(),
                        )
                        .ok_or_else(|| {
                            RuntimeError::Configuration(
                                "owner fork closed child publication refused".into(),
                            )
                        })?,
                )
            } else {
                None
            };
        let (prepared_backend, cpu, child_kicker) = match ops.prepare(
            memory,
            inventory_preparation,
            carrick_hal::ProcessForkRequest {
                entry: carrick_hal::GuestEntryRegs {
                    return_value: 0,
                    stack: (request.child_stack != 0).then_some(request.child_stack),
                    tls: None,
                },
                child_ttbr0: child_binding.ttbr0.raw(),
                root_slot_base: root_slot.map_or(0, |slot| slot.base()),
                root_slot_size: root_slot.map_or(0, |slot| slot.size()),
                plan: prepared_dispatch_mm.fork_projection_plan(),
                child_tid,
                forking_tid: self.this_tid,
                table_arena_source,
            },
            identity,
            child_mm_id.raw(),
            asid_generation,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                return rollback_and_settle_fork_prepare_error(
                    kernel,
                    parent_context,
                    installed_pidfd,
                    child_key,
                    error,
                );
            }
        };
        if let Some(scope) = kernel.dispatcher.work_scope() {
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::PageTableImageAllocations,
                ops.last_fork_stage1_image_allocations(memory),
            );
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::HostMappingAllocations,
                ops.last_fork_host_mapping_allocations(memory),
            );
            let _ = scope.add(
                carrick_observability::work_meter::WorkMetric::ForkProjectionRowsVisited,
                ops.last_fork_projection_rows_visited(memory),
            );
        }
        if external_exec
            .as_mut()
            .is_some_and(|work| !work.begin_publication())
        {
            if let Err(error) =
                ops.abort_and_rollback_prepared(prepared_backend, memory, !shares_mm)
            {
                return Err(ops.fail_stop(error));
            }
            rollback_pidfd(installed_pidfd);
            return Ok(PreparedInProcessFork::Complete(Some(
                crate::linux_abi::LINUX_EAGAIN.guest_retval(),
            )));
        }
        // The arm is recorded: make it live before the parent copyout below
        // can take a host COW on an armed span.
        if !shares_mm {
            ops.arm_parent(memory);
        }
        let _inventory_abandon = inventory_transaction.map(|tx| {
            InventoryAbandon::new(parent_process.kernel_graph().frame_inventory(), [Some(tx)])
        });
        emit_fork_runtime_stage(
            carrick_observability::probes::HvpatchForkRuntimeStagePhase::ProcessSpec,
            fork_stage_started,
            child_pid,
        );

        // Install the child's MM under the page-table authority taken above,
        // before the topology lock.
        let permit = parent_mutation.host_alias_permit();
        let mut child_dispatcher = match kernel.dispatcher.fork_clone_with_prepared_mm_authorized(
            parent_mm_id,
            child_mm_id,
            parent_process.pid() as u32,
            child_pid as u32,
            prepared_dispatch_mm,
            &permit,
        ) {
            Ok(dispatcher) => dispatcher,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "dispatcher fork install rejected stale parent revision; fork(2) = EAGAIN"
                );
                if let Err(error) =
                    ops.abort_and_rollback_prepared(prepared_backend, memory, !shares_mm)
                {
                    return Err(ops.fail_stop(error));
                }
                rollback_pidfd(installed_pidfd);
                return Ok(PreparedInProcessFork::Complete(Some(
                    crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                )));
            }
        };
        if external_exec.is_some() {
            child_dispatcher.init_external_exec_stdio();
        }
        let child_registry = Arc::new(ThreadRegistry::new(child_tid));
        let child_futex = Arc::new(crate::thread::FutexTable::new());
        let child_platform_futex = (self.platform_futex_factory)(Arc::clone(&child_futex));
        let child_threads = VcpuThreadRegistry::new();

        // The kernel reservation owns the independently allocated namespace
        // PID until commit. Copy out that captured visible identity while all
        // backend keys continue to use the carrier-global TaskId.
        let parent_outputs_published = request.parent_tid_addr.is_none_or(|address| {
            ops.write_fork_parent_output(
                memory,
                address,
                &guest_child_pid.to_le_bytes(),
                &mut owner_parent_admission,
            )
            .is_ok()
        }) && match (request.pidfd_out, installed_pidfd) {
            (Some(address), Some(fd)) => ops
                .write_fork_parent_output(
                    memory,
                    address,
                    &fd.to_le_bytes(),
                    &mut owner_parent_admission,
                )
                .is_ok(),
            (None, _) => true,
            (Some(_), None) => false,
        };
        if !parent_outputs_published {
            tracing::error!(
                parent_pid,
                child_pid,
                "parent fork copyout diverged from successful preflight after child materialization"
            );
            carrick_fatal!(
                "vcpu_loop::quiesce_copyout",
                "parent fork copyout diverged from preflight after child process was materialized: parent_pid={parent_pid}, child_pid={child_pid}"
            );
        }
        if let Err(error) = check_hvpatch_process_failpoint(
            parent_context.task(),
            HvpatchProcessFailpoint::ParentCopyout,
        )
        .and_then(|()| {
            check_hvpatch_process_failpoint(
                parent_context.task(),
                HvpatchProcessFailpoint::BackendCommit,
            )
        })
        .and_then(|()| {
            check_hvpatch_process_failpoint(
                parent_context.task(),
                HvpatchProcessFailpoint::KernelCommit,
            )
        }) {
            if let (Some(address), Some(bytes)) =
                (request.parent_tid_addr, parent_tid_original.as_ref())
            {
                ops.write_fork_parent_output(memory, address, bytes, &mut owner_parent_admission).unwrap_or_else(|_| {
                    carrick_fatal!(
                        "vcpu_loop::quiesce_rollback",
                        "failed to restore original parent_tid memory bytes during fork publication rollback: address={:?}",
                        address
                    );
                });
            }
            if let (Some(address), Some(bytes)) = (request.pidfd_out, pidfd_original.as_ref()) {
                ops.write_fork_parent_output(memory, address, bytes, &mut owner_parent_admission).unwrap_or_else(|_| {
                    carrick_fatal!(
                        "vcpu_loop::quiesce_rollback",
                        "failed to restore original pidfd memory bytes during fork publication rollback: address={:?}",
                        address
                    );
                });
            }
            if let Err(cleanup_error) =
                ops.abort_and_rollback_prepared(prepared_backend, memory, !shares_mm)
            {
                return Err(ops.fail_stop(cleanup_error));
            }
            rollback_pidfd(installed_pidfd);
            return Err(error);
        }
        // Terminal arbitration precedes irreversible backend publication; the
        // neutral claim stays live through both backend and kernel commit.
        let mut publication = prepared_fork.publication();
        let admitted = match publication.admit() {
            Ok(admitted) => admitted,
            Err(error) => {
                for (address, bytes) in [
                    (request.parent_tid_addr, parent_tid_original.as_ref()),
                    (request.pidfd_out, pidfd_original.as_ref()),
                ] {
                    if let (Some(address), Some(bytes)) = (address, bytes) {
                        ops.write_fork_parent_output(memory, address, bytes, &mut owner_parent_admission)
                            .unwrap_or_else(|_| {
                                carrick_fatal!("vcpu_loop::quiesce_rollback", "failed to restore fork output after terminal close: address={address:?}")
                            });
                    }
                }
                if let Err(error) =
                    ops.abort_and_rollback_prepared(prepared_backend, memory, !shares_mm)
                {
                    return Err(ops.fail_stop(error));
                }
                drop(topology);
                drop(parent_mutation);
                rollback_pidfd(installed_pidfd);
                drop(prepared_mm);
                drop(owner_child_publication);
                drop(child_dispatcher);
                drop(owner_parent_admission);
                drop(_inventory_abandon);
                process_fork_release.release();
                drop(fork_clone_admission);
                drop(process_fork_admission);
                return match error {
                    carrick_kernel::kernel::KernelOperationError::LifecycleAdmissionBusy(_) => {
                        Ok(PreparedInProcessFork::Complete(Some(
                            crate::linux_abi::LINUX_EAGAIN.guest_retval(),
                        )))
                    }
                    error => Err(RuntimeError::Configuration(error.to_string())),
                };
            }
        };
        if !shares_mm {
            let owner_receipt = if owner_child_publication.is_some() {
                Some(ops.pending_owner_fork_receipt(memory).unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::fork_commit",
                        "admitted Fork has no exact owner completion: child_pid={child_pid}"
                    )
                }))
            } else {
                None
            };
            if let Some((completion, sources)) = &owner_receipt {
                let commit = parent_mutation.fork_commit(&topology, &child_dispatcher).unwrap_or_else(|refusal| {
                    carrick_fatal!("hvpatch::fork_commit", "owner Fork child commit authority refused: child_pid={child_pid}, refusal={refusal:?}")
                });
                commit.admit_owner_child_root(&kernel.dispatcher, completion, sources).unwrap_or_else(|refusal| {
                    carrick_fatal!("hvpatch::fork_commit", "owner Fork child authentication refused: child_pid={child_pid}, refusal={refusal:?}")
                });
            }
            ops.commit_parent(memory).unwrap_or_else(|error| {
                carrick_fatal!(
                    "hvpatch::fork_parent_commit",
                    "failed to commit parent fork: parent_pid={parent_pid}, error={error}"
                )
            });
            if let PreparedHvpatchProcessMm::Copied(prepared) = &prepared_mm {
                if let Some((completion, _)) = owner_receipt {
                    let publication = owner_child_publication
                        .take()
                        .unwrap_or_else(|| {
                            carrick_fatal!(
                                "hvpatch::fork_commit",
                                "owner Fork lost its closed child publication"
                            )
                        })
                        .into_admitted_publication(completion.child)
                        .unwrap_or_else(|_| {
                            carrick_fatal!(
                                "hvpatch::fork_commit",
                                "owner Fork exact child root opening refused: child_pid={child_pid}"
                            )
                        });
                    prepared.publish_address_space(|_| Some(publication));
                } else {
                    let commit = parent_mutation.fork_commit(&topology, &child_dispatcher).unwrap_or_else(|refusal| {
                        carrick_fatal!("hvpatch::fork_commit", "setup fork commit authority refused: child_pid={child_pid}, refusal={refusal:?}")
                    });
                    prepared.publish_address_space(|child_ttbr0| {
                        commit.publish_and_admit_child(&kernel.dispatcher, child_ttbr0)
                    });
                }
            }
        }
        drop(topology);
        drop(parent_mutation);

        fork_stage_started = Instant::now();
        let published = match admitted.commit() {
            Ok(published) => published,
            Err(error) => {
                tracing::error!(
                    child_pid,
                    %error,
                    "authoritative child publication failed after frame inventory commit"
                );
                carrick_fatal!(
                    "hvpatch::fork_publication",
                    "authoritative child publication failed after frame inventory commit: child_pid={child_pid}, error={error}"
                );
            }
        };
        let child_context = published
            .context()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::fork_publication",
                    "published child process missing execution context after authoritative publication: child_pid={child_pid}"
                )
            })
            .retain_exact();
        let child_key = child_context.task().key();
        if let Some(chain) = kernel.dispatcher.observers() {
            let p = carrick_kernel::observe::ProcessInfo::new(parent_context);
            chain.on_process_create(&p, child_key);
        }
        let child_backend_result = match prepared_mm {
            PreparedHvpatchProcessMm::Copied(prepared) => parent_process
                .mm_resources()
                .publish_child(child_context.task().key(), prepared),
            PreparedHvpatchProcessMm::Shared {
                parent_task, hold, ..
            } => {
                let published = parent_process
                    .mm_resources()
                    .publish_shared_child(parent_task, child_context.task().key());
                // Release the admission only once the owner edge is published;
                // a waiting exec then recomputes its disposition over the
                // complete owner set.
                drop(hold);
                published
            }
        };
        let child_backend = match child_backend_result {
            Ok(backend) => backend,
            Err(error) => {
                // Kernel publication is already authoritative; a backend root-slot
                // collision now means internal generation accounting is corrupt
                // and cannot be represented as a failed guest fork.
                tracing::error!(child_pid, %error, "publish hvpatch child root slot failed");
                carrick_fatal!(
                    "hvpatch::backend_root_slot",
                    "child root slot collision after authoritative kernel publication: child_pid={child_pid}, error={error}"
                );
            }
        };
        let child_process = parent_process.published_child_context(&child_context, child_backend);
        child_dispatcher.bind_hvpatch_process(Arc::new(child_process.clone()));
        let child_kernel = Arc::new(KernelState::new(
            child_dispatcher,
            Arc::clone(&kernel.signal_pump),
            Arc::clone(&kernel.signal_arrival),
            Some(child_process.clone()),
            kernel.hvpatch_runtime.clone(),
        ));
        if let Some(work) = external_exec {
            child_kernel.install_external_exec_work(work)?;
        }
        let task_state = carrick_kernel::kernel::objects::MigratableTaskState {
            cpu,
            mm: child_mm_id,
            asid_generation,
        };
        let generation = child_context
            .thread()
            .publish_initial_task_state(task_state.clone())
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "publish process child task state");
                carrick_fatal!(
                    "kernel::thread_initialization",
                    "failed to publish initial task state to child thread after process publication: child_pid={child_pid}, error={error}"
                );
            });
        let runtime = child_kernel.hvpatch_runtime.as_ref().unwrap_or_else(|| {
            carrick_fatal!(
                "kernel::runtime_binding",
                "child KernelState missing HVPatch runtime binding during task backend initialization: child_pid={child_pid}"
            )
        });
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let carrier_tasks = runtime.carrier_tasks(child_context.kernel());
        #[cfg(all(test, not(all(target_os = "macos", target_arch = "aarch64"))))]
        let carrier_tasks = ();
        let mut task_backend = ops
            .commit(
                prepared_backend,
                carrier_tasks,
            )
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "commit process child task backend");
                carrick_fatal!(
                    "hvpatch::task_backend_commit",
                    "committing child task backend failed after parent committed: child_pid={child_pid}, error={error}"
                );
            });
        let cow_identity = carrick_hal::FrameCowIdentity {
            linux_pid: child_pid,
            linux_tid: child_pid,
            mm: child_mm_id.raw(),
            asid: child_binding.asid.raw(),
            root_generation: asid_generation,
        };
        let cow_authority = Arc::new(KernelFrameCowAuthority {
            runtime: Arc::downgrade(&child_kernel),
            deferred_anonymous: child_kernel
                .dispatcher
                .deferred_anonymous_state(child_mm_id),
            kernel: Arc::clone(child_context.kernel()),
            mm: child_mm_id,
            owner_inventory: ops.frame_cow_owner_inventory(&task_backend),
            tid: child_tid,
            identity: cow_identity,
            pt_quiesce: child_kernel.dispatcher.pt_quiesce(),
        });
        let child_token = Arc::clone(&cow_authority)
            .issue_hvpatch_child_token(&child_context)
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "issue exact process child token");
                carrick_fatal!(
                    "hvpatch::cow_token",
                    "COW authority failed to issue child token after backend commit: child_pid={child_pid}, error={error}"
                );
            });
        ops.bind_child_kernel(&mut task_backend, child_token)
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "bind exact process child token");
                carrick_fatal!(
                    "hvpatch::cow_token",
                    "failed to bind COW child token to task backend: child_pid={child_pid}, error={error}"
                );
            });
        if let Err(error) = check_hvpatch_process_failpoint(
            parent_context.task(),
            HvpatchProcessFailpoint::TokenBind,
        ) {
            return Err(ops.fail_stop(error));
        }
        if !shares_mm {
            let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
                carrick_observability::probes::HvpatchTopologyOperation::InProcessFork,
                child_pid,
                child_context.task().key().id.raw(),
            );
            ops.apply_inventory(&task_backend, child_context.kernel(), child_mm_id)
                .unwrap_or_else(|error| {
                    tracing::error!(child_pid, %error, "apply process child frame inventory");
                    carrick_fatal!(
                        "hvpatch::frame_inventory",
                        "failed to apply frame inventory to child task backend: child_pid={child_pid}, mm={:?}, error={error}",
                        child_mm_id
                    );
                });
            drop(registry);
        }
        ops.activate_child(&mut task_backend)
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "activate process child task state");
                carrick_fatal!(
                    "hvpatch::task_activation",
                    "failed to activate child task backend after frame inventory publication: child_pid={child_pid}, error={error}"
                );
            });

        let (execution_lease, injected_lease) = ExecutionLeaseCell::injected();
        let mut child_state = ThreadRuntimeState::<E>::new(
            Arc::clone(&child_registry),
            Arc::clone(&child_futex),
            Arc::clone(&child_platform_futex),
            Arc::clone(&self.platform_futex_factory),
            child_kernel.process_fork_barrier.clone(),
            child_kernel.crash_capture.clone(),
            Some(Arc::clone(child_context.thread())),
            Some(child_pid),
            carrick_kernel::kernel::LinuxTid::for_task_leader(child_id),
            child_kernel.fatal_signal.current_generation(),
            child_tid,
            child_threads.clone(),
            Arc::clone(&child_kicker),
            carrick_hal::InGuestFlag::for_guest_thread(),
            self.max_traps,
        );
        child_state.execution_lease = execution_lease;
        child_state.rebind_thread_births = self.rebind_thread_births;
        child_state.service_kernel_context = Some(child_context.retain_exact());
        if !is_external_exec {
            let child_syscall = self
                .syscall_completion
                .guest("process child publication lost parent completion token")
                .unwrap_or_else(|error| {
                    tracing::error!(
                        child_pid,
                        %error,
                        "process child publication lost parent completion token"
                    );
                    carrick_fatal!(
                        "vcpu_loop::syscall_completion",
                        "process child publication lost parent completion token: child_pid={child_pid}, error={error}"
                    );
                })
                .syscall();
            child_state.syscall_completion =
                SyscallCompletionOwnership::Guest(SyscallCompletionToken::new(
                    child_syscall,
                    child_context.retain_exact(),
                    child_kernel.dispatcher.observers().cloned(),
                ));
        } else {
            child_state
                .begin_internal_control_exec()
                .unwrap_or_else(|error| {
                    tracing::error!(child_pid, %error, "type external control exec ownership");
                    carrick_fatal!(
                        "vcpu_loop::syscall_completion",
                        "type external control exec ownership failed: child_pid={child_pid}, error={error}"
                    );
                });
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let mut logical = prepare_hvpatch_logical_job(HvpatchLogicalJobInput {
                kernel: Arc::clone(&child_kernel),
                state: child_state,
                task_backend: ops.make_binding_state(task_backend),
                context: child_context.retain_exact(),
                cpu: task_state,
                generation,
                injected_lease,
                bootstrap_process_child: Some(if is_external_exec {
                    ProcessChildBootstrap::ExternalControlExec { shares_mm }
                } else {
                    ProcessChildBootstrap::GuestFork {
                        shares_mm,
                        child_settid: request
                            .child_tid_addr
                            .map(|address| (address, guest_child_pid)),
                    }
                }),
                bootstrap_thread_child: false,
            })
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "prepare process child logical job");
                carrick_fatal!(
                    "vcpu_loop::logical_job",
                    "prepare process child logical job failed: child_pid={child_pid}, error={error}"
                );
            });
            let (grant_thread, grant_generation) =
            control.current_submission_key().unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "capture process-fork worker grant");
                carrick_fatal!(
                    "vcpu_loop::executor_grant",
                    "capture process-fork worker grant failed: child_pid={child_pid}, error={error}"
                );
            });
            let shape = if is_external_exec || request.clone_parent {
                executor::TaskSubmissionShape::PeerRoot {
                    grant: (grant_thread, grant_generation),
                }
            } else {
                executor::TaskSubmissionShape::Descendant {
                    grant: (grant_thread, grant_generation),
                }
            };
            let dormant = control
                .prepare_hvpatch_submission(
                    runtime.persistent_bindings(),
                    shape,
                    Arc::clone(child_context.thread()),
                    generation,
                    Arc::clone(&logical.binding),
                )
                .unwrap_or_else(|error| {
                    tracing::error!(child_pid, %error, "prepare dormant process child");
                    carrick_fatal!(
                        "vcpu_loop::dormant_child",
                        "prepare dormant process child failed: child_pid={child_pid}, error={error}"
                    );
                });
            child_kernel
                .register_hvpatch_runtime_endpoint(Arc::clone(&child_kicker), child_platform_futex);
            if let Err(error) = child_kernel.admit_external_exec(child_context.task().key()) {
                return Err(ops.fail_stop(error));
            }
            if let Err(error) = check_hvpatch_process_failpoint(
                parent_context.task(),
                HvpatchProcessFailpoint::DormantHandle,
            ) {
                return Err(ops.fail_stop(error));
            }
            let started = published.start_child().unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "open process child start gate");
                carrick_fatal!(
                    "kernel::start_gate",
                    "open process child start gate failed: child_pid={child_pid}, error={error}"
                );
            });
            let start_gate = started
            .context()
            .thread()
            .take_opened_start_gate(generation)
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "kernel::start_gate",
                    "opened start gate missing from child thread: child_pid={child_pid}, gen={generation:?}"
                )
            });
            logical
            .install_start_gate(start_gate)
            .unwrap_or_else(|error| {
                tracing::error!(child_pid, %error, "install process child start proof");
                carrick_fatal!(
                    "vcpu_loop::logical_job",
                    "install process child start proof failed: child_pid={child_pid}, error={error}"
                );
            });
            let proof = logical.activation_proof().unwrap_or_else(|error| {
            tracing::error!(child_pid, %error, "validate process child activation proof");
            carrick_fatal!(
                "vcpu_loop::logical_job",
                "validate process child activation proof failed: child_pid={child_pid}, error={error}"
            );
        });
            if let Err(error) = check_hvpatch_process_failpoint(
                parent_context.task(),
                HvpatchProcessFailpoint::StartProof,
            ) {
                return Err(ops.fail_stop(error));
            }
            let member_publication = PersistentProcessMemberPublication::new(
                child_threads.clone(),
                &logical.terminal_settlement,
            );
            let (_, vfork_parent_wait) = started.into_parts();
            let (scheduler, _) = runtime.continuation_services(child_context.kernel());
            // The committed Kernel row is authoritative now, but a non-vfork
            // child may run and exit as soon as `activate` publishes it to the
            // scheduler. Snapshot and emit the fork lifecycle identity before that
            // edge: forkstackstorm's `_exit` children otherwise legitimately win
            // the race, making this required event disappear and leaking a warning
            // into guest-visible conformance output.
            child_process.trace_lifecycle(
                carrick_observability::probes::HvpatchGuestLifecyclePhase::Fork,
                child_tid,
                0,
            );
            let activation = if vfork_parent_wait.is_some() {
                Some(executor::PreparedVforkChildActivation::new(
                    dormant,
                    Arc::clone(&scheduler),
                    Arc::clone(child_context.thread()),
                    proof,
                    member_publication,
                    process_job_reservation,
                    logical.result.clone(),
                    logical.completion.clone(),
                    logical.process_retirement.clone(),
                ))
            } else {
                dormant
                .activate(&scheduler, Arc::clone(child_context.thread()), proof)
                .unwrap_or_else(|error| {
                    tracing::error!(child_pid, %error, "activate process child logical job");
                    carrick_fatal!(
                        "kernel::scheduler",
                        "activate process child logical job failed: child_pid={child_pid}, error={error}"
                    );
                });
                member_publication.commit();
                process_job_reservation.activate_with_process_retirement(
                    logical.result.clone(),
                    logical.completion.clone(),
                    logical.process_retirement.clone(),
                )?;
                if let Err(error) = check_hvpatch_process_failpoint(
                    parent_context.task(),
                    HvpatchProcessFailpoint::Activation,
                ) {
                    return Err(ops.fail_stop(error));
                }
                None
            };
            process_fork_release.release();
            // Publication is now authoritative and the child has its execution
            // owner. Reopen clone admission and release the process-fork permit
            // before a possible vfork parent wait: a sibling exec must be able to
            // replace a vfork-suspended caller.
            drop(fork_clone_admission);
            drop(process_fork_admission);
            carrick_kernel::event_ring::rec(carrick_kernel::event_ring::FORK, child_pid, 0, 0);
            emit_fork_runtime_stage(
                carrick_observability::probes::HvpatchForkRuntimeStagePhase::Publication,
                fork_stage_started,
                child_pid,
            );
            emit_fork_runtime_stage(
                carrick_observability::probes::HvpatchForkRuntimeStagePhase::Total,
                fork_total_started,
                child_pid,
            );
            if let Some(wait) = vfork_parent_wait {
                let current = parent_context
                    .task_binding()
                    .capture(self.linux_tid)
                    .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
                self.service_kernel_context = Some(current.retain_exact());
                let request = SyscallRequest::new(
                    220,
                    crate::compat::SyscallArgs([
                        request.flags,
                        request.child_stack,
                        request.parent_tid_addr.unwrap_or(0),
                        u64::from(request.exit_signal),
                        request.child_tid_addr.unwrap_or(0),
                        request.vfork.unwrap_or(0),
                    ]),
                )
                .with_guest_abi(<E::Arch as carrick_hal::GuestArch>::linux_guest_abi())
                .with_current_guest_sp(ops.guest_sp(memory));
                let activation = activation.unwrap_or_else(|| {
                carrick_fatal!(
                    "vcpu_loop::vfork_suspension",
                    "missing child thread activation proof when constructing PreparedVforkSuspension: child_pid={child_pid}"
                )
            });
                return Ok(PreparedInProcessFork::SuspendVfork(
                    PreparedVforkSuspension {
                        child_pid: guest_child_pid,
                        request,
                        child: child_key,
                        wait,
                        activation,
                    },
                ));
            }
            Ok(PreparedInProcessFork::Complete(Some(i64::from(
                guest_child_pid,
            ))))
        }
        #[cfg(all(test, not(all(target_os = "macos", target_arch = "aarch64"))))]
        {
            let _ = runtime;
            let _ = (
                child_kernel,
                child_state,
                child_context,
                child_threads,
                child_process,
                child_tid,
                child_pid,
                child_key,
                child_kicker,
                child_platform_futex,
                generation,
                shares_mm,
                is_external_exec,
                injected_lease,
                task_backend,
                task_state,
                process_job_reservation,
                control,
                fork_stage_started,
                fork_total_started,
                memory,
                ops,
            );
            let _ = published.start_child().unwrap_or_else(|error| {
                carrick_fatal!(
                    "kernel::start_gate",
                    "open process child start gate failed: error={error}"
                )
            });
            process_fork_release.release();
            drop(fork_clone_admission);
            drop(process_fork_admission);
            Ok(PreparedInProcessFork::Complete(
                (!is_external_exec).then_some(i64::from(guest_child_pid)),
            ))
        }
    }
}

#[cfg(test)]
mod pt_pause_tests {
    use super::*;
    use carrick_hal::stage1_mm::Stage1MmProjection;
    use carrick_hal::vcpu_sched::VcpuScheduler;
    use carrick_hal::{GenericVcpuRegistry, VcpuKickDyn, VcpuRegistry};
    use carrick_kernel::dispatch::mm_quiesce::{
        PtPauseError, acquire_frame_cow_quiesce, acquire_mutation_pause_for_test, acquire_pt_pause,
        current_thread_holds_pt_pause, pt_barrier, raise_pt_pause_for_test,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct NoopKick;

    impl VcpuKickDyn for NoopKick {
        fn kick(&self) {}
    }

    /// A kick handle that answers the drain the way a real vCPU does: forced
    /// out of the guest, it clears its OWN in-guest flag.
    struct LeaveGuestOnKick(Arc<carrick_hal::InGuestFlag>);

    impl VcpuKickDyn for LeaveGuestOnKick {
        fn kick(&self) {
            self.0.leave_guest();
        }
    }

    struct RecordKick(Arc<AtomicUsize>);

    impl VcpuKickDyn for RecordKick {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn tid(raw: i32) -> ThreadId {
        ThreadId::synthetic_for_tests(raw)
    }

    fn register_for_test(
        registry: &GenericVcpuRegistry,
        tid: ThreadId,
        flag: &carrick_hal::InGuestFlag,
    ) {
        assert!(matches!(
            registry.subscribe_register(tid, Box::new(NoopKick), flag, Arc::new(|| {})),
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));
    }

    /// A test MM: its id and fence. Occupants go on host-only slots.
    struct TestMm {
        mm: carrick_kernel::kernel::MmId,
        barrier: Arc<crate::fork_quiesce::PtQuiesce>,
    }

    /// A test executor occupying a host-only slot with a [`TestMm`].
    struct TestOccupant {
        _occupancy: carrick_kernel::kernel::MmOccupancy,
        _slot: carrick_kernel::kernel::HostExecutionSlot,
    }

    impl TestMm {
        fn new(barrier: &Arc<crate::fork_quiesce::PtQuiesce>, raw: u64) -> Self {
            Self {
                mm: carrick_kernel::kernel::MmId::from_raw_u64(raw).expect("test MM"),
                barrier: Arc::clone(barrier),
            }
        }

        fn enter_with_pause_endpoint(
            &self,
            _thread: Option<carrick_kernel::kernel::ThreadRef>,
            registry: Arc<dyn VcpuRegistry>,
            tid: ThreadId,
        ) -> Result<TestOccupant, carrick_kernel::kernel::MmOccupancyError> {
            let slot = carrick_kernel::kernel::HostExecutionSlot::allocate()?;
            let occupancy = carrick_kernel::kernel::MmOccupancy::install_registered_for_test(
                slot.slot(),
                self.mm,
                &self.barrier,
                registry,
                tid,
            )?;
            Ok(TestOccupant {
                _occupancy: occupancy,
                _slot: slot,
            })
        }
    }

    fn enter_for_test(
        census: &TestMm,
        registry: &Arc<GenericVcpuRegistry>,
        tid: ThreadId,
    ) -> TestOccupant {
        let endpoint: Arc<dyn VcpuRegistry> = registry.clone();
        census
            .enter_with_pause_endpoint(None, endpoint, tid)
            .expect("test exact-MM occupancy")
    }

    /// A foreign COW of an MM with a vCPU running it pauses that vCPU and
    /// publishes the invalidation without waiting for anyone: the paused
    /// vCPU parks, and the first vCPU that runs the MM next services the
    /// publication with one broadcast for every vCPU that ran it before.
    #[test]
    fn foreign_cow_pauses_the_active_target_and_defers_invalidation_to_the_next_entry() {
        let _test_lock = foreign_cow_handshake_test_lock();
        let barrier = Arc::clone(pt_barrier());
        assert!(!barrier.is_quiescing());
        let registry = Arc::new(GenericVcpuRegistry::new());
        let census = TestMm::new(&barrier, 1_703);
        let active_tid = tid(1_701);
        let caller_tid = tid(1_702);
        let active_flag = Arc::new(carrick_hal::InGuestFlag::for_guest_thread());
        assert!(matches!(
            registry.subscribe_register(
                active_tid,
                Box::new(LeaveGuestOnKick(Arc::clone(&active_flag))),
                &active_flag,
                Arc::new(|| {}),
            ),
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));
        let _active_participation = enter_for_test(&census, &registry, active_tid);
        active_flag.enter_guest();

        let (_pool, stage1) = crate::hvpatch::Stage1MmPool::new_root_for_tests(0x8000, 1)
            .expect("one-slot target stage-1 pool");
        stage1
            .begin_asid_load()
            .expect("record target install")
            .mark_resident()
            .expect("publish target install");
        let observer = stage1.cow_invalidation_observer();
        let mm = census.mm;
        let coordinator =
            Arc::new(carrick_kernel::dispatch::mm_mutation::MmMutationCoordinator::new(mm));
        let authority = carrick_kernel::dispatch::mm_mutation::ForeignMmMutationAuthority::new(
            mm,
            coordinator,
            Arc::clone(&stage1) as Arc<dyn Stage1MmProjection>,
            Arc::clone(&barrier),
        );
        let identity = stage1.foreign_stage1_identity(
            carrick_hal::ForeignMmId::from_kernel_allocation(mm.nonzero()),
        );

        authority
            .with_guard(caller_tid, |mutation| {
                assert!(!active_flag.is_in_guest(), "the pause drained the target");
                mutation.with_host_alias(|invalidator| {
                    carrick_hal::ForeignMmInvalidator::invalidate_exact_asid(
                        invalidator,
                        identity.binding(),
                        Instant::now() + Duration::from_secs(1),
                    )
                })
            })
            .expect("acquire exact foreign-MM pause")
            .expect("publication never waits for a vCPU");
        assert!(!barrier.is_quiescing());
        assert!(stage1.cow_invalidation_pending());
        let preentry_calls = AtomicUsize::new(0);
        stage1
            .service_pending_cow_invalidation(&observer, |_| {
                preentry_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<(), ()>(())
            })
            .expect("the next entry services before it runs the MM");
        assert_eq!(preentry_calls.load(Ordering::SeqCst), 1);
        assert!(!stage1.cow_invalidation_pending());
        registry.unregister(active_tid);
    }

    #[test]
    fn foreign_cow_vcpu_budget_one_full_occupancy_never_waits_on_caller_worker_self_ack() {
        let scheduler = carrick_hal::vcpu_sched::HostCondvarScheduler::new(1);
        let occupied = scheduler.acquire(1_711);
        assert_eq!(scheduler.budget(), 1);
        assert!(!scheduler.has_spare_capacity(), "the only vCPU is occupied");

        let (_pool, stage1) = crate::hvpatch::Stage1MmPool::new_root_for_tests(0x8000, 1)
            .expect("one-slot target stage-1 pool");
        let caller_tid = tid(1_711);
        stage1
            .begin_asid_load()
            .expect("record inactive target residency on caller worker")
            .mark_resident()
            .expect("publish inactive target residency");
        let observer = stage1.cow_invalidation_observer();
        let mm = carrick_kernel::kernel::MmId::from_raw_u64(1_712).expect("test MM");
        let coordinator =
            Arc::new(carrick_kernel::dispatch::mm_mutation::MmMutationCoordinator::new(mm));
        let authority = carrick_kernel::dispatch::mm_mutation::ForeignMmMutationAuthority::new(
            mm,
            coordinator,
            Arc::clone(&stage1) as Arc<dyn Stage1MmProjection>,
            Arc::clone(pt_barrier()),
        );
        let identity = stage1.foreign_stage1_identity(
            carrick_hal::ForeignMmId::from_kernel_allocation(mm.nonzero()),
        );

        authority
            .with_guard(caller_tid, |mutation| {
                mutation.with_host_alias(|invalidator| {
                    carrick_hal::ForeignMmInvalidator::invalidate_exact_asid(
                        invalidator,
                        identity.binding(),
                        Instant::now() + Duration::from_secs(1),
                    )
                })
            })
            .expect("sole target-MM exclusion")
            .expect("full-occupancy caller must not wait on its own target command");
        assert!(stage1.cow_invalidation_pending());

        let hardware_calls = AtomicUsize::new(0);
        stage1
            .service_pending_cow_invalidation(&observer, |_| {
                hardware_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<(), ()>(())
            })
            .expect("mandatory exact-target pre-entry service");
        assert_eq!(hardware_calls.load(Ordering::SeqCst), 1);
        scheduler.release(occupied, carrick_hal::vcpu_sched::Yield::Exited);
    }

    #[test]
    fn mm_mutation_alias_waiter_cannot_enter_inner_before_real_pt_pause() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let registry = Arc::new(GenericVcpuRegistry::new());
        let census = TestMm::new(&barrier, 9003);
        let _first_executor = enter_for_test(&census, &registry, tid(1591));
        let _second_executor = enter_for_test(&census, &registry, tid(1592));
        let mm = carrick_kernel::kernel::MmId::from_raw_u64(91).expect("test MM");
        let coordinator =
            Arc::new(carrick_kernel::dispatch::mm_mutation::MmMutationCoordinator::new(mm));

        let mut outer = acquire_mutation_pause_for_test(
            &barrier,
            tid(1591),
            mm,
            Arc::clone(&coordinator),
            PtPauseBudget {
                election: Duration::from_secs(1),
            },
        )
        .expect("first real page-table pause");
        let mutation = carrick_kernel::dispatch::mm_mutation::from_pt_pause(&mut outer);
        let permit = mutation.host_alias_permit();
        let alias = coordinator.begin_alias(&permit);

        let worker_coordinator = Arc::clone(&coordinator);
        let worker_barrier = Arc::clone(&barrier);
        let (attempted_tx, attempted_rx) = std::sync::mpsc::sync_channel(1);
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            attempted_tx.send(()).expect("announce outer acquisition");
            let mut outer = acquire_mutation_pause_for_test(
                &worker_barrier,
                tid(1592),
                mm,
                Arc::clone(&worker_coordinator),
                PtPauseBudget {
                    election: Duration::from_secs(1),
                },
            )
            .expect("second real page-table pause");
            let mutation = carrick_kernel::dispatch::mm_mutation::from_pt_pause(&mut outer);
            let permit = mutation.host_alias_permit();
            let alias = worker_coordinator.begin_alias(&permit);
            entered_tx.send(()).expect("announce inner alias entry");
            drop(alias);
            drop(permit);
            drop(mutation);
            drop(outer);
        });

        attempted_rx.recv().expect("waiter attempts outer pause");
        assert_eq!(
            entered_rx.recv_timeout(Duration::from_millis(25)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "a real outer-page-table waiter reached alias work out of order"
        );
        assert_eq!(
            coordinator.alias_waiters(),
            0,
            "inner coordinator must not contain a page-table-exclusion waiter"
        );

        drop(alias);
        drop(permit);
        drop(mutation);
        drop(outer);
        entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("second editor enters alias only after outer pause releases");
        worker.join().expect("real outer-order worker exits");
    }

    #[test]
    fn pt_pause_probe_abi_and_dtrace_contract() {
        let probes_source = include_str!("../../../carrick-observability/src/probes.rs");
        let dtrace_source = include_str!("../../../../scripts/dtrace/hvpatch-stop-the-world.d");

        // 1. USDT declaration has four i32 arguments.
        assert!(probes_source.contains("fn pt__pause__begin(_: i32, _: i32, _: i32, _: i32) {}"));

        // 2. Real wrapper exact parameter names, types, and order (rejects added 5th arg).
        let wrapper_decl = probes_source
            .split("pub fn pt_pause_begin(")
            .nth(1)
            .expect("real pt_pause_begin wrapper must exist")
            .split(')')
            .next()
            .expect("wrapper parameter list end");
        let wrapper_params: Vec<&str> = wrapper_decl
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(
            wrapper_params,
            vec![
                "coordinator_tid: i32",
                "other_in_guest: i32",
                "waiting_sibling_tid: i32",
                "executor_census: i32",
            ]
        );

        // 3. Real wrapper forwards the exact USDT tuple in the exact order.
        let wrapper_body = probes_source
            .split("pub fn pt_pause_begin(")
            .nth(1)
            .expect("real pt_pause_begin wrapper must exist")
            .split("carrick_usdt::pt__pause__begin!(|| (")
            .nth(1)
            .expect("pt__pause__begin invocation must exist")
            .split("));")
            .next()
            .expect("pt__pause__begin invocation end");
        let forwarded_args: Vec<&str> = wrapper_body
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(
            forwarded_args,
            vec![
                "coordinator_tid",
                "other_in_guest",
                "waiting_sibling_tid",
                "executor_census",
            ]
        );

        // 4. Disabled stub exact parameter names, types, and order (rejects added 5th arg).
        let stub_decl = probes_source
            .split("stub!(pt_pause_begin(")
            .nth(1)
            .expect("pt_pause_begin stub must exist")
            .split("));")
            .next()
            .expect("stub parameter list end");
        let stub_params: Vec<&str> = stub_decl
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(
            stub_params,
            vec![
                "coordinator_tid: i32",
                "other_in_guest: i32",
                "waiting_sibling_tid: i32",
                "executor_census: i32",
            ]
        );

        // 5. Bounded executable DTrace clause in hvpatch-stop-the-world.d.
        let dtrace_clauses: Vec<&str> =
            dtrace_source.split("carrick*:::pt-pause-begin\n").collect();
        let target_clause = dtrace_clauses
            .iter()
            .find(|clause| {
                clause.contains(r#"@c["pt-raised-with-peer-executor-and-no-sibling-lease"]"#)
            })
            .expect("executable pt-pause-begin clause with target aggregation must exist");
        let predicate_end = target_clause.find('{').expect("clause body start");
        let predicate = target_clause[..predicate_end].trim();
        assert_eq!(
            predicate,
            "/(pid == $target || progenyof($target)) && arg2 == 0 && arg3 > 1/"
        );
        let action_end = target_clause.find('}').expect("clause body end");
        let action = target_clause[predicate_end + 1..action_end].trim();
        assert_eq!(
            action,
            r#"@c["pt-raised-with-peer-executor-and-no-sibling-lease"] = count();"#
        );
    }

    #[track_caller]
    fn expect_test<T>(opt: Option<T>, msg: &str) -> T {
        assert!(opt.is_some(), "{msg}");
        match opt {
            Some(val) => val,
            None => unreachable!(),
        }
    }

    /// The losing forker parks on the fork TOKEN (`subscribe_fork_release`),
    /// never on the quiesce publication: `subscribe_quiesce` is `Ready`
    /// whenever the flag is low, and the winner holds the token with the
    /// flag low between `try_begin_fork` and `set_quiescing`, so a loser
    /// looping on it spun its executor and never released the clone
    /// reservation the winner was waiting on (forkexecstorm hang,
    /// 2026-09-12).
    #[test]
    fn process_fork_loser_waits_on_the_fork_token_not_the_quiesce() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );
        assert!(prepare.contains("process_barrier.subscribe_fork_release("));
        assert!(!prepare.contains("process_barrier.subscribe_quiesce("));
        // A `Ready` answer (token free) must fall through to a token retry,
        // never re-subscribe in place.
        assert!(!prepare.contains("QuiesceEnrollment::Ready(_) => continue"));
    }

    /// A fork close that yields to in-flight clone permits parks on the
    /// clone-admission change epoch those permits publish, never on the
    /// kernel reservation epoch (which a backing-off clone never moves).
    #[test]
    fn process_fork_close_retry_parks_on_the_admission_epoch() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );
        let close_at = prepare
            .find("try_close_for_fork(self.this_tid)")
            .expect("the fork closes clone admission");
        let close_end = prepare[close_at..]
            .find("let parent_pid = parent_process.pid();")
            .expect("the close block ends before the fork stages")
            + close_at;
        let close_block = &prepare[close_at..close_end];
        assert!(close_block.contains("ForkCloseAttempt::PermitsInFlight { observed_epoch }"));
        assert!(close_block.contains("kernel.clone_admission.subscribe_change("));
        assert!(close_block.contains("ProcessForkRetrySubscription::Admission"));
        assert!(!close_block.contains("subscribe_reservation_change"));
    }

    #[test]
    fn process_fork_uses_identity_lease_subscription() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );

        assert!(prepare.contains("subscribe_lease_drain"));
        assert!(prepare.contains("ProcessForkRetrySubscription::Lease"));
        assert!(!prepare.contains("kicker.count()"));
        assert!(!prepare.contains("subscribe_quiesced_progress"));
        assert!(!prepare.contains("ProcessForkRetrySubscription::Progress"));
    }

    /// The child-MM install runs under pause-capable page-table authority.
    /// Sole exact-MM authority is transient (a sibling in a lease-releasing
    /// host wait still counts), so demanding it lowered a healthy fork(2) to
    /// EAGAIN on multithreaded parents; the install must take the same
    /// pause-modify-resume arm the stage-1 editors use.
    #[test]
    fn process_fork_install_pauses_peer_executors_instead_of_eagain() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );

        assert!(prepare.contains("mm_mutation::from_executor(mm_executor)"));
        // Lock order P -> topology: the stage-1 authority is taken before the
        // frame-inventory reservation and the backend topology lock, matching
        // the mmap/munmap editors, so a paused editor can never wait on a
        // topology lock the forker holds while the forker waits for P.
        let authority_at = prepare
            .find("mm_mutation::from_executor(mm_executor)")
            .expect("fork install acquires stage-1 authority");
        let reserve_at = prepare
            .find(".reserve_frame_inventory(")
            .expect("fork reserves frame inventory");
        let topology_at = prepare
            .find("parent_mutation.begin_transaction()")
            .expect("fork takes the mm transaction guard");
        assert!(
            authority_at < reserve_at,
            "authority must precede the inventory reservation"
        );
        assert!(
            authority_at < topology_at,
            "authority must precede the mm transaction"
        );
        assert!(!prepare.contains("with_sole_mm_stage1"));
        assert!(!prepare.contains("lost sole exact-MM authority"));
        assert!(!prepare.contains("try_acquire_topology_lock("));
    }

    #[test]
    fn shared_mm_fork_admits_against_exec_reservations_before_kernel_publication() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );

        // The exec reservation is MM-generation scoped and shared by every
        // vfork sibling; the per-process clone-admission gate cannot observe
        // it. The fork must take its shared-publication hold before the
        // stage-1 authority (so a refusal drops nothing) and long before the
        // kernel publishes the child, and a refusal must be a woken Retry.
        let hold_at = prepare
            .find(".hold_owner_set_edit(parent_task)")
            .expect("shared fork admits against the parent's MM generation");
        let authority_at = prepare
            .find("mm_mutation::from_executor(mm_executor)")
            .expect("fork install acquires stage-1 authority");
        let publish_at = prepare
            .find(".publish_shared_child(parent_task")
            .expect("shared fork publishes its owner edge");
        assert!(hold_at < authority_at, "admission precedes the P authority");
        assert!(hold_at < publish_at, "admission precedes publication");
        assert!(prepare.contains("ProcessForkRetrySubscription::ExecSettlement"));
        assert!(prepare.contains(".subscribe_exec_settlement("));
        let release_at = prepare
            .find("drop(hold);")
            .expect("the hold is released explicitly after publication");
        assert!(publish_at < release_at, "hold outlives publication");
    }

    /// `TaskBusy` from the kernel fork reservation means another operation
    /// (a sibling exit, a parent wait, an exec) is mid-transaction on one of
    /// the reserved tasks. That is a transient ordering condition the fork
    /// must wait out on the reservation epoch, exactly as the clone-admission
    /// close does; surfacing it as `fork(2) = EAGAIN` made Go's `os/exec`
    /// helpers fail under load (`forkabort-E4`, 2026-09-02).
    #[test]
    fn fork_reservation_task_busy_is_retried_on_the_reservation_epoch() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );
        let reserve_at = prepare
            .find("let reservation = match reservation_result {")
            .expect("fork matches its kernel reservation result");
        let reservation_match = &prepare[reserve_at..];
        let match_end = reservation_match
            .find("\n        let shares_mm =")
            .expect("kernel reservation match ends before MM preparation");
        let arm = &reservation_match[..match_end];
        let busy_at = arm
            .find("Err(carrick_kernel::kernel::KernelOperationError::TaskBusy(")
            .expect("TaskBusy is matched explicitly at the reservation");
        let process_limit_at = arm
            .find("KernelOperationError::ProcessLimitExceeded")
            .expect("expected process-limit refusal is matched explicitly");
        let fallback_at = arm
            .find("\n            Err(error) => {")
            .expect("unexpected reservation failures retain a fallback");
        assert!(
            busy_at < process_limit_at && process_limit_at < fallback_at,
            "TaskBusy and expected process-limit refusal precede the fallback"
        );
        assert!(
            arm[busy_at..process_limit_at].contains("ProcessForkRetrySubscription::Reservation"),
            "TaskBusy is a Retry on the reservation epoch"
        );
        let process_limit_arm = &arm[process_limit_at..fallback_at];
        assert!(process_limit_arm.contains("tracing::debug!"));
        assert!(!process_limit_arm.contains("tracing::warn!"));
        assert!(process_limit_arm.contains("LINUX_EAGAIN"));
        let fallback_arm = &arm[fallback_at..];
        assert!(fallback_arm.contains("tracing::warn!"));
        assert!(fallback_arm.contains("LINUX_EAGAIN"));
        let epoch_at = prepare[..reserve_at]
            .rfind("kernel_graph().reservation_epoch()")
            .expect("the observed epoch is captured before the reservation");
        let reserve_call_at = prepare[..reserve_at]
            .rfind("let reservation_result = ")
            .expect("reservation call precedes its match");
        assert!(
            epoch_at < reserve_call_at,
            "epoch observed before reserving"
        );
    }

    #[test]
    fn fork_lease_wait_wakes_on_terminal_unregister_without_barrier_progress() {
        let registry = GenericVcpuRegistry::new();
        let owner = tid(10);
        let sibling = tid(20);
        let owner_flag = carrick_hal::InGuestFlag::for_guest_thread();
        let sibling_flag = carrick_hal::InGuestFlag::for_guest_thread();
        register_for_test(&registry, owner, &owner_flag);
        register_for_test(&registry, sibling, &sibling_flag);
        let wakes = Arc::new(AtomicUsize::new(0));
        let wake = Arc::clone(&wakes);
        let enrollment = registry.subscribe_lease_drain(
            owner,
            Arc::new(move || {
                wake.fetch_add(1, Ordering::SeqCst);
            }),
        );
        assert!(matches!(
            enrollment,
            carrick_hal::VcpuLeaseDrainEnrollment::Waiting { tid: waiting, .. }
                if waiting == sibling
        ));
        registry.unregister(sibling);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn fork_owner_can_retry_while_its_barrier_remains_raised() {
        let registry = GenericVcpuRegistry::new();
        let barrier = crate::fork_quiesce::QuiesceBarrier::new();
        let owner = tid(10);
        let sibling = tid(20);
        let owner_flag = carrick_hal::InGuestFlag::for_guest_thread();
        let sibling_flag = carrick_hal::InGuestFlag::for_guest_thread();
        register_for_test(&registry, owner, &owner_flag);
        register_for_test(&registry, sibling, &sibling_flag);
        barrier.set_quiescing();
        registry.unregister(owner);
        registry.unregister(sibling);
        assert!(barrier.is_quiescing());
        assert!(matches!(
            registry.subscribe_register(owner, Box::new(NoopKick), &owner_flag, Arc::new(|| {})),
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));
        assert!(matches!(
            registry.subscribe_lease_drain(owner, Arc::new(|| {})),
            carrick_hal::VcpuLeaseDrainEnrollment::Frozen(_)
        ));
        barrier.end_quiesce();
    }

    #[test]
    fn fork_release_lowers_barriers_before_thaw_callback() {
        let registry = GenericVcpuRegistry::new();
        let barrier = Arc::new(crate::fork_quiesce::QuiesceBarrier::new());
        let owner = tid(10);
        let sibling = tid(20);
        let owner_flag = carrick_hal::InGuestFlag::for_guest_thread();
        register_for_test(&registry, owner, &owner_flag);
        assert!(barrier.try_begin_fork());
        barrier.set_quiescing();
        let guard = match registry.subscribe_lease_drain(owner, Arc::new(|| {})) {
            carrick_hal::VcpuLeaseDrainEnrollment::Frozen(guard) => guard,
            _ => panic!("owner must freeze"),
        };
        let saw_quiescing = Arc::new(AtomicBool::new(true));
        let observed = Arc::clone(&saw_quiescing);
        let sibling_flag = carrick_hal::InGuestFlag::for_guest_thread();
        let registration_wait = registry.subscribe_register(
            sibling,
            Box::new(NoopKick),
            &sibling_flag,
            Arc::new({
                let barrier = Arc::clone(&barrier);
                move || observed.store(barrier.is_quiescing(), Ordering::SeqCst)
            }),
        );
        assert!(matches!(
            &registration_wait,
            carrick_hal::VcpuRegistrationEnrollment::Waiting { .. }
        ));
        let mut release = ProcessForkRelease::new(Arc::clone(&barrier), true, guard);
        release.release();
        assert!(!saw_quiescing.load(Ordering::SeqCst));
        drop(registration_wait);
    }

    #[test]
    fn losing_hvpatch_fork_does_not_enroll_clone_admission() {
        let barrier: &'static crate::fork_quiesce::QuiesceBarrier =
            Box::leak(Box::new(crate::fork_quiesce::QuiesceBarrier::new()));
        assert!(barrier.try_begin_fork(), "model winner owns the fork token");
        let admission = Arc::new(CloneAdmissionGate::default());
        let waiter_admission = Arc::clone(&admission);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            tx.send(try_begin_hvpatch_process_fork_with_admission(
                barrier,
                tid(1_612),
                &waiter_admission,
            ))
            .unwrap();
            waiter_admission.state.lock().in_flight
        });

        let outcome = rx
            .recv_timeout(Duration::from_millis(20))
            .expect("a losing forker must not wait behind the scheduler");
        assert!(matches!(outcome, ProcessForkStart::Busy));
        assert_eq!(
            waiter.join().unwrap(),
            0,
            "the loser owns no admission permit"
        );
        barrier.end_fork();
    }

    #[test]
    fn two_parents_fork_concurrently() {
        let parent_a_barrier: &'static crate::fork_quiesce::ForkQuiesce =
            Box::leak(Box::new(crate::fork_quiesce::ForkQuiesce::new()));
        let parent_b_barrier: &'static crate::fork_quiesce::ForkQuiesce =
            Box::leak(Box::new(crate::fork_quiesce::ForkQuiesce::new()));
        let gate = Arc::new(CloneAdmissionGate::default());
        let parent_a =
            try_begin_hvpatch_process_fork_with_admission(parent_a_barrier, tid(10), &gate);
        assert!(matches!(parent_a, ProcessForkStart::Admitted { .. }));
        let parent_a_sibling =
            try_begin_hvpatch_process_fork_with_admission(parent_a_barrier, tid(11), &gate);
        assert!(
            matches!(parent_a_sibling, ProcessForkStart::Busy),
            "a sibling on the same parent MM must observe Busy"
        );
        let parent_b =
            try_begin_hvpatch_process_fork_with_admission(parent_b_barrier, tid(20), &gate);
        assert!(
            matches!(parent_b, ProcessForkStart::Admitted { .. }),
            "two parents on distinct MMs must fork concurrently without Busy"
        );
    }

    /// A second process fork arriving inside a sibling fork's transient
    /// admission close releases the barrier token it won and reports the
    /// close's epoch so the caller can park on it; only exec/exit closes
    /// are `EAGAIN`.
    #[test]
    fn process_fork_behind_a_sibling_fork_close_is_deferred_with_the_barrier_released() {
        let barrier: &'static crate::fork_quiesce::QuiesceBarrier =
            Box::leak(Box::new(crate::fork_quiesce::QuiesceBarrier::new()));
        let gate = Arc::new(CloneAdmissionGate::default());
        let owner = tid(1_613);
        let sibling = gate
            .enroll_process_fork(owner)
            .admitted()
            .expect("sibling fork admission");
        let close = sibling
            .try_close_for_fork(owner)
            .expect("fork close")
            .closed()
            .expect("no clones in flight");

        let outcome = try_begin_hvpatch_process_fork_with_admission(barrier, tid(1_614), &gate);
        assert!(
            matches!(outcome, ProcessForkStart::AdmissionDeferred { .. }),
            "a transient fork close defers, never EAGAIN"
        );
        assert!(
            barrier.try_begin_fork(),
            "the deferred forker released the barrier token"
        );
        barrier.end_fork();
        drop(close);
        drop(sibling);
        let outcome = try_begin_hvpatch_process_fork_with_admission(barrier, tid(1_614), &gate);
        assert!(matches!(outcome, ProcessForkStart::Admitted { .. }));
        barrier.end_fork();
    }

    #[test]
    fn deferred_process_fork_parks_on_the_admission_epoch() {
        let source = include_str!("quiesce.rs");
        let prepare = expect_test(
            expect_test(
                source.split("pub(super) fn prepare_in_process_fork").nth(1),
                "prepare_in_process_fork missing from quiesce.rs",
            )
            .split("\n#[cfg(test)]")
            .next(),
            "prepare_in_process_fork body missing from quiesce.rs",
        );
        assert!(prepare.contains("ProcessForkStart::AdmissionDeferred { observed_epoch }"));
        assert!(prepare.contains("ProcessForkRetrySubscription::Admission"));
        assert!(prepare.contains("kernel.clone_admission.subscribe_change("));
    }

    #[test]
    fn inventory_guard_abandons_unpublished_runtime_reservation() {
        let bootstrap = carrick_kernel::kernel::RootBootstrap::for_reference_model(
            1_530,
            tid(1_530),
            "inventory-abandon".to_owned(),
        )
        .unwrap();
        let (kernel, context) = carrick_kernel::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        let reservation = kernel
            .reserve_frame_inventory(
                1,
                1,
                carrick_hal::FrameEventCapacity::for_event_count(2).unwrap(),
            )
            .unwrap();
        let transaction = reservation.transaction();
        let commit = reservation.commit(());
        {
            let _guard = InventoryAbandon::new(kernel.frame_inventory(), [Some(transaction)]);
        }

        assert!(matches!(
            kernel
                .frame_inventory()
                .apply(context.shared().mm().id(), commit),
            Err(carrick_kernel::kernel::FrameInventoryError::UnreservedTransaction(id)) if id == transaction
        ));
    }

    fn thread_cpu_time() -> Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid out-pointer for the calling thread's clock.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        assert_eq!(rc, 0, "thread CPU clock");
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    /// Contract `kernel.mm.pt-pause-drain-acknowledgement` (VM-free binding).
    ///
    /// A page-table drain waits for each sibling's acknowledgement (its
    /// in-guest flag falling), never for a wall-clock budget, and it sleeps
    /// while it waits. The siblings here are registered with kicks that do NOT
    /// evict them — the shape of a kick absorbed inside Carrick's EL1 code, or
    /// of a sibling whose host thread is descheduled under load — and they
    /// leave guest only after a delay longer than the retired 500 ms drain
    /// budget. Under that budget this was the go-testing/go-time/go-os_signal/
    /// go-net_http crash: `fault page-table pause failed before mutation:
    /// TimedOut`.
    ///
    /// Semantics: the pause is granted, and only after every sibling left.
    /// Structure: the coordinator's own CPU time while waiting stays far below
    /// the wall time it waited (no yield-spin competing with the very siblings
    /// it waits for).
    #[test]
    fn pt_pause_drain_waits_for_late_sibling_acknowledgement() {
        for siblings in [1_usize, 8, 32] {
            let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
            let registry = Arc::new(GenericVcpuRegistry::new());
            let census = TestMm::new(&barrier, 9004);
            let coordinator = tid(1601);
            let _coordinator_participation = enter_for_test(&census, &registry, coordinator);
            let coordinator_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
            register_for_test(&registry, coordinator, &coordinator_in_guest);
            let mut participations = Vec::new();
            let mut flags = Vec::new();
            for index in 0..siblings {
                let sibling = tid(1602 + index as i32);
                participations.push(enter_for_test(&census, &registry, sibling));
                let flag = Arc::new(carrick_hal::InGuestFlag::for_guest_thread());
                register_for_test(&registry, sibling, &flag);
                flag.enter_guest();
                flags.push(flag);
            }

            let left = Arc::new(AtomicUsize::new(0));
            let release_barrier = Arc::clone(&barrier);
            let release_left = Arc::clone(&left);
            let releaser = std::thread::spawn(move || {
                while !release_barrier.is_quiescing() {
                    std::thread::yield_now();
                }
                std::thread::sleep(Duration::from_millis(700));
                for flag in &flags {
                    release_left.fetch_add(1, Ordering::SeqCst);
                    flag.leave_guest();
                }
            });

            let wall = Instant::now();
            let cpu = thread_cpu_time();
            let result = acquire_pt_pause(&barrier, census.mm, coordinator, PtPauseBudget::DEFAULT);
            let waited_cpu = thread_cpu_time().saturating_sub(cpu);
            let waited_wall = wall.elapsed();
            let observed_left = left.load(Ordering::SeqCst);
            assert!(
                result.is_ok(),
                "{siblings} late sibling(s): the pause must wait for acknowledgement, got {:?} after {waited_wall:?}",
                result.err()
            );
            assert_eq!(
                observed_left, siblings,
                "the pause was granted while a sibling was still in guest"
            );
            assert!(barrier.is_quiescing());
            drop(result);
            assert!(!barrier.is_quiescing());
            assert!(
                waited_cpu < Duration::from_millis(100),
                "{siblings} sibling(s): coordinator burned {waited_cpu:?} CPU over a {waited_wall:?} wait; the drain must sleep, not spin"
            );
            releaser.join().expect("releaser");
            drop(participations);
        }
    }

    /// A registry that registers the sibling and publishes it in guest exactly
    /// when the drain has just taken its watches: an admitted executor whose
    /// vCPU lease was transiently absent re-registering mid-drain.
    struct RegisterDuringWatch {
        inner: Arc<GenericVcpuRegistry>,
        sibling: ThreadId,
        flag: Arc<carrick_hal::InGuestFlag>,
        armed: AtomicBool,
    }

    impl VcpuRegistry for RegisterDuringWatch {
        fn poll_lease_drain(&self, except: ThreadId) -> carrick_hal::VcpuLeaseDrainPoll {
            self.inner.poll_lease_drain(except)
        }
        fn subscribe_lease_drain(
            &self,
            except: ThreadId,
            callback: Arc<dyn Fn() + Send + Sync + 'static>,
        ) -> carrick_hal::VcpuLeaseDrainEnrollment {
            self.inner.subscribe_lease_drain(except, callback)
        }
        fn subscribe_register(
            &self,
            tid: ThreadId,
            handle: Box<dyn VcpuKickDyn>,
            in_guest: &carrick_hal::InGuestFlag,
            callback: Arc<dyn Fn() + Send + Sync + 'static>,
        ) -> carrick_hal::VcpuRegistrationEnrollment {
            self.inner
                .subscribe_register(tid, handle, in_guest, callback)
        }
        fn unregister(&self, tid: ThreadId) {
            self.inner.unregister(tid);
        }
        fn kick(&self, tid: ThreadId) {
            self.inner.kick(tid);
        }
        fn kick_if_in_guest(&self, tid: ThreadId) -> bool {
            self.inner.kick_if_in_guest(tid)
        }
        fn kick_all(&self) {
            self.inner.kick_all();
        }
        fn kick_all_in_guest(&self) -> bool {
            self.inner.kick_all_in_guest()
        }
        fn kick_all_except(&self, except: ThreadId) {
            self.inner.kick_all_except(except);
        }
        fn any_other_in_guest(&self, except: ThreadId) -> bool {
            self.inner.any_other_in_guest(except)
        }
        fn is_in_guest(&self, tid: ThreadId) -> bool {
            self.inner.is_in_guest(tid)
        }
        fn watch_leave_guest(
            &self,
            tid: ThreadId,
            wake: &Arc<carrick_hal::GuestLeaveWake>,
        ) -> carrick_hal::GuestLeaveWatch {
            let watch = self.inner.watch_leave_guest(tid, wake);
            if tid == self.sibling && self.armed.swap(false, Ordering::SeqCst) {
                register_for_test(&self.inner, self.sibling, &self.flag);
                self.flag.enter_guest();
            }
            watch
        }
    }

    /// Contract `kernel.mm.pt-pause-drain-acknowledgement`: a sibling that
    /// registers its vCPU and enters guest AFTER the drain took its watches
    /// must still wake the drain when it leaves. The first unbounded drain
    /// watched only cells registered at watch time; this sibling's leave then
    /// woke nobody and go-net_http hung with the coordinator asleep in
    /// `GuestLeaveWake::wait_past` and no executor in guest.
    #[test]
    fn pt_pause_drain_wakes_for_a_sibling_registered_mid_drain() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let inner = Arc::new(GenericVcpuRegistry::new());
        let census = TestMm::new(&barrier, 9005);
        let coordinator = tid(1651);
        let sibling = tid(1652);
        let flag = Arc::new(carrick_hal::InGuestFlag::for_guest_thread());
        let hook: Arc<dyn VcpuRegistry> = Arc::new(RegisterDuringWatch {
            inner: Arc::clone(&inner),
            sibling,
            flag: Arc::clone(&flag),
            armed: AtomicBool::new(true),
        });
        let coordinator_participation = enter_for_test(&census, &inner, coordinator);
        let coordinator_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        register_for_test(&inner, coordinator, &coordinator_in_guest);
        // Admitted, but with no vCPU registration yet.
        let sibling_participation = census
            .enter_with_pause_endpoint(None, hook, sibling)
            .expect("sibling participation");

        let (paused_tx, paused_rx) = std::sync::mpsc::sync_channel(1);
        let pause_barrier = Arc::clone(&barrier);
        let pause_worker = std::thread::spawn(move || {
            let guard = acquire_pt_pause(
                &pause_barrier,
                census.mm,
                coordinator,
                PtPauseBudget::DEFAULT,
            )
            .expect("pause after the mid-drain sibling leaves");
            paused_tx.send(()).expect("announce pause");
            drop(guard);
            coordinator_participation
        });
        assert_eq!(
            paused_rx.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "the pause was granted while the mid-drain sibling was in guest"
        );
        flag.leave_guest();
        if paused_rx.recv_timeout(Duration::from_secs(5)).is_err() {
            // The stranded coordinator still holds the MM's fence; keep the
            // sibling's occupancy rather than vacate it under a live drain.
            std::mem::forget(sibling_participation);
            panic!("the mid-drain sibling's leave did not wake the drain");
        }
        drop(pause_worker.join().expect("pause worker"));
        drop(sibling_participation);
    }

    /// A coordinator that never finishes must not wedge the next editor.
    ///
    /// This is the ABBA's second half in isolation: the "coordinator" here
    /// stands in for a thread blocked on a resource the waiter holds. Before the
    /// election bound this test did not fail — it HUNG, because the loser's
    /// `park()` was an unbounded `Condvar::wait` with no deadline to re-check.
    #[test]
    fn pt_pause_election_timeout_gives_up_without_disturbing_the_coordinator() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let registry = Arc::new(GenericVcpuRegistry::new());
        // Recorded into `pt-pause-begin` beside the waiting lease identity; these
        // tests exercise the DRAIN, which reads the registry.
        let census = TestMm::new(&barrier, 9006);
        let waiter = tid(1521);
        let _waiter_participation = enter_for_test(&census, &registry, waiter);
        let waiter_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        register_for_test(&registry, waiter, &waiter_in_guest);

        // A stuck coordinator: holds the flags and never calls `end()`.
        assert!(barrier.try_become_coordinator());
        barrier.set_quiescing();

        let result = acquire_pt_pause(
            &barrier,
            census.mm,
            waiter,
            PtPauseBudget {
                election: Duration::from_millis(50),
            },
        );

        assert_eq!(result.err(), Some(PtPauseError::TimedOut));
        // The loser must leave the stuck coordinator's state completely alone:
        // calling `end()` from here would drop a pause that is still in force
        // and let the coordinator edit live page tables under running siblings.
        assert!(
            barrier.is_quiescing(),
            "election loser must not clear the live coordinator's pause"
        );
        assert!(
            !barrier.try_become_coordinator(),
            "election loser must not release the live coordinator's ownership"
        );
        assert!(
            !current_thread_holds_pt_pause(),
            "a failed election must leave no pause on this thread"
        );
        barrier.end();
    }

    #[test]
    fn pt_pause_exact_drain_returns_guard_and_allows_backend() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let registry = Arc::new(GenericVcpuRegistry::new());
        // Recorded into `pt-pause-begin` beside the waiting lease identity; these
        // tests exercise the DRAIN, which reads the registry.
        let census = TestMm::new(&barrier, 9007);
        let coordinator = tid(1511);
        let sibling = tid(1512);
        let _coordinator_participation = enter_for_test(&census, &registry, coordinator);
        let _sibling_participation = enter_for_test(&census, &registry, sibling);
        let coordinator_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        let sibling_in_guest = Arc::new(carrick_hal::InGuestFlag::for_guest_thread());
        sibling_in_guest.enter_guest();
        register_for_test(&registry, coordinator, &coordinator_in_guest);
        assert!(matches!(
            registry.subscribe_register(
                sibling,
                Box::new(LeaveGuestOnKick(Arc::clone(&sibling_in_guest))),
                &sibling_in_guest,
                Arc::new(|| {}),
            ),
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));

        assert!(!current_thread_holds_pt_pause());
        let guard = acquire_pt_pause(
            &barrier,
            census.mm,
            coordinator,
            PtPauseBudget {
                election: Duration::from_secs(30),
            },
        )
        .expect("sibling drains exactly after kick");
        assert!(
            current_thread_holds_pt_pause(),
            "nested backend work must borrow the syscall's outer pause",
        );
        let backend_repoint_calls = AtomicUsize::new(0);
        backend_repoint_calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(backend_repoint_calls.load(Ordering::SeqCst), 1);
        assert!(barrier.is_quiescing());
        drop(guard);
        assert!(!current_thread_holds_pt_pause());
        assert!(!barrier.is_quiescing());
    }

    #[test]
    fn nested_frame_cow_borrows_exact_mm_lease_and_extends_real_pause() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let registry = Arc::new(GenericVcpuRegistry::new());
        let census = TestMm::new(&barrier, 9008);
        let coordinator = tid(1513);
        let _participation = enter_for_test(&census, &registry, coordinator);
        let mm = census.mm;

        let outer = acquire_pt_pause(
            &barrier,
            census.mm,
            coordinator,
            PtPauseBudget {
                election: Duration::from_secs(1),
            },
        )
        .expect("outer exact-MM pause");
        let nested = acquire_frame_cow_quiesce(
            &barrier,
            mm,
            coordinator,
            PtPauseBudget {
                election: Duration::from_millis(10),
            },
        )
        .expect("nested COW borrows the exact outer lease");

        drop(outer);
        assert!(
            barrier.is_quiescing(),
            "the nested exact-MM lease must keep the real pause alive"
        );
        drop(nested);
        assert!(!barrier.is_quiescing());
    }

    #[test]
    fn exact_mm_pause_drains_distinct_dispatcher_registries_and_fences_new_occupants() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let census = TestMm::new(&barrier, 9009);
        let coordinator_registry: Arc<dyn VcpuRegistry> = Arc::new(GenericVcpuRegistry::new());
        let child_registry: Arc<dyn VcpuRegistry> = Arc::new(GenericVcpuRegistry::new());
        let coordinator_tid = tid(1521);
        let child_tid = tid(1522);
        let coordinator_flag = carrick_hal::InGuestFlag::for_guest_thread();
        let child_flag = carrick_hal::InGuestFlag::for_guest_thread();
        let kicks = Arc::new(AtomicUsize::new(0));

        let coordinator = census
            .enter_with_pause_endpoint(None, Arc::clone(&coordinator_registry), coordinator_tid)
            .expect("coordinator participation");
        let child = census
            .enter_with_pause_endpoint(None, Arc::clone(&child_registry), child_tid)
            .expect("child participation");
        assert!(matches!(
            coordinator_registry.subscribe_register(
                coordinator_tid,
                Box::new(NoopKick),
                &coordinator_flag,
                Arc::new(|| {}),
            ),
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));
        assert!(matches!(
            child_registry.subscribe_register(
                child_tid,
                Box::new(RecordKick(Arc::clone(&kicks))),
                &child_flag,
                Arc::new(|| {}),
            ),
            carrick_hal::VcpuRegistrationEnrollment::Registered
        ));
        child_flag.enter_guest();

        let (paused_tx, paused_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let pause_barrier = Arc::clone(&barrier);
        let pause_mm = census.mm;
        let pause_worker = std::thread::spawn(move || {
            let guard = acquire_pt_pause(
                &pause_barrier,
                pause_mm,
                coordinator_tid,
                PtPauseBudget {
                    election: Duration::from_secs(1),
                },
            )
            .expect("cross-dispatcher pause");
            paused_tx.send(()).expect("announce exact-MM pause");
            release_rx.recv().expect("release exact-MM pause");
            drop(guard);
            coordinator
        });

        let kick_deadline = Instant::now() + Duration::from_secs(1);
        while kicks.load(Ordering::SeqCst) == 0 && Instant::now() < kick_deadline {
            std::thread::yield_now();
        }
        assert!(
            kicks.load(Ordering::SeqCst) > 0,
            "child registry was not kicked"
        );
        assert_eq!(
            paused_rx.recv_timeout(Duration::from_millis(25)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "pause completed while the child dispatcher remained in guest"
        );
        child_flag.leave_guest();
        paused_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("pause completes only after child leaves guest");

        // A vCPU may install the MM during the pause, but it reads the raised
        // fence before it can enter the guest.
        let admission_registry: Arc<dyn VcpuRegistry> = Arc::new(GenericVcpuRegistry::new());
        let participant = census
            .enter_with_pause_endpoint(None, admission_registry, tid(1523))
            .expect("an executor may occupy its vCPU during the pause");
        assert!(
            barrier.is_quiescing(),
            "a new exact-MM executor could enter the guest during the pause"
        );

        release_tx.send(()).expect("release pause worker");
        let coordinator = pause_worker.join().expect("pause worker");
        assert!(!barrier.is_quiescing());
        drop(participant);
        drop(coordinator);
        drop(child);
    }

    #[test]
    fn standalone_frame_cow_sole_witness_fences_exact_mm_entry() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let census = TestMm::new(&barrier, 1531);
        let registry: Arc<dyn VcpuRegistry> = Arc::new(GenericVcpuRegistry::new());
        let _existing = census
            .enter_with_pause_endpoint(None, registry, tid(1531))
            .expect("existing frame-COW executor");

        let guard = acquire_frame_cow_quiesce(
            &barrier,
            census.mm,
            tid(1531),
            PtPauseBudget {
                election: Duration::from_secs(1),
            },
        )
        .expect("standalone COW sole witness");
        assert!(
            matches!(
                guard,
                carrick_kernel::dispatch::mm_quiesce::FrameCowExactMmGuard::Sole { .. }
            ),
            "an occupant stopped at an exit needs no drain"
        );

        let admission_registry: Arc<dyn VcpuRegistry> = Arc::new(GenericVcpuRegistry::new());
        let peer = census
            .enter_with_pause_endpoint(None, admission_registry, tid(1532))
            .expect("frame-COW peer may occupy its vCPU");
        assert!(
            barrier.is_quiescing(),
            "frame-COW sole authority let a peer enter the guest"
        );
        drop(guard);
        assert!(!barrier.is_quiescing());
        drop(peer);
    }

    #[test]
    fn raised_pt_pause_denies_guest_reentry_until_guard_releases() {
        let production = include_str!("binding.rs")
            .split("fn poll_with_engine(")
            .nth(1)
            .expect("production poll body");
        assert!(
            production.find("enter_guest_or_park").unwrap()
                < production.find("engine.next_syscall()").unwrap(),
            "production must re-check the pause after publishing in-guest and before engine entry"
        );
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        raise_pt_pause_for_test(
            &barrier,
            tid(1541),
            PtPauseBudget {
                election: Duration::from_secs(1),
            },
        )
        .expect("raise page-table pause");
        let in_guest = Arc::new(carrick_hal::InGuestFlag::for_guest_thread());
        let worker_flag = Arc::clone(&in_guest);
        let worker_barrier = Arc::clone(&barrier);
        let (completed_tx, completed_rx) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let entered = enter_guest_or_park(&worker_flag, &worker_barrier);
            completed_tx
                .send(entered)
                .expect("announce re-entry result");
        });

        assert_eq!(
            completed_rx.recv_timeout(Duration::from_millis(25)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "an executor re-entered guest while page-table pause was raised"
        );
        assert!(
            !in_guest.is_in_guest(),
            "parked executor must withdraw its in-guest publication"
        );

        barrier.end();
        assert!(
            !completed_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("re-entry check resumes after pause")
        );
        worker.join().expect("re-entry worker");
    }

    /// The drain must still see a sibling that went through the blocking-wait
    /// unregister/re-register cycle.
    ///
    /// This is the CONSEQUENCE test for the in-guest registry decay: on a
    /// kicker-refreshing backend (HVF) every futex block unregisters the thread
    /// and re-registers it on wake. When registration carried only the kick
    /// handle, the thread's in-guest flag was gone from the registry forever,
    /// `any_other_in_guest` answered FALSE while the sibling executed guest
    /// code, and `acquire_pt_pause` returned a guard IMMEDIATELY — licensing a
    /// stage-1 page-table edit under a live vCPU with no error, hang, or event.
    /// With one indivisible registration the drain waits for exactly this
    /// sibling's acknowledgement, and the re-registered flag's leave wakes it.
    #[test]
    fn pt_pause_drain_sees_a_sibling_that_reregistered_after_a_block() {
        let barrier = Arc::new(crate::fork_quiesce::PtQuiesce::new());
        let registry = Arc::new(GenericVcpuRegistry::new());
        let census = TestMm::new(&barrier, 9011);
        let coordinator = tid(1531);
        let sibling = tid(1532);
        let coordinator_participation = enter_for_test(&census, &registry, coordinator);
        let _sibling_participation = enter_for_test(&census, &registry, sibling);
        let coordinator_in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        // The sibling's ONE lifetime flag, as `ThreadRuntimeState` holds it.
        let sibling_in_guest = Arc::new(carrick_hal::InGuestFlag::for_guest_thread());
        register_for_test(&registry, coordinator, &coordinator_in_guest);
        register_for_test(&registry, sibling, &sibling_in_guest);

        // The sibling blocks in a futex: HVF destroys its vCPU, so the runtime
        // unregisters the dead kick handle...
        registry.unregister(sibling);
        // ...and re-registers the rebound vCPU on wake (`register_vcpu`).
        register_for_test(&registry, sibling, &sibling_in_guest);
        // It then re-enters guest code through the flag it has held all along.
        sibling_in_guest.enter_guest();

        let (paused_tx, paused_rx) = std::sync::mpsc::sync_channel(1);
        let pause_barrier = Arc::clone(&barrier);
        let pause_worker = std::thread::spawn(move || {
            let guard = acquire_pt_pause(
                &pause_barrier,
                census.mm,
                coordinator,
                PtPauseBudget::DEFAULT,
            )
            .expect("pause after the re-registered sibling leaves");
            paused_tx.send(()).expect("announce pause");
            drop(guard);
            coordinator_participation
        });
        assert_eq!(
            paused_rx.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "the coordinator must NOT be handed a pause while a re-registered \
             sibling is executing guest code"
        );
        sibling_in_guest.leave_guest();
        paused_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the re-registered flag's leave must wake the drain");
        drop(pause_worker.join().expect("pause worker"));
        assert!(!barrier.is_quiescing());
    }
}
