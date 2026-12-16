#![cfg_attr(
    not(any(test, target_os = "macos")),
    expect(
        dead_code,
        reason = "bound by the KVM carrier at M5: docs/superpowers/plans/2026-10-04-kvm-hvpatch-carrier.md"
    )
)]

//! Persistent quantum jobs, task bindings, logical job completions, and process drains.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use carrick_fatal::carrick_fatal;
use parking_lot::{Condvar, Mutex};

use carrick_kernel::kernel::Scheduler;
use carrick_kernel::kernel::objects::ThreadKey;

use carrick_kernel::kernel::continuation::next_nonzero;

static NEXT_RUNNER_JOB_ID: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuantumExit {
    Runnable,
    Blocked,
    Exited,
    Failed,
}

/// What an executor-failure settlement did with the job's logical result.
///
/// There is no "someone else will publish it later" answer. A logical job's
/// `HvpatchLoopResult` is the only thing `wait_process_jobs` can wait on, and
/// nothing bounds that wait, so a settlement that ends a job without a
/// published result strands the container forever. `AlreadyPublished` is
/// therefore a statement about the past — the process terminal owner's member
/// drain published this job before the executor failure ran — and it is
/// returnable only from a branch that observed `is_published()`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutorFailureSettlement {
    PublishCurrent,
    AlreadyPublished,
}

/// Object-safe job state driven by the one authoritative Task 4 executor pool.
/// Implementations own logical runtime/continuation state only; the executor
/// argument owns the backend engine and physical vCPU for the duration of one
/// resident quantum.
pub(crate) trait PersistentQuantumJob: Send + 'static {
    fn poll_quantum_with_engine(
        &mut self,
        engine: &mut dyn std::any::Any,
        control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
    ) -> crate::vcpu_loop::executor::ExecutorExit;

    fn after_terminal_settlement(&mut self) {}

    /// The executor unloaded this task from its vCPU (the task may stay
    /// admitted: an executor can preempt it at a syscall boundary). The job
    /// vacates the vCPU's address-space occupancy.
    fn end_residency(&mut self) {}

    /// See `ProductionHvpatchLoopPoll::after_reaped_settlement`.
    /// The default is the terminal publication: a job with no separate reaped
    /// story still must not end unpublished.
    fn after_reaped_settlement(&mut self) {
        self.after_terminal_settlement();
    }

    fn after_executor_failure_settlement(&mut self, _detail: String) -> ExecutorFailureSettlement {
        self.after_terminal_settlement();
        ExecutorFailureSettlement::PublishCurrent
    }

    fn take_address_space_retirement(
        &mut self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement> {
        None
    }

    fn apply_detached_address_space_retirement(
        &mut self,
        _commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), crate::trap::TrapError> {
        Err(crate::trap::TrapError::Hypervisor(
            "logical job has no detached address-space retirement authority".to_owned(),
        ))
    }

    fn apply_detached_address_space_retirement_with_receipt(
        &mut self,
        _commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, crate::trap::TrapError> {
        Err(crate::trap::TrapError::Hypervisor(
            "logical job has no detached address-space retirement authority".to_owned(),
        ))
    }
}

pub(crate) struct HvpatchTaskQuantum {
    job: Mutex<Box<dyn PersistentQuantumJob>>,
    completion: LogicalJobCompletion,
    _physical_retirement: PhysicalJobRetirementPublisher,
}

impl HvpatchTaskQuantum {
    pub(crate) fn new(
        job: Box<dyn PersistentQuantumJob>,
        completion: LogicalJobCompletion,
    ) -> Self {
        let physical_retirement = completion.physical_retirement_publisher();
        Self {
            job: Mutex::new(job),
            completion,
            _physical_retirement: physical_retirement,
        }
    }

    pub(crate) fn poll_quantum_with_engine<E: 'static>(
        &self,
        engine: &mut E,
        control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
    ) -> crate::vcpu_loop::executor::ExecutorExit {
        self.job.lock().poll_quantum_with_engine(engine, control)
    }

    pub(crate) fn end_residency(&self) {
        self.job.lock().end_residency();
    }

    pub(crate) fn after_terminal_settlement(&self) {
        self.job.lock().after_terminal_settlement();
        self.completion.publish();
    }

    pub(crate) fn after_reaped_settlement(&self) {
        self.job.lock().after_reaped_settlement();
        self.completion.publish();
    }

    pub(crate) fn after_executor_failure_settlement(&self, detail: String) {
        match self.job.lock().after_executor_failure_settlement(detail) {
            ExecutorFailureSettlement::PublishCurrent => self.completion.publish(),
            // Fail closed on the one shape that cannot be recovered later: an
            // unpublished job whose executor is gone has no remaining
            // publisher, and its container job wait would never return.
            ExecutorFailureSettlement::AlreadyPublished => {
                if !self.completion.is_finished() {
                    tracing::error!(
                        job = self.completion.id().raw(),
                        "executor-failure settlement claimed a prior publication that never happened"
                    );
                    self.completion.publish();
                }
            }
        }
    }

    pub(crate) fn take_address_space_retirement(
        &self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement> {
        self.job.lock().take_address_space_retirement()
    }

    pub(crate) fn apply_detached_address_space_retirement(
        &self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), crate::trap::TrapError> {
        self.job
            .lock()
            .apply_detached_address_space_retirement(commit)
    }

    pub(crate) fn apply_detached_address_space_retirement_with_receipt(
        &self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<carrick_hal::FrameInventoryRetirementReceipt, crate::trap::TrapError> {
        self.job
            .lock()
            .apply_detached_address_space_retirement_with_receipt(commit)
    }
}

/// A thread its own job parked in the in-guest zone. `origin` selects the
/// register authority: a guest operation resumes the record's context with
/// `base` translation state; a host operation retains the exact `base` frame
/// until host completion, with the record serving only as a wake receipt.
pub(crate) struct ZoneSave {
    pub(crate) base: carrick_hal::threaded::GuestCpuState,
    pub(crate) record: carrick_el1_abi::RecordRef,
    pub(crate) origin: crate::vcpu_loop::executor::residency::ZoneResumeOrigin,
}

/// A nonresident save has an explicit register owner. Terminal host work
/// cannot retain hardware residency after EL1 vacates the process root.
pub(crate) enum TaskCpuSave {
    Zone(ZoneSave),
    Terminal,
}

impl TaskCpuSave {
    /// The same save decision is used by the hardware executor and VM-free
    /// termination witness. Terminal work always forces a full future load.
    pub(crate) fn into_residency(
        self,
        binding: &HvpatchTaskBinding,
        snapshot: impl FnOnce() -> Result<carrick_hal::threaded::GuestCpuState, crate::trap::TrapError>,
    ) -> Result<crate::vcpu_loop::executor::residency::TaskCpuResidency, crate::trap::TrapError>
    {
        use crate::vcpu_loop::executor::residency::TaskCpuResidency;
        match self {
            Self::Zone(save) => Ok(TaskCpuResidency::Zone {
                base: save.base,
                record: save.record,
                origin: save.origin,
            }),
            Self::Terminal => Ok(TaskCpuResidency::Materialized(
                binding.terminal_cpu_state(snapshot()?)?,
            )),
        }
    }
}

type Aarch64ResidencyProjection =
    fn(&(dyn std::any::Any + Send)) -> Option<&Arc<super::super::executor::HvpatchResidencyHandle>>;

type RootRetirement =
    fn(
        &HvpatchTaskBinding,
        Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError>;

#[derive(Clone, Copy)]
struct Aarch64BindingOps {
    residency: Aarch64ResidencyProjection,
    retire_address_space: RootRetirement,
    retire_exec_predecessor: RootRetirement,
    retire_shared_mm_edge: fn(&HvpatchTaskBinding) -> Result<(), crate::trap::TrapError>,
    cancel_dormant: fn(&HvpatchTaskBinding) -> Result<(), crate::trap::TrapError>,
}

impl Aarch64BindingOps {
    fn for_carrier<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>() -> Self {
        Self {
            residency: HvpatchTaskBinding::project_aarch64_residency::<V>,
            retire_address_space: HvpatchTaskBinding::retire_aarch64_address_space::<V>,
            retire_exec_predecessor: HvpatchTaskBinding::retire_aarch64_exec_predecessor::<V>,
            retire_shared_mm_edge: HvpatchTaskBinding::retire_aarch64_shared_mm_edge::<V>,
            cancel_dormant: HvpatchTaskBinding::cancel_dormant_aarch64_backend::<V>,
        }
    }
}

pub(crate) struct HvpatchTaskBinding {
    /// The ARM load identity: MM/ASID generation and stage-1 root.
    load: crate::vcpu_loop::executor::carrier::aarch64::Aarch64LoadIdentity,
    backend: Mutex<Option<Box<dyn std::any::Any + Send>>>,
    aarch64_backend: Option<Aarch64BindingOps>,
    /// Nonresident register authority selected by the job at suspension;
    /// consumed by the executor's save before it detaches the live engine.
    cpu_save: Mutex<Option<TaskCpuSave>>,
    terminal_generation: Mutex<HvpatchBindingTerminalGeneration>,
    // Last by construction: the quantum's drop receipt may become visible
    // only after every other final-binding authority has been released.
    quantum: Arc<HvpatchTaskQuantum>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HvpatchBindingTerminalGeneration {
    Active,
    ExecTransferred,
    Settled,
}

impl HvpatchTaskBinding {
    #[cfg(test)]
    pub(crate) fn new(
        identity: crate::vcpu_loop::executor::TaskLoadIdentity,
        quantum: Arc<HvpatchTaskQuantum>,
        backend: Box<dyn std::any::Any + Send>,
    ) -> Self {
        Self {
            load:
                crate::vcpu_loop::executor::carrier::aarch64::Aarch64LoadIdentity::without_stage1_mm(
                    identity,
                ),
            quantum,
            backend: Mutex::new(Some(backend)),
            aarch64_backend: Self::platform_aarch64_backend(),
            cpu_save: Mutex::new(None),
            terminal_generation: Mutex::new(HvpatchBindingTerminalGeneration::Active),
        }
    }

    pub(crate) fn new_with_stage1_mm(
        identity: crate::vcpu_loop::executor::TaskLoadIdentity,
        quantum: Arc<HvpatchTaskQuantum>,
        backend: Box<dyn std::any::Any + Send>,
        stage1_mm: Arc<crate::hvpatch::Stage1MmLease>,
    ) -> Result<Self, crate::trap::TrapError> {
        Ok(Self {
            load:
                crate::vcpu_loop::executor::carrier::aarch64::Aarch64LoadIdentity::with_stage1_mm(
                    identity, stage1_mm,
                )?,
            quantum,
            backend: Mutex::new(Some(backend)),
            aarch64_backend: Self::platform_aarch64_backend(),
            cpu_save: Mutex::new(None),
            terminal_generation: Mutex::new(HvpatchBindingTerminalGeneration::Active),
        })
    }

    fn project_aarch64_residency<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>(
        backend: &(dyn std::any::Any + Send),
    ) -> Option<&Arc<super::super::executor::HvpatchResidencyHandle>> {
        backend
            .downcast_ref::<super::super::executor::HvpatchTaskEngineBindingState<V>>()
            .map(|state| state.residency_handle())
    }

    fn platform_aarch64_backend() -> Option<Aarch64BindingOps> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Some(Aarch64BindingOps::for_carrier::<
                crate::vcpu_loop::HvfPersistentCarrier,
            >())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            None
        }
    }

    #[cfg_attr(
        not(all(target_os = "macos", target_arch = "aarch64")),
        expect(
            dead_code,
            reason = "the soft carrier instantiates it in S3-P2 (#3368)"
        )
    )]
    pub(crate) fn new_with_aarch64_backend<
        V: carrick_aarch64::persistent::Aarch64PersistentCarrier,
    >(
        identity: crate::vcpu_loop::executor::TaskLoadIdentity,
        quantum: Arc<HvpatchTaskQuantum>,
        backend: crate::vcpu_loop::executor::HvpatchTaskEngineBindingState<V>,
        stage1_mm: Arc<crate::hvpatch::Stage1MmLease>,
    ) -> Result<Self, crate::trap::TrapError> {
        let mut binding =
            Self::new_with_stage1_mm(identity, quantum, Box::new(backend), stage1_mm)?;
        binding.aarch64_backend = Some(Aarch64BindingOps::for_carrier::<V>());
        Ok(binding)
    }

    pub(crate) fn inspect_aarch64_residency<R>(
        &self,
        inspect: impl FnOnce(&Arc<super::super::executor::HvpatchResidencyHandle>) -> R,
    ) -> Result<Option<R>, crate::trap::TrapError> {
        let Some(ops) = &self.aarch64_backend else {
            return Ok(None);
        };
        let slot = self.backend.lock();
        let backend = slot.as_deref().ok_or_else(|| {
            crate::trap::TrapError::Hypervisor("task binding already loaded".into())
        })?;
        let residency = (ops.residency)(backend).ok_or_else(|| {
            crate::trap::TrapError::Hypervisor("task binding backend type mismatch".into())
        })?;
        Ok(Some(inspect(residency)))
    }

    pub(crate) const fn identity(&self) -> crate::vcpu_loop::executor::TaskLoadIdentity {
        self.load.identity()
    }

    /// The thread's job parked it in the in-guest zone: the next save keeps
    /// its registers in the zone record, not on the vCPU.
    pub(crate) fn set_zone_save(&self, save: ZoneSave) {
        *self.cpu_save.lock() = Some(TaskCpuSave::Zone(save));
    }

    pub(crate) fn set_terminal_save(&self) {
        *self.cpu_save.lock() = Some(TaskCpuSave::Terminal);
    }

    fn terminal_cpu_state(
        &self,
        cpu: carrick_hal::threaded::GuestCpuState,
    ) -> Result<carrick_hal::threaded::GuestCpuState, crate::trap::TrapError> {
        self.load.terminal_cpu_state(cpu)
    }

    pub(crate) fn take_cpu_save(&self) -> Option<TaskCpuSave> {
        self.cpu_save.lock().take()
    }

    #[cfg(test)]
    pub(crate) fn replacement(
        &self,
        identity: crate::vcpu_loop::executor::TaskLoadIdentity,
    ) -> Self {
        Self {
            load: self.load.replacement_for_tests(identity),
            quantum: Arc::clone(&self.quantum),
            backend: Mutex::new(None),
            aarch64_backend: self.aarch64_backend,
            cpu_save: Mutex::new(None),
            terminal_generation: Mutex::new(HvpatchBindingTerminalGeneration::Active),
        }
    }

    pub(crate) fn replacement_with_stage1_mm(
        &self,
        identity: crate::vcpu_loop::executor::TaskLoadIdentity,
        stage1_mm: Arc<crate::hvpatch::Stage1MmLease>,
    ) -> Result<Self, crate::trap::TrapError> {
        Ok(Self {
            load:
                crate::vcpu_loop::executor::carrier::aarch64::Aarch64LoadIdentity::exec_replacement(
                    identity, stage1_mm,
                )?,
            quantum: Arc::clone(&self.quantum),
            backend: Mutex::new(None),
            aarch64_backend: self.aarch64_backend,
            cpu_save: Mutex::new(None),
            terminal_generation: Mutex::new(HvpatchBindingTerminalGeneration::Active),
        })
    }

    /// Whether this binding's address space has stopped admitting loads.
    pub(crate) fn address_space_is_retiring(&self) -> bool {
        self.load.address_space_is_retiring()
    }

    pub(crate) fn begin_asid_load(
        &self,
    ) -> Result<crate::hvpatch::AsidLoad, crate::trap::TrapError> {
        self.load.begin_asid_load()
    }

    pub(crate) fn service_pending_cow_invalidation<E>(
        &self,
        observer: &crate::hvpatch::CowInvalidationObserver,
        invalidate: impl FnOnce(crate::hvpatch::AsidGeneration) -> Result<(), E>,
    ) -> Result<(), E> {
        self.load
            .service_pending_cow_invalidation(observer, invalidate)
    }

    pub(crate) fn publish_address_space(
        &self,
        publish: impl FnOnce(u64) -> Option<carrick_kernel::kernel::AddressSpacePublication>,
    ) {
        self.load.publish_address_space(publish);
    }

    pub(crate) fn stage1_ttbr0(&self) -> Option<u64> {
        self.load.stage1_ttbr0()
    }

    pub(crate) fn withdraw_address_space(&self) {
        self.load.withdraw_address_space();
    }

    pub(crate) fn cow_invalidation_observer(&self) -> crate::hvpatch::CowInvalidationObserver {
        self.load.cow_invalidation_observer()
    }

    pub(crate) fn validate_state(
        &self,
        state: &carrick_kernel::kernel::objects::MigratableTaskState,
    ) -> Result<(), crate::trap::TrapError> {
        self.load.validate_state(state)
    }

    pub(crate) fn quantum(&self) -> &Arc<HvpatchTaskQuantum> {
        &self.quantum
    }

    pub(crate) fn after_terminal_settlement(&self) {
        let publish_logical_result = {
            let mut generation = self.terminal_generation.lock();
            match *generation {
                HvpatchBindingTerminalGeneration::Active => {
                    *generation = HvpatchBindingTerminalGeneration::Settled;
                    true
                }
                HvpatchBindingTerminalGeneration::ExecTransferred => {
                    *generation = HvpatchBindingTerminalGeneration::Settled;
                    carrick_kernel::event_ring::rec_hvpatch_settle_step(
                        0,
                        self.load.identity().mm.raw(),
                        6,
                    );
                    false
                }
                HvpatchBindingTerminalGeneration::Settled => {
                    carrick_kernel::event_ring::rec_hvpatch_settle_step(
                        0,
                        self.load.identity().mm.raw(),
                        7,
                    );
                    return;
                }
            }
        };
        if publish_logical_result {
            carrick_kernel::event_ring::rec_hvpatch_settle_step(
                0,
                self.load.identity().mm.raw(),
                5,
            );
            self.quantum.after_terminal_settlement();
        }
    }

    /// The reaped-settlement twin of [`Self::after_terminal_settlement`],
    /// sharing its one-shot gate: an exec-transferred binding still must not
    /// publish over its successor's result, and a binding already settled
    /// stays settled.
    pub(crate) fn after_reaped_settlement(&self) {
        let publish_logical_result = {
            let mut generation = self.terminal_generation.lock();
            match *generation {
                HvpatchBindingTerminalGeneration::Active => {
                    *generation = HvpatchBindingTerminalGeneration::Settled;
                    true
                }
                HvpatchBindingTerminalGeneration::ExecTransferred => {
                    *generation = HvpatchBindingTerminalGeneration::Settled;
                    false
                }
                HvpatchBindingTerminalGeneration::Settled => return,
            }
        };
        if publish_logical_result {
            carrick_kernel::event_ring::rec_hvpatch_settle_step(
                0,
                self.load.identity().mm.raw(),
                5,
            );
            self.quantum.after_reaped_settlement();
        }
    }

    pub(crate) fn after_executor_failure_settlement(&self, detail: String) {
        let publish_logical_result = {
            let mut generation = self.terminal_generation.lock();
            match *generation {
                HvpatchBindingTerminalGeneration::Active => {
                    *generation = HvpatchBindingTerminalGeneration::Settled;
                    true
                }
                HvpatchBindingTerminalGeneration::ExecTransferred => {
                    *generation = HvpatchBindingTerminalGeneration::Settled;
                    false
                }
                HvpatchBindingTerminalGeneration::Settled => return,
            }
        };
        if publish_logical_result {
            self.quantum.after_executor_failure_settlement(detail);
        }
    }

    pub(crate) fn mark_exec_transferred(&self) -> Result<(), crate::trap::TrapError> {
        let mut generation = self.terminal_generation.lock();
        if *generation != HvpatchBindingTerminalGeneration::Active {
            return Err(crate::trap::TrapError::Hypervisor(
                "exec predecessor binding terminal role was already consumed".to_owned(),
            ));
        }
        *generation = HvpatchBindingTerminalGeneration::ExecTransferred;
        Ok(())
    }

    pub(crate) fn take_address_space_retirement(
        &self,
    ) -> Option<crate::hvpatch::PendingAddressSpaceRetirement> {
        self.quantum.take_address_space_retirement()
    }

    pub(crate) fn retire_detached_address_space(
        &self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError> {
        let Some(ops) = &self.aarch64_backend else {
            return Err(crate::trap::TrapError::Hypervisor(
                "detached HVPatch cleanup requires macOS/aarch64 HVF".to_owned(),
            ));
        };
        (ops.retire_address_space)(self, root_ticket)
    }

    fn retire_aarch64_address_space<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>(
        &self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError> {
        let backend = self.backend.lock().take().ok_or_else(|| {
            crate::trap::TrapError::Hypervisor(
                "detached address-space cleanup has no saved backend".to_owned(),
            )
        })?;
        let mut backend = backend
            .downcast::<crate::vcpu_loop::executor::HvpatchTaskEngineBindingState<V>>()
            .map_err(|_| {
                crate::trap::TrapError::Hypervisor(
                    "detached address-space cleanup backend type mismatch".to_owned(),
                )
            })?;
        // Report a retirement failure BEFORE `backend` drops. Dropping it
        // runs `HvpatchTaskMmAuthority::drop`, which finds the inventory
        // still `Active` and aborts the carrier with the generic
        // "published HVPatch inventory dropped before exact retirement" —
        // masking the error that actually caused it. The abort is correct
        // (a published inventory must never leak), but for months it was
        // the only thing an operator saw.
        let retired = backend.retire_detached_address_space_with(
            root_ticket,
            |commit| {
                self.quantum
                    .apply_detached_address_space_retirement_with_receipt(commit)
            },
            |commit| self.quantum.apply_detached_address_space_retirement(commit),
        );
        if let Err(error) = &retired {
            eprintln!(
                "carrick: FATAL: detached address-space retirement failed \
                 (the MM-authority drop abort that follows is a CONSEQUENCE of \
                 this, not the cause): {error}"
            );
        }
        let root_receipt = retired?;
        drop(backend);
        Ok(root_receipt)
    }

    pub(crate) fn cancel_dormant_backend(&self) -> Result<(), crate::trap::TrapError> {
        if let Some(ops) = &self.aarch64_backend {
            (ops.cancel_dormant)(self)?;
        }
        Ok(())
    }

    fn cancel_dormant_aarch64_backend<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>(
        &self,
    ) -> Result<(), crate::trap::TrapError> {
        if let Some(backend) = self.backend.lock().as_mut() {
            if let Some(backend) = backend
                .downcast_mut::<crate::vcpu_loop::executor::HvpatchTaskEngineBindingState<V>>()
            {
                backend.cancel_dormant()?;
            }
        }
        Ok(())
    }

    pub(crate) fn retire_detached_shared_mm_edge(&self) -> Result<(), crate::trap::TrapError> {
        let Some(ops) = &self.aarch64_backend else {
            return Err(crate::trap::TrapError::Hypervisor(
                "detached HVPatch cleanup requires macOS/aarch64 HVF".to_owned(),
            ));
        };
        (ops.retire_shared_mm_edge)(self)
    }

    fn retire_aarch64_shared_mm_edge<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>(
        &self,
    ) -> Result<(), crate::trap::TrapError> {
        let backend = self.backend.lock().take().ok_or_else(|| {
            crate::trap::TrapError::Hypervisor(
                "shared-MM edge cleanup has no saved backend".to_owned(),
            )
        })?;
        backend
            .downcast::<crate::vcpu_loop::executor::HvpatchTaskEngineBindingState<V>>()
            .map_err(|_| {
                crate::trap::TrapError::Hypervisor(
                    "shared-MM edge cleanup backend type mismatch".to_owned(),
                )
            })?;
        Ok(())
    }

    pub(crate) fn retire_detached_exec_predecessor(
        &self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError> {
        let Some(ops) = &self.aarch64_backend else {
            return Err(crate::trap::TrapError::Hypervisor(
                "detached HVPatch exec cleanup requires macOS/aarch64 HVF".to_owned(),
            ));
        };
        (ops.retire_exec_predecessor)(self, root_ticket)
    }

    fn retire_aarch64_exec_predecessor<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>(
        &self,
        root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
    ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError> {
        let mut slot = self.backend.lock();
        let backend = slot.as_mut().ok_or_else(|| {
            crate::trap::TrapError::Hypervisor(
                "detached exec cleanup has no saved successor backend".to_owned(),
            )
        })?;
        let backend = backend
            .downcast_mut::<crate::vcpu_loop::executor::HvpatchTaskEngineBindingState<V>>()
            .ok_or_else(|| {
                crate::trap::TrapError::Hypervisor(
                    "detached exec cleanup backend type mismatch".to_owned(),
                )
            })?;
        backend.retire_detached_exec_predecessor(root_ticket)
    }

    pub(crate) fn take_backend<T: Send + 'static>(&self) -> Result<T, crate::trap::TrapError> {
        Ok(*(self
            .backend
            .lock()
            .take()
            .ok_or_else(|| {
                crate::trap::TrapError::Hypervisor("task binding already loaded".into())
            })?
            .downcast::<T>()
            .map_err(|_| {
                crate::trap::TrapError::Hypervisor("task binding backend type mismatch".into())
            })?))
    }

    pub(crate) fn inspect_backend<T: Send + 'static, R>(
        &self,
        inspect: impl FnOnce(&T) -> Result<R, crate::trap::TrapError>,
    ) -> Result<R, crate::trap::TrapError> {
        let slot = self.backend.lock();
        let backend = slot.as_ref().ok_or_else(|| {
            crate::trap::TrapError::Hypervisor("task binding already loaded".into())
        })?;
        let backend = backend.downcast_ref::<T>().ok_or_else(|| {
            crate::trap::TrapError::Hypervisor("task binding backend type mismatch".into())
        })?;
        inspect(backend)
    }

    pub(crate) fn put_backend<T: Send + 'static>(
        &self,
        backend: T,
    ) -> Result<(), crate::trap::TrapError> {
        let mut slot = self.backend.lock();
        if slot.is_some() {
            return Err(crate::trap::TrapError::Hypervisor(
                "task binding backend already present".into(),
            ));
        }
        *slot = Some(Box::new(backend));
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct JobId(u64);

impl JobId {
    pub const fn raw(self) -> u64 {
        self.0
    }
}

type JobCompletionCallback = Arc<dyn Fn(JobId) + Send + Sync + 'static>;

struct JobCompletionState {
    done: AtomicBool,
    physically_retired: Mutex<bool>,
    physical_retirement_changed: Condvar,
    next_listener: AtomicU64,
    listeners: Mutex<BTreeMap<u64, JobCompletionCallback>>,
}

#[derive(Clone)]
pub struct LogicalJobCompletion {
    id: JobId,
    state: Arc<JobCompletionState>,
}

impl std::fmt::Debug for LogicalJobCompletion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LogicalJobCompletion")
            .field("id", &self.id)
            .field("done", &self.is_finished())
            .finish()
    }
}

impl LogicalJobCompletion {
    pub(crate) fn pending() -> Self {
        Self {
            id: JobId(next_nonzero(&NEXT_RUNNER_JOB_ID)),
            state: Arc::new(JobCompletionState {
                done: AtomicBool::new(false),
                physically_retired: Mutex::new(false),
                physical_retirement_changed: Condvar::new(),
                next_listener: AtomicU64::new(1),
                listeners: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    pub const fn id(&self) -> JobId {
        self.id
    }

    pub fn is_finished(&self) -> bool {
        self.state.done.load(Ordering::Acquire)
    }

    pub(crate) fn publish(&self) {
        if self.state.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let callbacks = std::mem::take(&mut *self.state.listeners.lock())
            .into_values()
            .collect::<Vec<_>>();
        for callback in callbacks {
            callback(self.id);
        }
    }

    /// Wait until the executor has released the final binding that owned this
    /// job's kernel graph. Logical result publication deliberately precedes
    /// that release, so container teardown must observe this distinct phase.
    pub(crate) fn wait_for_physical_retirement(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut retired = self.state.physically_retired.lock();
        while !*retired {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if self
                .state
                .physical_retirement_changed
                .wait_for(&mut retired, remaining)
                .timed_out()
                && !*retired
            {
                return false;
            }
        }
        true
    }

    fn physical_retirement_publisher(&self) -> PhysicalJobRetirementPublisher {
        PhysicalJobRetirementPublisher {
            completion: self.clone(),
        }
    }

    fn publish_physical_retirement(&self) {
        let mut retired = self.state.physically_retired.lock();
        if *retired {
            return;
        }
        *retired = true;
        self.state.physical_retirement_changed.notify_all();
    }

    #[cfg(test)]
    pub(crate) fn publish_physical_retirement_for_test(&self) {
        self.publish_physical_retirement();
    }

    fn subscribe(&self, callback: JobCompletionCallback) -> Option<JobCompletionSubscription> {
        let mut listeners = self.state.listeners.lock();
        if self.is_finished() {
            return None;
        }
        let listener = next_nonzero(&self.state.next_listener);
        listeners.insert(listener, callback);
        Some(JobCompletionSubscription {
            completion: self.clone(),
            listener,
        })
    }
}

/// Drop-only publication guard placed after the quantum's job field. Rust
/// drops struct fields in declaration order, so this receipt becomes visible
/// only after the job (and its Kernel/VFS ownership) has been destroyed.
struct PhysicalJobRetirementPublisher {
    completion: LogicalJobCompletion,
}

impl Drop for PhysicalJobRetirementPublisher {
    fn drop(&mut self) {
        self.completion.publish_physical_retirement();
    }
}

struct JobCompletionSubscription {
    completion: LogicalJobCompletion,
    listener: u64,
}

impl Drop for JobCompletionSubscription {
    fn drop(&mut self) {
        self.completion
            .state
            .listeners
            .lock()
            .remove(&self.listener);
    }
}

struct ProcessDrainState {
    remaining: AtomicUsize,
    waker: Mutex<Option<Waker>>,
    scheduler_wake: Option<(Weak<Scheduler>, ThreadKey)>,
}

pub struct ProcessDrain {
    state: Arc<ProcessDrainState>,
    _subscriptions: Vec<JobCompletionSubscription>,
}

impl ProcessDrain {
    pub fn excluding(current: LogicalJobCompletion, jobs: Vec<LogicalJobCompletion>) -> Self {
        let pending = jobs
            .into_iter()
            .filter(|job| job.id() != current.id() && !job.is_finished())
            .collect::<Vec<_>>();
        let state = Arc::new(ProcessDrainState {
            remaining: AtomicUsize::new(pending.len()),
            waker: Mutex::new(None),
            scheduler_wake: None,
        });
        let mut subscriptions = Vec::with_capacity(pending.len());
        for job in pending {
            let callback_state = Arc::clone(&state);
            match job.subscribe(Arc::new(move |_| {
                let previous = callback_state.remaining.fetch_sub(1, Ordering::AcqRel);
                if previous == 0 {
                    carrick_fatal!(
                        "vcpu_loop::process_drain",
                        "underflow in job completion subscription count indicates double-completion"
                    );
                }
                let waker = if previous == 1 {
                    callback_state.waker.lock().take()
                } else {
                    None
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
                if previous == 1
                    && let Some((scheduler, thread)) = &callback_state.scheduler_wake
                    && let Some(scheduler) = scheduler.upgrade()
                {
                    let _ = scheduler.wake(*thread);
                }
            })) {
                Some(subscription) => subscriptions.push(subscription),
                None => {
                    state.remaining.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        Self {
            state,
            _subscriptions: subscriptions,
        }
    }

    /// Persistent-executor sibling drain. Completion is durable and wakes the
    /// exact Kernel thread through the one scheduler; the job retains only
    /// logical completion subscriptions and never an engine or worker handle.
    pub(crate) fn for_scheduler(
        thread: ThreadKey,
        scheduler: &Arc<Scheduler>,
        current: JobId,
        jobs: Vec<LogicalJobCompletion>,
    ) -> Self {
        let pending = jobs
            .into_iter()
            .filter(|job| job.id() != current && !job.is_finished())
            .collect::<Vec<_>>();
        let state = Arc::new(ProcessDrainState {
            remaining: AtomicUsize::new(pending.len()),
            waker: Mutex::new(None),
            scheduler_wake: Some((Arc::downgrade(scheduler), thread)),
        });
        let mut subscriptions = Vec::with_capacity(pending.len());
        for job in pending {
            let callback_state = Arc::clone(&state);
            match job.subscribe(Arc::new(move |_| {
                let previous = callback_state.remaining.fetch_sub(1, Ordering::AcqRel);
                if previous == 0 {
                    carrick_fatal!(
                        "vcpu_loop::process_drain",
                        "underflow in scheduler job completion subscription count indicates double-completion"
                    );
                }
                if previous == 1
                    && let Some((scheduler, thread)) = &callback_state.scheduler_wake
                    && let Some(scheduler) = scheduler.upgrade()
                {
                    let _ = scheduler.wake(*thread);
                }
            })) {
                Some(subscription) => subscriptions.push(subscription),
                None => {
                    state.remaining.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        Self {
            state,
            _subscriptions: subscriptions,
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.state.remaining.load(Ordering::Acquire) == 0
    }

    /// Member jobs this drain is still waiting on.
    pub(crate) fn remaining(&self) -> usize {
        self.state.remaining.load(Ordering::Acquire)
    }
}

impl Future for ProcessDrain {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        if self.state.remaining.load(Ordering::Acquire) == 0 {
            return Poll::Ready(());
        }
        let incoming_waker = context.waker().clone();
        let displaced_waker = {
            let mut waker = self.state.waker.lock();
            waker.replace(incoming_waker)
        };
        drop(displaced_waker);
        if self.state.remaining.load(Ordering::Acquire) == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use carrick_hal::threaded::GuestCpuState;

    use carrick_kernel::kernel::Scheduler;

    use super::*;
    use carrick_kernel::kernel::continuation::test_support::bootstrap;
    #[test]
    fn hvpatch_persistent_quantum_and_binding_exclude_executor_authority() {
        fn assert_send<T: Send>() {}
        assert_send::<HvpatchTaskQuantum>();
        assert_send::<HvpatchTaskBinding>();

        let source = include_str!("quantum.rs")
            .split("#[cfg(test)]\nmod tests")
            .next()
            .expect("production continuation source");
        let quantum = source
            .split_once("pub(crate) struct HvpatchTaskQuantum")
            .expect("persistent HVPatch quantum job")
            .1
            .split_once('}')
            .expect("quantum job body")
            .0;
        let binding = source
            .split_once("pub(crate) struct HvpatchTaskBinding")
            .expect("no-vCPU HVPatch task binding")
            .1
            .split_once('}')
            .expect("task binding body")
            .0;
        for prohibited in [
            "ThreadedEngine",
            "HvfAarch64Engine",
            "Vcpu",
            "Mailbox",
            "ThreadId",
            "VcpuKick",
        ] {
            assert!(
                !quantum.contains(prohibited),
                "quantum retained {prohibited}"
            );
            assert!(
                !binding.contains(prohibited),
                "binding retained {prohibited}"
            );
        }
    }

    #[test]
    fn hvpatch_loop_job_is_send_and_contains_only_logical_state() {
        fn assert_send<T: Send>() {}
        fn assert_persistent_job<T: PersistentQuantumJob>() {}
        assert_send::<crate::vcpu_loop::HvpatchLoopJob<FakeInjectedLoopEngine>>();
        assert_persistent_job::<crate::vcpu_loop::HvpatchLoopJob<FakeInjectedLoopEngine>>();
        assert_send::<crate::vcpu_loop::quiesce::PreparedVforkSuspension>();
        assert_send::<crate::vcpu_loop::ExecCloneAdmission>();
        assert_send::<crate::vcpu_loop::exec::PreparedExecve>();

        let source = include_str!("../binding.rs")
            .split_once("struct HvpatchLoopJob")
            .expect("real HVPatch loop job")
            .1
            .split_once('}')
            .expect("HVPatch loop job body")
            .0;
        for prohibited in [
            "engine:",
            "OwnerThreadEngine",
            "Box<E>",
            "Option<E>",
            "HvfAarch64Engine",
            "Vcpu",
        ] {
            assert!(
                !source.contains(prohibited),
                "HVPatch loop job retained executor authority {prohibited}"
            );
        }
    }

    #[derive(Default)]
    struct FakeInjectedLoopEngine {
        resumes: Vec<crate::vcpu_loop::HvpatchLoopSuspension>,
    }

    impl crate::vcpu_loop::ScriptedHvpatchLoopEngine for FakeInjectedLoopEngine {
        fn record_injected_resume(&mut self, resumed: &[crate::vcpu_loop::HvpatchLoopSuspension]) {
            self.resumes.clear();
            self.resumes.extend_from_slice(resumed);
        }
    }

    #[test]
    fn fake_engine_resumes_across_all_seven_hvpatch_loop_suspensions() {
        use crate::vcpu_loop::{HvpatchLoopJob, HvpatchLoopPoll, HvpatchLoopSuspension};

        let expected = [
            HvpatchLoopSuspension::InitialAdmission,
            HvpatchLoopSuspension::BlockedContinuation,
            HvpatchLoopSuspension::SchedulerYield,
            HvpatchLoopSuspension::ExecSiblingDrain,
            HvpatchLoopSuspension::VforkParent,
            HvpatchLoopSuspension::Preemption,
            HvpatchLoopSuspension::TerminalSiblingDrain,
        ];
        let mut job = HvpatchLoopJob::<FakeInjectedLoopEngine>::scripted_for_test(expected);

        for (index, boundary) in expected.into_iter().enumerate() {
            let mut engine = FakeInjectedLoopEngine::default();
            assert_eq!(
                job.poll_quantum_with_engine(&mut engine, false),
                HvpatchLoopPoll::Suspended(boundary)
            );
            assert_eq!(engine.resumes, expected[..=index]);
            assert_eq!(
                job.suspended_at(),
                Some(boundary),
                "logical suspension must survive after the injected engine is dropped"
            );
        }

        let mut terminal_engine = FakeInjectedLoopEngine::default();
        assert_eq!(
            job.poll_quantum_with_engine(&mut terminal_engine, false),
            HvpatchLoopPoll::Exited
        );
        assert_eq!(terminal_engine.resumes, expected);
    }

    #[test]
    fn task4_quantum_drives_the_real_hvpatch_job_across_all_seven_boundaries() {
        use crate::vcpu_loop::executor::{
            ExecutorExit, ExecutorSubmissionContext, HvpatchQuantumControl,
        };
        use crate::vcpu_loop::{HvpatchLoopJob, HvpatchLoopSuspension};
        use carrick_kernel::kernel::Scheduler;

        let boundaries = [
            HvpatchLoopSuspension::InitialAdmission,
            HvpatchLoopSuspension::BlockedContinuation,
            HvpatchLoopSuspension::SchedulerYield,
            HvpatchLoopSuspension::ExecSiblingDrain,
            HvpatchLoopSuspension::VforkParent,
            HvpatchLoopSuspension::Preemption,
            HvpatchLoopSuspension::TerminalSiblingDrain,
        ];
        let expected = [
            ExecutorExit::Quiesced,
            ExecutorExit::Blocked(carrick_kernel::kernel::objects::BlockedReason::HostWait),
            ExecutorExit::Yielded,
            ExecutorExit::Blocked(carrick_kernel::kernel::objects::BlockedReason::ChildState),
            ExecutorExit::Blocked(carrick_kernel::kernel::objects::BlockedReason::ChildState),
            ExecutorExit::Preempted,
            ExecutorExit::Blocked(carrick_kernel::kernel::objects::BlockedReason::ChildState),
        ];
        let completion = LogicalJobCompletion::pending();
        let quantum = HvpatchTaskQuantum::new(
            Box::new(HvpatchLoopJob::<FakeInjectedLoopEngine>::scripted_for_test(
                boundaries,
            )),
            completion.clone(),
        );
        let (kernel, _) = bootstrap(15_473);
        let scheduler = Scheduler::new(kernel);
        let reject_descendant = |_, _| {
            Err(crate::trap::TrapError::Hypervisor(
                "seven-boundary test publishes no descendants".to_owned(),
            ))
        };
        let mut submission = ExecutorSubmissionContext {
            registration: None,
            scheduler: &scheduler,
            publish_test_descendant: &reject_descendant,
            current: None,
            authority: crate::vcpu_loop::executor::ExecutionLeaseAuthoritySlot::default(),
            exec_replacement: None,
        };
        let need_resched = AtomicBool::new(false);
        let mut control = HvpatchQuantumControl::for_test(&need_resched, &mut submission);

        for expected in expected {
            let mut engine = FakeInjectedLoopEngine::default();
            let exit = quantum.poll_quantum_with_engine(&mut engine, &mut control);
            assert_eq!(
                std::mem::discriminant(&exit),
                std::mem::discriminant(&expected)
            );
        }
        let mut engine = FakeInjectedLoopEngine::default();
        assert!(matches!(
            quantum.poll_quantum_with_engine(&mut engine, &mut control),
            ExecutorExit::Exited
        ));
        quantum.after_terminal_settlement();
        assert!(completion.is_finished());
    }

    #[test]
    fn exec_predecessor_binding_settlement_never_completes_successor_logical_job() {
        let (_kernel, context) = bootstrap(15_474);
        let state = crate::vcpu_loop::executor::tests::task_state(&context, 474);
        let predecessor =
            crate::vcpu_loop::executor::tests::hvpatch_test_binding(&context, &state, 474);
        let completion = predecessor.quantum().completion.clone();
        let successor = predecessor.replacement(predecessor.identity());

        predecessor.mark_exec_transferred().unwrap();
        predecessor.after_terminal_settlement();
        assert!(
            !completion.is_finished(),
            "exec predecessor retirement must not complete the shared logical job"
        );
        successor.after_terminal_settlement();
        assert!(completion.is_finished());
    }

    #[test]
    fn hvpatch_binding_rejects_aarch64_cpu_ttbr_drift_with_matching_generations() {
        struct ExitJob;

        impl PersistentQuantumJob for ExitJob {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
            ) -> crate::vcpu_loop::executor::ExecutorExit {
                crate::vcpu_loop::executor::ExecutorExit::Exited
            }
        }

        let (_kernel, context) = bootstrap(15_475);
        let mut state = crate::vcpu_loop::executor::tests::task_state(&context, 475);
        let (_pool, stage1_mm) = crate::hvpatch::Stage1MmPool::new_root_for_tests(0x8000, 2)
            .expect("stage-1 test lease");
        let asid_generation = stage1_mm.asid_generation().generation();
        let expected_ttbr = stage1_mm.binding().ttbr0.raw();
        let GuestCpuState::Aarch64V1(cpu) = &state.cpu else {
            panic!("test state must be AArch64");
        };
        let mut cpu = (**cpu).clone();
        cpu.ttbr0 = expected_ttbr;
        cpu.ttbr1 = expected_ttbr;
        cpu.asid_generation = asid_generation;
        state.cpu = GuestCpuState::from_aarch64_v1(cpu.clone());
        state.asid_generation = asid_generation;

        let binding = HvpatchTaskBinding::new_with_stage1_mm(
            crate::vcpu_loop::executor::TaskLoadIdentity {
                abi: state.cpu.guest_abi(),
                version: state.cpu.version(),
                mm: state.mm,
                asid_generation,
            },
            Arc::new(HvpatchTaskQuantum::new(
                Box::new(ExitJob),
                LogicalJobCompletion::pending(),
            )),
            Box::new(()),
            Arc::clone(&stage1_mm),
        )
        .expect("exact HVPatch binding");
        binding.validate_state(&state).expect("exact TTBR pair");

        cpu.ttbr1 ^= 0x1000;
        state.cpu = GuestCpuState::from_aarch64_v1(cpu);
        let error = binding
            .validate_state(&state)
            .expect_err("matching generations cannot authorize a stale TTBR");
        assert!(error.to_string().contains("CPU TTBR pair"));
    }

    /// The ARM load identity refuses each stale word on its own: a TTBR that
    /// differs only above bit 31, a stale state generation, and a lease whose
    /// ASID generation differs at construction or at exec replacement. Each
    /// refusal leaves the binding loading its exact state (#3631).
    #[test]
    fn hvpatch_binding_refuses_high_bit_ttbr_drift_and_stale_asid_generations() {
        struct ExitJob;
        impl PersistentQuantumJob for ExitJob {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
            ) -> crate::vcpu_loop::executor::ExecutorExit {
                crate::vcpu_loop::executor::ExecutorExit::Exited
            }
        }
        let quantum = || {
            Arc::new(HvpatchTaskQuantum::new(
                Box::new(ExitJob),
                LogicalJobCompletion::pending(),
            ))
        };

        let (_kernel, context) = bootstrap(15_631);
        let mut state = crate::vcpu_loop::executor::tests::task_state(&context, 631);
        let (_pool, stage1_mm) = crate::hvpatch::Stage1MmPool::new_root_for_tests(0x8000, 2)
            .expect("stage-1 test lease");
        let asid_generation = stage1_mm.asid_generation().generation();
        let expected_ttbr = stage1_mm.binding().ttbr0.raw();
        let GuestCpuState::Aarch64V1(cpu) = &state.cpu else {
            panic!("test state must be AArch64");
        };
        let mut exact_cpu = (**cpu).clone();
        exact_cpu.ttbr0 = expected_ttbr;
        exact_cpu.ttbr1 = expected_ttbr;
        exact_cpu.asid_generation = asid_generation;
        state.cpu = GuestCpuState::from_aarch64_v1(exact_cpu.clone());
        state.asid_generation = asid_generation;
        let identity = crate::vcpu_loop::executor::TaskLoadIdentity {
            abi: state.cpu.guest_abi(),
            version: state.cpu.version(),
            mm: state.mm,
            asid_generation,
        };
        let binding = HvpatchTaskBinding::new_with_stage1_mm(
            identity,
            quantum(),
            Box::new(()),
            Arc::clone(&stage1_mm),
        )
        .expect("exact HVPatch binding");
        binding.validate_state(&state).expect("exact TTBR pair");

        // Each drifted TTBR equals the lease's in its low 32 bits.
        const HIGH_BITS: [u64; 3] = [1 << 63, 1 << 40, 1 << 32];
        for high in HIGH_BITS {
            for drift_ttbr1 in [false, true] {
                let mut cpu = exact_cpu.clone();
                if drift_ttbr1 {
                    cpu.ttbr1 = expected_ttbr ^ high;
                } else {
                    cpu.ttbr0 = expected_ttbr ^ high;
                }
                let drifted = carrick_kernel::kernel::objects::MigratableTaskState {
                    cpu: GuestCpuState::from_aarch64_v1(cpu),
                    mm: state.mm,
                    asid_generation,
                };
                let error = binding
                    .validate_state(&drifted)
                    .expect_err("a TTBR that differs only in its high bits is stale");
                assert!(
                    error.to_string().contains("CPU TTBR pair"),
                    "high bit 0x{high:x}, ttbr1={drift_ttbr1}: {error}"
                );
            }
        }

        let stale_state = carrick_kernel::kernel::objects::MigratableTaskState {
            cpu: state.cpu.clone(),
            mm: state.mm,
            asid_generation: asid_generation + 1,
        };
        let error = binding
            .validate_state(&stale_state)
            .expect_err("a state from another ASID generation is stale");
        assert!(error.to_string().contains("stale MM/ASID generation"));

        let foreign_identity = crate::vcpu_loop::executor::TaskLoadIdentity {
            asid_generation: asid_generation + 1,
            ..identity
        };
        let error = HvpatchTaskBinding::new_with_stage1_mm(
            foreign_identity,
            quantum(),
            Box::new(()),
            Arc::clone(&stage1_mm),
        )
        .err()
        .expect("an identity from another ASID generation cannot bind the lease");
        assert!(
            error
                .to_string()
                .contains("mismatched strong ASID generation")
        );
        let error = binding
            .replacement_with_stage1_mm(foreign_identity, Arc::clone(&stage1_mm))
            .err()
            .expect("an exec successor from another ASID generation cannot bind the lease");
        assert!(error.to_string().contains("replacement ASID generation"));

        // No refusal moved the binding: it still loads its exact state.
        assert_eq!(binding.identity().asid_generation, asid_generation);
        assert_eq!(binding.stage1_ttbr0(), Some(expected_ttbr));
        binding
            .validate_state(&state)
            .expect("the exact state still validates");
        binding
            .begin_asid_load()
            .expect("the exact lease still admits its load");
    }

    #[test]
    fn physical_retirement_waits_for_every_final_binding_field() {
        struct ExitJob;
        impl PersistentQuantumJob for ExitJob {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
            ) -> crate::vcpu_loop::executor::ExecutorExit {
                crate::vcpu_loop::executor::ExecutorExit::Exited
            }
        }
        struct BlockingBackendDrop {
            entered: std::sync::mpsc::SyncSender<()>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl Drop for BlockingBackendDrop {
            fn drop(&mut self) {
                self.entered.send(()).expect("report backend drop");
                self.release.recv().expect("release backend drop");
            }
        }

        let (_kernel, context) = bootstrap(15_476);
        let state = crate::vcpu_loop::executor::tests::task_state(&context, 476);
        let completion = LogicalJobCompletion::pending();
        let quantum = Arc::new(HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            completion.clone(),
        ));
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let binding = HvpatchTaskBinding::new(
            crate::vcpu_loop::executor::TaskLoadIdentity {
                abi: state.cpu.guest_abi(),
                version: state.cpu.version(),
                mm: state.mm,
                asid_generation: state.asid_generation,
            },
            Arc::clone(&quantum),
            Box::new(BlockingBackendDrop {
                entered: entered_tx,
                release: release_rx,
            }),
        );
        drop(quantum);
        completion.publish();
        let dropper = std::thread::spawn(move || drop(binding));
        entered_rx.recv().expect("backend drop entered");
        assert!(
            !completion.wait_for_physical_retirement(Duration::from_millis(20)),
            "receipt must remain pending while another binding field is dropping"
        );
        release_tx.send(()).expect("release backend");
        dropper.join().expect("binding dropper");
        assert!(completion.wait_for_physical_retirement(Duration::from_secs(1)));
    }

    #[test]
    fn exec_replacement_keeps_physical_retirement_pending() {
        struct ExitJob;
        impl PersistentQuantumJob for ExitJob {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
            ) -> crate::vcpu_loop::executor::ExecutorExit {
                crate::vcpu_loop::executor::ExecutorExit::Exited
            }
        }

        let (_kernel, context) = bootstrap(15_477);
        let state = crate::vcpu_loop::executor::tests::task_state(&context, 477);
        let identity = crate::vcpu_loop::executor::TaskLoadIdentity {
            abi: state.cpu.guest_abi(),
            version: state.cpu.version(),
            mm: state.mm,
            asid_generation: state.asid_generation,
        };
        let completion = LogicalJobCompletion::pending();
        let quantum = Arc::new(HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            completion.clone(),
        ));
        let predecessor = HvpatchTaskBinding::new(identity, Arc::clone(&quantum), Box::new(()));
        let successor = predecessor.replacement(identity);
        drop(quantum);
        completion.publish();
        drop(predecessor);
        assert!(
            !completion.wait_for_physical_retirement(Duration::from_millis(20)),
            "exec predecessor must not retire the successor's shared quantum"
        );
        drop(successor);
        assert!(completion.wait_for_physical_retirement(Duration::from_secs(1)));
    }

    #[test]
    fn production_hvpatch_thread_clone_never_reaches_host_thread_or_vcpu_materialization() {
        let source = include_str!("../binding.rs");
        let production = source
            .split_once("impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopJob<E>")
            .expect("production HVPatch job")
            .1
            .split_once("impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopPoll")
            .expect("end of production HVPatch job")
            .0;
        let clone_arm = production
            .split_once("DispatchOutcome::CloneThread")
            .expect("production HVPatch CloneThread arm")
            .1
            .split_once("DispatchOutcome::SetMemoryModel")
            .expect("end of production clone arm")
            .0;
        let clone_helper = production
            .split_once("fn spawn_persistent_hvpatch_clone_thread")
            .expect("production task-only clone helper")
            .1
            .split_once("fn leave_executor")
            .expect("end of production task-only clone helper")
            .0;
        let lifecycle = include_str!("../lifecycle.rs");
        let backend_ops = lifecycle
            .split_once("for ProductionHvpatchCloneBackendOps")
            .expect("production clone backend ops")
            .1
            .split_once("enum HvpatchCloneFailpoint")
            .expect("end of production clone backend ops")
            .0;
        assert!(clone_arm.contains("spawn_persistent_hvpatch_clone_thread"));
        for prohibited in [
            "spawn_clone_thread",
            "Builder::new",
            "materialize_sibling",
            "wait_for_vcpu_slot",
            "VcpuThreadHandle::Host",
            "fresh_fork_kicker",
            "child_kicker.register",
            "VcpuLeaseGuard",
            "reserve_thread_clone_eventually",
            "reserve_publication_eventually",
            "wait_for_reservation_change",
            "_eventually",
            "Condvar",
            "yield_now",
            "thread::sleep",
            ".close_for_fork(",
        ] {
            assert!(
                !clone_helper.contains(prohibited),
                "production HVPatch thread clone retained {prohibited}"
            );
        }
        assert!(
            backend_ops.contains("materialize_sibling_without_vcpu"),
            "production HVPatch backend ops omitted task-only materialization"
        );
        assert!(
            production.contains("ProductionHvpatchCloneBackendOps"),
            "production clone callgraph omitted concrete backend ops"
        );
        for required in [
            "ops.prepare",
            "TaskSubmissionShape::ProcessBirth",
            "prepare_submission",
            "take_opened_start_gate",
            "dormant.activate",
        ] {
            assert!(
                clone_helper.contains(required),
                "production HVPatch thread clone omitted {required}"
            );
        }
    }

    #[test]
    fn production_hvpatch_process_fork_never_reaches_host_thread_or_vcpu_materialization() {
        let quiesce = include_str!("../quiesce.rs");
        let lifecycle = include_str!("../lifecycle.rs");
        let production = include_str!("../binding.rs");
        let backend_ops = lifecycle
            .split_once("for ProductionHvpatchProcessBackendOps")
            .expect("production HVPatch process backend ops")
            .1
            .split_once("struct ProductionHvpatchCloneBackendOps")
            .expect("end of production HVPatch process backend ops")
            .0;
        let terminal_finalizer = production
            .split_once("fn finalize_persistent_process_terminal")
            .expect("persistent process terminal finalizer")
            .1
            .split_once("fn begin_persistent_process_terminal")
            .expect("end persistent process terminal finalizer")
            .0;
        let fork = quiesce
            .split_once("fn prepare_in_process_fork")
            .expect("production HVPatch process-fork state machine")
            .1
            .split_once("#[cfg(test)]")
            .expect("end of production HVPatch process-fork state machine")
            .0;
        for prohibited in [
            "Builder::new",
            "materialize_process(",
            "launch_vcpu_until_exit",
            "VcpuLeaseGuard",
            "sync_channel",
            "ready_rx",
            "start_rx",
            "JoinHandle",
            "reserve_thread_clone_eventually",
            "reserve_publication_eventually",
            "wait_for_reservation_change",
            "_eventually",
            "Condvar",
            "yield_now",
            "thread::sleep",
            ".close_for_fork(",
            "try_acquire_topology_lock",
            "subscribe_topology_release",
        ] {
            assert!(
                !fork.contains(prohibited),
                "production HVPatch process fork retained {prohibited}"
            );
        }
        for required in [
            "ops.prepare",
            "prepare_hvpatch_logical_job",
            "TaskSubmissionShape::Descendant",
            "TaskSubmissionShape::PeerRoot",
            "take_opened_start_gate",
            "let dormant",
            ".activate(",
            "PreparedInProcessFork::SuspendVfork",
            "if is_external_exec || request.clone_parent",
            "PreparedInProcessFork::Retry",
            "subscribe_lease_drain",
            "parent_mutation.begin_transaction()",
            "fork_barrier_participants",
        ] {
            assert!(
                fork.contains(required),
                "production HVPatch process fork omitted {required}"
            );
        }
        assert!(
            backend_ops.contains("materialize_process_without_vcpu"),
            "production HVPatch process ops omitted task-only materialization"
        );
        let first_child_load = production
            .split_once("HvpatchProductionPhase::BootstrapProcessChild(bootstrap) =>")
            .expect("production child bootstrap phase")
            .1
            .split_once("HvpatchProductionPhase::BootstrapThreadChild =>")
            .expect("end production process-child bootstrap")
            .0;
        assert!(first_child_load.contains("bootstrap_hvpatch_process_child("));
        let child_bootstrap = lifecycle
            .split_once("fn bootstrap_hvpatch_process_child<")
            .expect("first-load process bootstrap implementation")
            .1
            .split_once("pub(crate) fn bootstrap_hvpatch_process_child_identity(")
            .expect("end first-load process bootstrap")
            .0;
        for required in [
            "refresh_fork_process_state()",
            "bootstrap_hvpatch_process_child_identity(engine, &kernel.dispatcher, context, shares_mm)?",
            "stamp_ns_visible_guest_tid(engine, context)",
        ] {
            assert!(
                child_bootstrap.contains(required),
                "child bootstrap omitted {required}"
            );
        }
        let child_identity = lifecycle
            .split_once("fn bootstrap_hvpatch_process_child_identity_with(")
            .expect("child identity implementation")
            .1
            .split_once("pub(crate) fn bootstrap_hvpatch_process_child_tid(")
            .expect("end child identity implementation")
            .0;
        assert!(child_identity.contains("close_identity_gate(memory, base)"));
        assert!(child_identity.contains("stamp_identity_values("));
        for required in [
            "begin_persistent_process_terminal",
            "finalize_persistent_process_terminal",
            "graph_exit",
            "retire_notifying",
            "publication.publish()",
            "notify_hvpatch_parent_exit",
            "unregister_hvpatch_runtime_endpoint",
            "publish_process_terminal(terminal_publication)",
            "ExecutorExit::Quiesced",
            "notify_quiesced_progress",
            "stamp_ns_visible_guest_tid",
            "try_claim_persistent_process_exit",
            "clone_admission.subscribe_change",
            "withdraw_persistent_terminal_owner_runtime",
            "TerminalClaimRetry",
            "TerminalRetireRetry",
            "trap_watchdog_decision",
        ] {
            assert!(
                production.contains(required) || lifecycle.contains(required),
                "persistent fork failure/quiesce contract omitted {required}"
            );
        }
        let poll = production
            .split_once("fn poll_with_engine")
            .expect("persistent production poll")
            .1
            .split_once("impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopPoll")
            .expect("end persistent production poll")
            .0;
        let vfork_resume = poll
            .split_once("HvpatchProductionPhase::ResumeBlocked {")
            .expect("production blocked resume phase")
            .1
            .split_once("HvpatchProductionPhase::ExecSiblingDrain")
            .expect("end production blocked resume phase")
            .0;
        assert!(vfork_resume.contains("executor::carrier::forward::settle_vfork_release("));
        let shared_vfork = include_str!("../executor/carrier/forward.rs")
            .split_once("fn settle_vfork_release<")
            .expect("shared vfork release implementation")
            .1
            .split_once("pub(crate) struct SeatForwardHost")
            .expect("end shared vfork release implementation")
            .0;
        let restore = shared_vfork
            .find("stamp_identity_page(memory, dispatcher, parent)")
            .expect("vfork release must restore the parent identity");
        let child_pid = shared_vfork
            .find("DispatchOutcome::returned_i32(child_pid)")
            .expect("vfork release must return the child PID");
        assert!(
            restore < child_pid,
            "restore the parent identity before returning the PID"
        );
        let terminal_stop = poll
            .find("thread_should_finish_for_exec_replacement")
            .expect("run-top exact terminal stop");
        let quiesce = poll
            .find("suspend_for_process_quiesce")
            .expect("run-top quiesce check");
        let preempt = poll.find("control.need_resched").expect("preemption check");
        let guest = poll.find("engine.next_syscall").expect("guest entry");
        assert!(terminal_stop < quiesce && quiesce < preempt && preempt < guest);
        assert!(poll.contains("VcpuLoopOutcome::TrapLimit"));
        let exec_source = include_str!("../exec.rs");
        assert!(exec_source.contains("pending_exec_replacement.replace"));
        assert!(exec_source.contains("carrick_fatal"));
        let exec_resume = production
            .split_once("fn finish_exec_suffix(")
            .expect("post-exec suffix boundary")
            .1
            .split_once("fn service_outcome(")
            .expect("post-exec worker boundary")
            .0;
        assert!(exec_resume.contains("self.publish_exec_replacement(control)"));
        assert!(exec_resume.contains("ExecutorExit::Preempted"));
        assert!(exec_resume.contains("HvpatchLoopSuspension::Preemption"));
        assert!(!terminal_finalizer.contains("retire_task_address_space"));
        assert!(terminal_finalizer.contains("begin_address_space_retirement"));
        assert!(!terminal_finalizer.contains("retire_in_process_address_space"));
        let thread_exit = production
            .split_once("DispatchOutcome::ThreadExit { code } =>")
            .expect("persistent thread-exit branch")
            .1
            .split_once("DispatchOutcome::Exit { code } =>")
            .expect("end persistent thread-exit branch")
            .0;
        assert!(
            !thread_exit.contains("live_count()"),
            "persistent thread exit must route from the atomic withdrawal result"
        );
        assert!(
            thread_exit.contains("drive_thread_exit"),
            "the ThreadExit arm must route through the terminal memory driver"
        );
        let thread_exit_driver = production
            .split_once("fn drive_thread_exit(")
            .unwrap()
            .1
            .split_once("fn take_retained_memory_action(")
            .unwrap()
            .0;
        assert!(thread_exit_driver.contains("settle_persistent_thread_exit"));
        let settle_seam = production
            .split_once("fn settle_persistent_thread_exit")
            .expect("thread-exit settle seam")
            .1
            .split_once("fn park_thread_exit_retry")
            .expect("end thread-exit settle seam")
            .0;
        assert!(settle_seam.contains("VcpuLoopOutcome::ThreadDone"));
        assert!(settle_seam.contains("VcpuLoopOutcome::ProcessExit"));
        assert!(settle_seam.contains("begin_persistent_process_terminal"));
        assert!(
            !terminal_finalizer
                .contains("let topology = crate::fork_quiesce::acquire_topology_lock")
        );
        for prohibited in [
            "materialize_process(",
            "launch_vcpu_until_exit",
            "Builder::new",
            "JoinHandle",
        ] {
            assert!(
                !backend_ops.contains(prohibited),
                "production HVPatch process backend retained {prohibited}"
            );
        }
    }

    #[test]
    fn persistent_process_drain_is_engine_free_and_ready_only_after_all_siblings() {
        fn assert_send<T: Send>() {}
        assert_send::<ProcessDrain>();

        let (kernel, context) = bootstrap(15_472);
        let scheduler = Arc::new(Scheduler::new(kernel));
        let current = LogicalJobCompletion::pending();
        let first = LogicalJobCompletion::pending();
        let second = LogicalJobCompletion::pending();
        let drain = ProcessDrain::for_scheduler(
            context.thread().key(),
            &scheduler,
            current.id(),
            vec![current.clone(), first.clone(), second.clone()],
        );
        assert!(!drain.is_ready());
        current.publish();
        assert!(!drain.is_ready(), "self completion must be excluded");
        first.publish();
        assert!(!drain.is_ready());
        second.publish();
        assert!(drain.is_ready());
    }

    #[test]
    fn exec_replacement_preserves_selected_aarch64_binding_ops() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ExitJob;
        impl PersistentQuantumJob for ExitJob {
            fn poll_quantum_with_engine(
                &mut self,
                _engine: &mut dyn std::any::Any,
                _control: &mut crate::vcpu_loop::executor::HvpatchQuantumControl<'_, '_>,
            ) -> crate::vcpu_loop::executor::ExecutorExit {
                crate::vcpu_loop::executor::ExecutorExit::Exited
            }
        }

        struct RecordedOps {
            residency: Arc<crate::vcpu_loop::executor::HvpatchResidencyHandle>,
            residency_calls: AtomicUsize,
            retire_address_space_calls: AtomicUsize,
            retire_exec_predecessor_calls: AtomicUsize,
            retire_shared_mm_edge_calls: AtomicUsize,
            cancel_dormant_calls: AtomicUsize,
        }

        fn project_recorded(
            backend: &(dyn std::any::Any + Send),
        ) -> Option<&Arc<crate::vcpu_loop::executor::HvpatchResidencyHandle>> {
            let recorded = backend.downcast_ref::<Arc<RecordedOps>>()?;
            recorded.residency_calls.fetch_add(1, Ordering::Relaxed);
            Some(&recorded.residency)
        }

        fn retire_address_space_recorded(
            binding: &HvpatchTaskBinding,
            _root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
        ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError>
        {
            binding.inspect_backend::<Arc<RecordedOps>, _>(|recorded| {
                recorded
                    .retire_address_space_calls
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            })?;
            Ok(None)
        }

        fn retire_exec_predecessor_recorded(
            binding: &HvpatchTaskBinding,
            _root_ticket: Option<crate::hvpatch::Stage1RootRetirementTicket>,
        ) -> Result<Option<crate::hvpatch::Stage1RootRetirementReceipt>, crate::trap::TrapError>
        {
            binding.inspect_backend::<Arc<RecordedOps>, _>(|recorded| {
                recorded
                    .retire_exec_predecessor_calls
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            })?;
            Ok(None)
        }

        fn retire_shared_mm_edge_recorded(
            binding: &HvpatchTaskBinding,
        ) -> Result<(), crate::trap::TrapError> {
            binding.inspect_backend::<Arc<RecordedOps>, _>(|recorded| {
                recorded
                    .retire_shared_mm_edge_calls
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        }

        fn cancel_dormant_recorded(
            binding: &HvpatchTaskBinding,
        ) -> Result<(), crate::trap::TrapError> {
            binding.inspect_backend::<Arc<RecordedOps>, _>(|recorded| {
                recorded
                    .cancel_dormant_calls
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        }

        let (_kernel, context) = bootstrap(15_478);
        let state = crate::vcpu_loop::executor::tests::task_state(&context, 478);
        let (_initial_pool, initial_mm) =
            crate::hvpatch::Stage1MmPool::new_root_for_tests(0x8000, 2)
                .expect("initial stage-1 test lease");
        let (_replacement_pool, replacement_mm) =
            crate::hvpatch::Stage1MmPool::new_root_for_tests(0x18000, 2)
                .expect("replacement stage-1 test lease");
        let initial_identity = crate::vcpu_loop::executor::TaskLoadIdentity {
            abi: state.cpu.guest_abi(),
            version: state.cpu.version(),
            mm: state.mm,
            asid_generation: initial_mm.asid_generation().generation(),
        };
        let replacement_identity = crate::vcpu_loop::executor::TaskLoadIdentity {
            abi: state.cpu.guest_abi(),
            version: state.cpu.version(),
            mm: state.mm,
            asid_generation: replacement_mm.asid_generation().generation(),
        };
        let quantum = Arc::new(HvpatchTaskQuantum::new(
            Box::new(ExitJob),
            LogicalJobCompletion::pending(),
        ));
        let selected_ops = Aarch64BindingOps {
            residency: project_recorded,
            retire_address_space: retire_address_space_recorded,
            retire_exec_predecessor: retire_exec_predecessor_recorded,
            retire_shared_mm_edge: retire_shared_mm_edge_recorded,
            cancel_dormant: cancel_dormant_recorded,
        };
        let mut predecessor = HvpatchTaskBinding::new_with_stage1_mm(
            initial_identity,
            Arc::clone(&quantum),
            Box::new(()),
            initial_mm,
        )
        .expect("initial HVPatch binding");
        predecessor.aarch64_backend = Some(selected_ops);

        let assert_ops_preserved = |successor: &HvpatchTaskBinding| {
            let recorded = Arc::new(RecordedOps {
                residency: Arc::new(crate::vcpu_loop::executor::HvpatchResidencyHandle::new(
                    None,
                )),
                residency_calls: AtomicUsize::new(0),
                retire_address_space_calls: AtomicUsize::new(0),
                retire_exec_predecessor_calls: AtomicUsize::new(0),
                retire_shared_mm_edge_calls: AtomicUsize::new(0),
                cancel_dormant_calls: AtomicUsize::new(0),
            });
            successor
                .put_backend(Arc::clone(&recorded))
                .expect("install successor backend");
            assert_eq!(
                successor
                    .inspect_aarch64_residency(|_| ())
                    .expect("inspect residency"),
                Some(()),
                "replacement must preserve selected residency projection"
            );
            successor
                .cancel_dormant_backend()
                .expect("cancel dormant backend");
            successor
                .retire_detached_exec_predecessor(None)
                .expect("retire exec predecessor");
            successor
                .retire_detached_shared_mm_edge()
                .expect("retire shared mm edge");
            successor
                .retire_detached_address_space(None)
                .expect("retire address space");
            assert_eq!(recorded.residency_calls.load(Ordering::Relaxed), 1);
            assert_eq!(recorded.cancel_dormant_calls.load(Ordering::Relaxed), 1);
            assert_eq!(
                recorded
                    .retire_exec_predecessor_calls
                    .load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                recorded.retire_shared_mm_edge_calls.load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                recorded.retire_address_space_calls.load(Ordering::Relaxed),
                1
            );
        };

        let stage1_successor = predecessor
            .replacement_with_stage1_mm(replacement_identity, Arc::clone(&replacement_mm))
            .expect("stage-1 exec replacement");
        assert_ops_preserved(&stage1_successor);

        let test_successor = predecessor.replacement(replacement_identity);
        assert_ops_preserved(&test_successor);

        predecessor.aarch64_backend = None;
        let none_stage1_successor = predecessor
            .replacement_with_stage1_mm(replacement_identity, replacement_mm)
            .expect("stage-1 exec replacement without aarch64 ops");
        none_stage1_successor
            .put_backend(())
            .expect("install unit backend");
        assert_eq!(
            none_stage1_successor
                .inspect_aarch64_residency(|_| ())
                .expect("inspect residency with no ops"),
            None
        );
        assert!(
            none_stage1_successor
                .retire_detached_shared_mm_edge()
                .is_err()
        );

        let none_test_successor = predecessor.replacement(replacement_identity);
        none_test_successor
            .put_backend(())
            .expect("install unit backend");
        assert_eq!(
            none_test_successor
                .inspect_aarch64_residency(|_| ())
                .expect("inspect residency with no ops"),
            None
        );
        assert!(
            none_test_successor
                .retire_detached_shared_mm_edge()
                .is_err()
        );
    }
}
