//! The runtime's side of the in-guest scheduler zone (EL1 plan 1b).
//!
//! Guest EL1 hands a vCPU from one thread of a process to another through a
//! private futex without a host exit (`carrick-el1` `sched.rs`), on queues the
//! host shares (`carrick_sched_core`, host venue `carrick_kernel::el1_zone`).
//! The executor that holds a vCPU slot is the only host party that touches
//! what EL1 did on that slot, and it does so only while the vCPU is stopped:
//!
//! - [`ProductionHvpatchLoopJob::reconcile_zone_exit`], at every exit before
//!   the exit is used: threads EL1 woke onto the slot and the thread EL1
//!   switched in go back to the host (their zone waits become ready), and if
//!   the thread this executor loaded is parked in the zone, it settles into a
//!   zone wait. The exit itself then belonged to another thread: it is
//!   abandoned (a forwarded syscall is rewound to its `svc`).
//! - [`ProductionHvpatchLoopJob::zone_park`]: a wait EL1 forwarded (or one it
//!   never serves: timed, `futex_waitv`) parks in the same queues, with the
//!   context in a record, so an in-guest waker can run it.
//! - [`ProductionHvpatchLoopJob::resume_zone`]: a zone-parked thread loaded
//!   from its record applies how its wait ended ([`Handback`]).

use super::binding::{HvpatchProductionPhase, OwnedSyscallResume, ProductionHvpatchLoopJob};
use super::exec::ProductionHvpatchPollError;
use super::outcome::HvpatchLoopSuspension;
use super::*;
use carrick_el1_abi::{
    Aarch64ParkedContext, CurrentHandback, Handback, RecordRef, SlotId, ThreadCtx, ThreadIdentity,
    ZoneTables,
};
use carrick_hal::threaded::GuestCpuState;
use carrick_kernel::dispatch::carrier_loop::{ZoneExitSettlement, ZoneStopCause, check_exit_space};
use carrick_kernel::el1_zone::HostLockWait;

fn load_zone_futex_word(
    memory: &impl carrick_guest_mem::CurrentMmMemory,
    address: u64,
) -> Result<(u32, Option<carrick_guest_mem::UserWordFrame>), carrick_guest_mem::MemoryError> {
    memory.atomic_load_user_u32_with_frame(address)
}

pub(super) enum OwnerMemoryAction {
    Syscall {
        frame: carrick_hal::RawSyscall,
        resume: OwnedSyscallResume,
    },
    Retained,
    Fault,
}

enum ZoneWaitPolicy {
    Ordinary(Option<std::time::Duration>),
    KillableOwnerMemory,
}

impl ZoneWaitPolicy {
    fn for_owner_resume(resume: &OwnedSyscallResume) -> Self {
        match resume {
            OwnedSyscallResume::Output(_)
            | OwnedSyscallResume::CopyoutRedispatch
            | OwnedSyscallResume::Ipc(_)
            | OwnedSyscallResume::IpcLock(_)
            | OwnedSyscallResume::Io(_)
            | OwnedSyscallResume::Sleep(_) => Self::KillableOwnerMemory,
        }
    }
}

#[cfg(test)]
mod owner_copyout_policy_tests {
    use super::{OwnedSyscallResume, ZoneWaitPolicy};

    /// #1845: a create retained across a held IPC lock is never interrupted
    /// by a caught signal or stop (`pipe2(2)` has no EINTR); only terminal
    /// cancellation ends it.
    #[test]
    fn ipc_lock_wait_is_killable_only_not_ordinary_signal_interruptible() {
        // A real create retained across another party's held lane lock.
        let pending = super::super::ipc_lock_park_tests::contended_pipe2();
        assert!(matches!(
            ZoneWaitPolicy::for_owner_resume(&OwnedSyscallResume::IpcLock(pending)),
            ZoneWaitPolicy::KillableOwnerMemory
        ));
    }

    #[test]
    fn copyout_redispatch_is_killable_only_not_ordinary_signal_interruptible() {
        assert!(matches!(
            ZoneWaitPolicy::for_owner_resume(&OwnedSyscallResume::CopyoutRedispatch),
            ZoneWaitPolicy::KillableOwnerMemory
        ));
    }
}

#[cfg(test)]
mod futex_word_tests {
    use super::load_zone_futex_word;
    use carrick_guest_mem::{GuestMemory, MemoryError};

    struct OwnerWord;

    impl carrick_guest_mem::CurrentMmMemory for OwnerWord {}

    impl GuestMemory for OwnerWord {
        fn read_bytes(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }

        fn write_bytes(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }

        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }

        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }

        fn atomic_load_user_u32(&self, _: u64) -> Result<u32, MemoryError> {
            Ok(7)
        }
    }

    #[test]
    fn zone_futex_recheck_uses_owner_aware_atomic_word_load() {
        assert_eq!(load_zone_futex_word(&OwnerWord, 0x4000).unwrap(), (7, None));
    }
}

thread_local! {
    /// The zone thread this executor thread took off its vCPU at the last
    /// exit (EL1 plan 1d): it claims that thread itself next, rather than
    /// publish it to a run queue for any executor.
    static PENDING_ADOPTION: std::cell::Cell<Option<RecordRef>> =
        const { std::cell::Cell::new(None) };
}

/// The zone thread this executor thread owes a claim, if any.
pub(crate) fn take_pending_adoption() -> Option<RecordRef> {
    PENDING_ADOPTION.with(std::cell::Cell::take)
}

pub(crate) fn owe_adoption(record: RecordRef) {
    if let Some(previous) = PENDING_ADOPTION.with(|cell| cell.replace(Some(record))) {
        // One exit takes at most one thread off the vCPU, and the executor
        // claims it before its next run: a second is a protocol violation.
        carrick_fatal::carrick_fatal!(
            "vcpu_loop::el1_zone",
            "executor owed two zone adoptions: {previous:?} then {record:?}"
        );
    }
}

/// How the vCPU left the guest, for capturing a thread's EL0 state.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum ZoneExit {
    /// A syscall forwarded through the mailbox. `completed`: the syscall is
    /// done (served in-guest with pending host work, or a host park), so the
    /// thread resumes after the `svc`; otherwise it is rewound to re-issue it.
    Syscall { completed: bool },
    /// Stopped at a non-fault EL0 boundary (a kick, preemption, or host-work
    /// bounce): resume at the interrupted EL0 instruction.
    El0,
    /// Stopped at a synchronous EL0 fault (`TrapError::EL0Fault`): a
    /// host-owned thread hands back with its trapping EL0 PC so its host
    /// executor delivers the fault signal, whereas a ring-owned member has no
    /// host executor and must fail closed instead of requeuing at the faulting
    /// instruction (#4118 / #4142).
    El0Fault,
}

/// The EL0 context a thread resumes with, from a live-vCPU capture, saved
/// with where its PC sits (#2900): only a completed syscall resumes after its
/// `SVC`; a call rewound to re-issue it and an EL0 stop are at their resume
/// point. Unbound: [`parked_context`] binds it to the thread's root.
pub(super) fn zone_ctx_from_state(
    state: &GuestCpuState,
    exit: ZoneExit,
) -> Result<Aarch64ParkedContext, RuntimeError> {
    let GuestCpuState::Aarch64V1(s) = state else {
        return Err(RuntimeError::Configuration(
            "EL1 zone capture on a non-AArch64 task".to_owned(),
        ));
    };
    let mut ctx = ThreadCtx::ZERO;
    ctx.x = s.gprs;
    ctx.sp_el0 = s.sp_el0;
    ctx.tpidr_el0 = s.tpidr_el0;
    ctx.tpidrro_el0 = s.tpidrro_el0;
    ctx.contextidr_el1 = s.contextidr_el1;
    ctx.v = s.vregs;
    ctx.fpsr = u64::from(s.fpsr);
    ctx.fpcr = u64::from(s.fpcr);
    apply_zone_exit(
        &mut ctx,
        s.syscall_continuation.as_ref(),
        (s.trap_pc, s.trap_pstate),
        (s.elr_el1, s.spsr_el1),
        exit,
    )?;
    Ok(Aarch64ParkedContext::trapped(
        ctx,
        match exit {
            ZoneExit::Syscall { completed: true } => {
                carrick_sched_core::SavedSyscallPc::AfterSyscall
            }
            ZoneExit::Syscall { completed: false } | ZoneExit::El0 | ZoneExit::El0Fault => {
                carrick_sched_core::SavedSyscallPc::AtSyscall
            }
        },
    ))
}

/// Bind a saved zone context to the thread's root, keeping its position.
fn parked_context(
    saved: &Aarch64ParkedContext,
    state: &GuestCpuState,
    identity: ThreadIdentity,
) -> Result<Aarch64ParkedContext, RuntimeError> {
    let GuestCpuState::Aarch64V1(cpu) = state else {
        return Err(RuntimeError::Configuration(
            "zone parked a non-AArch64 task".to_owned(),
        ));
    };
    Ok(Aarch64ParkedContext::admitted(
        carrick_sched_core::Aarch64EntryContext::saved(saved),
        cpu.ttbr0,
        identity.mm,
        cpu.asid_generation,
    ))
}

/// `state` with argument 0 restored to `x0`, so re-issuing its syscall runs
/// the ORIGINAL call (EL1 overwrote x0 with the result it served).
pub(super) fn with_original_arg0(state: GuestCpuState, x0: u64) -> GuestCpuState {
    let GuestCpuState::Aarch64V1(cpu) = &state else {
        return state;
    };
    let mut cpu = (**cpu).clone();
    cpu.gprs[0] = x0;
    GuestCpuState::from_aarch64_v1(cpu)
}

/// How a thread taken off its vCPU resumes after EL1 served its syscall:
/// `(state, completed)`. A call whose host commit is owed re-issues with its
/// original arguments; any other served call is complete; an unserved call
/// re-issues as it is.
pub(super) fn settle_served_state(
    state: GuestCpuState,
    boundary: Option<carrick_el1_abi::ServedBoundary>,
) -> (GuestCpuState, bool) {
    match boundary {
        None => (state, false),
        Some(carrick_el1_abi::ServedBoundary::Completed) => (state, true),
        // EL1 already rewound ELR onto `svc #0` with `x0` restored, so
        // `continuation.resume_pc` is the syscall instruction itself: keep it
        // (`completed = true`) instead of subtracting 4 a second time.
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0 }) => {
            (with_original_arg0(state, x0), true)
        }
        Some(
            carrick_el1_abi::ServedBoundary::ReplayOriginal { x0 }
            | carrick_el1_abi::ServedBoundary::ForwardOriginal { x0 },
        ) => (with_original_arg0(state, x0), false),
    }
}

/// The resume point of a thread taken off a vCPU at `exit`: after (or at,
/// to re-issue it) a forwarded syscall, from the mailbox continuation; at
/// the EL0 instruction the vCPU stopped at (`trap`), or the EL0 state the
/// EL1 vector trapped from (`vector`).
fn apply_zone_exit(
    ctx: &mut ThreadCtx,
    continuation: Option<&carrick_hal::threaded::Aarch64SyscallContinuationV1>,
    trap: (u64, u64),
    vector: (u64, u64),
    exit: ZoneExit,
) -> Result<(), RuntimeError> {
    match exit {
        ZoneExit::Syscall { completed } => {
            // The mailbox capture used x16/x17 as scratch after saving them,
            // and holds the EL0 return state.
            let continuation = continuation.ok_or_else(|| {
                crate::probes::el1_zone_capture_missing(trap.0, trap.1);
                RuntimeError::Configuration(
                    "EL1 zone capture at a syscall exit without its mailbox request".to_owned(),
                )
            })?;
            ctx.x[16] = continuation.resume_x16;
            ctx.x[17] = continuation.resume_x17;
            ctx.x[29] = continuation.fp;
            ctx.x[30] = continuation.lr;
            ctx.sp_el0 = continuation.sp;
            ctx.pstate = continuation.spsr;
            ctx.pc = if completed {
                continuation.resume_pc
            } else {
                continuation.resume_pc.wrapping_sub(4)
            };
        }
        ZoneExit::El0 | ZoneExit::El0Fault => {
            // EL0t: the vCPU stopped in guest code. Otherwise it is in the EL1
            // vector, whose ELR/SPSR hold the EL0 state it trapped from.
            if trap.1 & 0xf == 0 {
                (ctx.pc, ctx.pstate) = trap;
            } else {
                (ctx.pc, ctx.pstate) = vector;
            }
        }
    }
    Ok(())
}

pub(super) fn owner_wait_interruption(
    completion: &carrick_kernel::kernel::continuation::ContinuationCompletion,
) -> Option<IpcCompletion> {
    // A producer notification is not a guest result. A signal interruption
    // must, however, complete the original syscall before entering a handler.
    // service_outcome preserves any committed read prefix and derives restart
    // from the original syscall, not this internal zone wait's Never policy.
    match completion {
        carrick_kernel::kernel::continuation::ContinuationCompletion::Errno(errno)
            if *errno == carrick_abi::LINUX_EINTR =>
        {
            Some(IpcCompletion::Errno(*errno))
        }
        _ => None,
    }
}

/// Derive killable owner-wait cancellation from a resumed continuation result
/// and the thread's current fatal/process-exit obligation. Shared by HVF
/// (`resume_owner_zone`) and Soft A64 (`resume_blocked` owner-zone resume).
pub(super) fn owner_wait_cancellation_from_result(
    result: &carrick_kernel::kernel::continuation::ContinuationResult,
    context: &carrick_kernel::kernel::KernelContext,
) -> Option<carrick_kernel::kernel::continuation::OwnerWaitCancellation> {
    use carrick_kernel::kernel::continuation::{ContinuationCompletion, OwnerWaitCancellation};
    let from_result = match result.completion {
        ContinuationCompletion::OwnerCancelled(cancellation) => Some(cancellation),
        _ if result
            .reserved_signal()
            .is_some_and(|signal| signal.signum() == carrick_abi::LINUX_SIGKILL) =>
        {
            Some(OwnerWaitCancellation::Carrier)
        }
        _ => None,
    };
    from_result.or_else(|| carrick_kernel::kernel::continuation::owner_wait_cancellation(context))
}

/// Reconcile EL1 deferred returns under the executor's MM participation and
/// supply owner memory on `engine`. Returns `Ok(None)` when supplied, or
/// `Ok(Some(OwnerSupplyWait))` when contention requires parking ("not now").
/// Shared by HVF (`ProductionHvpatchLoopJob::supply_owner_memory`) and Soft A64
/// (`drive_ipc_route`).
pub(super) fn supply_owner_memory_for_executor<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
    engine: &mut E,
    request: carrick_guest_mem::MemorySupplyRequest,
) -> Result<Option<super::binding::OwnerSupplyWait>, RuntimeError> {
    let (grant_va, grant_len) = match request {
        carrick_guest_mem::MemorySupplyRequest::Grant(window)
        | carrick_guest_mem::MemorySupplyRequest::Cow(window) => {
            (window.range.start(), window.range.len())
        }
        carrick_guest_mem::MemorySupplyRequest::Metadata { .. } => (0, 0),
    };
    let reconciled = {
        let mutation =
            carrick_kernel::dispatch::mm_mutation::from_executor(executor).map_err(|error| {
                RuntimeError::Configuration(format!(
                    "owner supply could not exclude an EL1 edit: {error:?}"
                ))
            })?;
        let permit = mutation.host_alias_permit();
        if context.shared().mm().id() != permit.mm() {
            return Err(RuntimeError::Configuration(
                "owner supply MM differs from saved syscall".to_owned(),
            ));
        }
        dispatcher
            .with_kernel_resources(context, || {
                dispatcher.reconcile_el1_deferred_returns(&permit, engine)
            })
            .map_err(|error| {
                RuntimeError::Configuration(format!(
                    "owner supply could not settle EL1 predecessor: {error:?}"
                ))
            })?
    };
    carrick_observability::probes::hvpatch_el1_owner_grant_supply(
        grant_va,
        grant_len,
        6,
        reconciled as u64,
    );
    // The grant service takes its own EL1 editor after the host
    // predecessor settlement releases its mutation exclusion.
    let supplied = match engine.supply_memory(request) {
        Err(carrick_guest_mem::MemoryError::OwnerWait(wait)) => {
            return Ok(Some(super::binding::OwnerSupplyWait::Owner(wait)));
        }
        Err(carrick_guest_mem::MemoryError::Physical(wait)) => {
            return Ok(Some(super::binding::OwnerSupplyWait::Physical(wait)));
        }
        result => result.map_err(|error| {
            RuntimeError::Configuration(format!("owner supply failed: {error}"))
        })?,
    };
    carrick_observability::probes::hvpatch_el1_owner_grant_supply(
        grant_va,
        grant_len,
        7,
        u64::from(supplied),
    );
    if !supplied {
        return Err(RuntimeError::Configuration(
            "owner supply declined an exact grant after predecessor reconciliation".to_owned(),
        ));
    }
    Ok(None)
}

/// How enrolling a killable host owner-memory zone wait ended.
pub(super) enum OwnerZoneParkAttempt {
    Parked {
        state: Option<GuestCpuState>,
        record: RecordRef,
        seq: u32,
    },
    /// The producer released before enrollment (`Changed`) or retired (`Stale`).
    Ready { stale: bool },
}

/// Authenticate `wait` against the carrier's `MmPortalSlots`, allocate a zone
/// record carrying `OperationToken::metadata_request(serial)`, and enroll it
/// with `park_host`. Shared by HVF (`park_owner_memory_action`) and Soft A64
/// (`drive_ipc_route`).
pub(super) fn enroll_owner_memory_zone_record<E: ThreadedEngine>(
    context: &carrick_kernel::kernel::KernelContext,
    zone_mm: Option<u64>,
    submission_generation: u64,
    engine: &mut E,
    snapshot_exit: Option<ZoneExit>,
    wait: carrick_el1_abi::PortalOwnerWait,
    fault_stale_cancel: bool,
) -> Result<OwnerZoneParkAttempt, RuntimeError> {
    use carrick_sched_core::object_wait::{ObjectWaitError, OperationToken};
    let Some((zone, mm)) = zone_for(zone_mm) else {
        return Err(RuntimeError::Configuration(
            "owner memory wait has no exact carrier zone".to_owned(),
        ));
    };
    let region = carrick_el1_abi::get_el1_region_host_ptr();
    if region == 0 {
        return Err(RuntimeError::Configuration(
            "owner memory wait has no carrier portal".to_owned(),
        ));
    }
    // SAFETY: the live engine retains this carrier's complete ABI region;
    // authenticate_wait independently checks its relation to `zone`.
    let slots = unsafe {
        &*((region + carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
            as *const carrick_el1_abi::MmPortalSlots)
    };
    let snapshot = match snapshot_exit {
        Some(exit) => {
            let state = engine.snapshot_guest_state_for_publication()?;
            let ctx = zone_ctx_from_state(&state, exit)?;
            Some((state, ctx))
        }
        None => None,
    };
    let linux_tid = context.thread().key().tid;
    let identity = ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(linux_tid.raw()).raw(),
        serial: context.thread().key().serial.raw(),
        mm,
        file_table: context.resources().files().id().raw(),
        generation: submission_generation,
        affinity_source: context.thread().control_slot().affinity_source(),
        affinity: context.thread().affinity().words()[0],
        lifecycle_page: 0,
        control_slot: 0,
    };
    let enrollment = match slots.authenticate_wait(zone, wait) {
        Ok(enrollment) => enrollment,
        Err(ObjectWaitError::Stale) if fault_stale_cancel => {
            return Ok(OwnerZoneParkAttempt::Ready { stale: true });
        }
        Err(error) => {
            return Err(RuntimeError::Configuration(format!(
                "owner wait receipt rejected: {error:?}"
            )));
        }
    };
    let token = OperationToken::metadata_request(context.thread().key().serial.raw())
        .ok_or_else(|| RuntimeError::Configuration("owner wait serial is zero".to_owned()))?;
    let record = zone.alloc_record(identity).map_err(|error| {
        RuntimeError::Configuration(format!("owner wait record unavailable: {error:?}"))
    })?;
    // SAFETY: this freshly allocated record has not been published.
    if let Some((state, ctx)) = &snapshot {
        unsafe { *zone.record(record).ctx_mut() = parked_context(ctx, state, identity)? };
    }
    let seq = zone.next_seq(record);
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        Aarch64ParkedContext,
    >| {
        carrick_sched_core::LockWait::complete_object_wake(&HostLockWait, zone, effects)
    };
    match enrollment.park_host(record, token, &complete) {
        Ok(()) => {
            zone.counters
                .host_parks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(OwnerZoneParkAttempt::Parked {
                state: snapshot.map(|(state, _)| state),
                record: zone.record_ref(record),
                seq,
            })
        }
        Err((error @ (ObjectWaitError::Changed | ObjectWaitError::Stale), _token)) => {
            zone.free_record(record);
            Ok(OwnerZoneParkAttempt::Ready {
                stale: matches!(error, ObjectWaitError::Stale),
            })
        }
        Err((error, _token)) => {
            zone.free_record(record);
            Err(RuntimeError::Configuration(format!(
                "owner wait enrollment refused: {error:?}"
            )))
        }
    }
}

/// Authenticate `pending` against this carrier's zone, allocate a zone record
/// carrying `OperationToken::metadata_request(serial)`, and enroll it on the
/// held IPC lock's release handoff. Shared by HVF (`ipc_lock_park`) and Soft
/// A64 (`SoftA64ExitService`).
pub(super) fn enroll_ipc_lock_zone_record<E: ThreadedEngine>(
    context: &carrick_kernel::kernel::KernelContext,
    zone_mm: Option<u64>,
    submission_generation: u64,
    engine: &mut E,
    snapshot_exit: Option<ZoneExit>,
    pending: &carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation,
) -> Result<(Option<GuestCpuState>, RecordRef, u32), RuntimeError> {
    use carrick_sched_core::object_wait::OperationToken;
    let Some((zone, mm)) = zone_for(zone_mm) else {
        return Err(RuntimeError::Configuration(
            "IPC lock wait has no exact carrier zone".to_owned(),
        ));
    };
    if !std::ptr::eq(zone, pending.zone()) {
        return Err(RuntimeError::Configuration(
            "IPC lock wait names another carrier's zone".to_owned(),
        ));
    }
    let snapshot = match snapshot_exit {
        Some(exit) => {
            let state = engine.snapshot_guest_state_for_publication()?;
            let ctx = zone_ctx_from_state(&state, exit)?;
            Some((state, ctx))
        }
        None => None,
    };
    let linux_tid = context.thread().key().tid;
    let identity = ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(linux_tid.raw()).raw(),
        serial: context.thread().key().serial.raw(),
        mm,
        file_table: context.resources().files().id().raw(),
        generation: submission_generation,
        affinity_source: context.thread().control_slot().affinity_source(),
        affinity: context.thread().affinity().words()[0],
        lifecycle_page: 0,
        control_slot: 0,
    };
    // The owner-wait receipt `consume_owner_zone_record` authenticates.
    let token = OperationToken::metadata_request(context.thread().key().serial.raw())
        .ok_or_else(|| RuntimeError::Configuration("IPC lock wait serial is zero".to_owned()))?;
    // Validate and build any parked context before allocating the zone record
    // so a malformed snapshot never leaks a record slot on early return.
    let prepared_ctx = match &snapshot {
        Some((state, ctx)) => Some(parked_context(ctx, state, identity)?),
        None => None,
    };
    let record = zone.alloc_record(identity).map_err(|error| {
        RuntimeError::Configuration(format!("IPC lock wait record unavailable: {error:?}"))
    })?;
    // SAFETY: this freshly allocated record has not been published.
    if let Some(parked) = prepared_ctx {
        unsafe { *zone.record(record).ctx_mut() = parked };
    }
    let seq = zone.next_seq(record);
    if let Err((error, _token)) = pending.defer(record, token) {
        // Nothing was transferred; a release race is not an error here
        // (it hands the enrolled record back), so this is an invariant.
        zone.free_record(record);
        return Err(RuntimeError::Configuration(format!(
            "IPC lock wait enrollment refused: {error:?}"
        )));
    }
    zone.counters
        .host_parks
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok((
        snapshot.map(|(state, _)| state),
        zone.record_ref(record),
        seq,
    ))
}

/// Authenticate and free a handed-back owner-memory zone wait receipt record.
/// Shared by HVF (`consume_owner_zone_for`) and Soft A64 (`resume_blocked`).
pub(super) fn consume_owner_zone_record(
    zone: &ZoneTables,
    record: RecordRef,
    expected_serial: u64,
    allow_missing: bool,
) -> Result<(), RuntimeError> {
    let Some(rec) = zone.live(record) else {
        if allow_missing {
            return Ok(());
        }
        return Err(RuntimeError::Configuration(format!(
            "owner wait record {record:?} is gone"
        )));
    };
    // SAFETY: the host owns this handed-back record and has consumed its
    // exact completion event. The token is the metadata-form receipt
    // installed by enroll_owner_memory_zone_record, not an IPC operation.
    let token = unsafe { rec.take_object_operation() };
    zone.free_record(record.id);
    if token.and_then(|token| token.metadata_generation()) != Some(expected_serial) {
        return Err(RuntimeError::Configuration(
            "owner wait wake returned another operation".to_owned(),
        ));
    }
    Ok(())
}

/// Physical-wait dependency and wake subscriptions held across `Blocked(HostWait)`.
pub(super) type OwnerPhysicalDependency = (
    carrick_guest_mem::OwnedMemoryWait,
    Box<dyn std::fmt::Debug + Send + Sync>,
);

/// Enroll a killable physical-backing wait (`OwnedMemoryWait`) together with
/// task-wake cancellation and `NativeOwnerWaitRegistration`. Returns the
/// settled-on-resume `OwnerWait` and whether `wait.0` was already ready at
/// enrollment. Shared by HVF (`service_outcome`) and Soft A64 (`drive_ipc_route`).
pub(super) fn enroll_owner_physical_wait<R>(
    context: &carrick_kernel::kernel::KernelContext,
    scheduler: Arc<carrick_kernel::kernel::Scheduler>,
    wait: carrick_guest_mem::OwnedMemoryWait,
    resume: R,
) -> (
    super::owner_wait::OwnerWait<OwnerPhysicalDependency, R>,
    bool,
) {
    let wake = super::binding::registration_wake_callback(scheduler, context.thread().key(), false);
    let mut observed = context.task().wake_generation();
    let native_wait = carrick_kernel::kernel::continuation::NativeOwnerWaitRegistration::enroll(
        context,
        carrick_kernel::kernel::continuation::NativeWaitSource::Cancellation,
    );
    let signal_wake = Arc::clone(&wake);
    let signal_context = context.retain_exact();
    let signal_callback: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |_| {
        if carrick_kernel::kernel::continuation::owner_wait_cancellation(&signal_context).is_some()
        {
            signal_wake();
        }
    });
    let signal_subscription = loop {
        match context
            .task()
            .subscribe_wake(observed, Arc::clone(&signal_callback))
        {
            carrick_kernel::kernel::objects::TaskWakeEnrollment::Subscribed(subscription) => {
                break carrick_kernel::kernel::continuation::wait_service::ProducerSubscription::Task(
                    subscription,
                );
            }
            carrick_kernel::kernel::objects::TaskWakeEnrollment::Ready(current) => {
                signal_callback(current);
                observed = current;
            }
        }
    };
    let (subscription, ready) = wait.0.enroll(Arc::clone(&wake));
    (
        super::owner_wait::OwnerWait::new(
            (
                wait,
                Box::new((subscription, signal_subscription, native_wait)),
            ),
            resume,
        ),
        ready,
    )
}

/// Hand each host-owned zone thread (a host wake no vCPU could take) back
/// to its host continuation.
/// Take a thread EL1 switched onto `slot` off the stopped vCPU, save its live
/// EL0 context into its zone record, hand it back, and record it for this
/// executor's next adoption probe. Shared by HVF (`reconcile_zone_exit`) and
/// the soft A64 seat (`SoftA64ExitService`).
pub(crate) fn handback_switched_current<E: ThreadedEngine>(
    engine: &mut E,
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    zone: &ZoneTables,
    slot: SlotId,
    current: carrick_el1_abi::RecordId,
    exit: ZoneExit,
) -> Result<GuestCpuState, RuntimeError> {
    if zone.record(current).is_native_owned() {
        // A ring-owned member has no host thread to adopt it (#4118 P0 #1 /
        // #4125): refuse with a typed, counted, named outcome before settling
        // boundary or transferring custody to host adoption.
        return Err(executor::backend::NativeMemberForwardRefusal::record(
            zone,
            slot,
            zone.record_ref(current),
            None,
            "persistent_loaded",
        )
        .into_runtime_error());
    }
    // Delivers what the served call owed (inotify, IPC).
    let boundary =
        carrick_kernel::el1_delegation::settle_el1_boundary_for(slot.raw().into(), dispatcher);
    let state = engine.snapshot_guest_state_for_publication()?;
    let (ctx_state, completed) = settle_served_state(state.clone(), boundary);
    let ctx = zone_ctx_from_state(
        &ctx_state,
        match exit {
            ZoneExit::Syscall { .. } => ZoneExit::Syscall { completed },
            ZoneExit::El0 | ZoneExit::El0Fault => exit,
        },
    )?;
    engine.discard_terminal_syscall_continuation()?;
    // SAFETY: `current` is OnCpu on this slot and the vCPU is stopped: this
    // executor is its only owner until the handback below.
    unsafe {
        *zone.record(current).ctx_mut() =
            parked_context(&ctx, &ctx_state, zone.record(current).identity())?
    };
    let current_ref = zone.record_ref(current);
    match zone.handback_current(slot, current) {
        CurrentHandback::HandedBack => {
            zone.counters
                .exit_adoptions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            owe_adoption(current_ref);
        }
        CurrentHandback::Retired => {}
        CurrentHandback::Lost => {
            return Err(RuntimeError::Configuration(format!(
                "EL1 zone slot {slot:?} switched-in record {current:?} was not on the slot"
            )));
        }
    }
    Ok(state)
}

/// Return `current`, a ring-owned record EL1 switched onto `slot` that
/// stopped at a plain syscall forward the host served (`value`), to the ring
/// with that call completed: its EL0 state resumes after the `svc` with
/// `value` in x0, at the head of `slot`'s run queue (#4125). A ring-owned
/// record has no host thread to adopt it, so it is never handed back
/// ([`handback_switched_current`] is for host-owned records); its owner
/// stays the ring, which selects it next. The caller settled EL1's boundary
/// while serving the call.
#[cfg_attr(
    not(any(
        feature = "carrier-pool-test-control",
        all(
            feature = "platform-linux",
            target_os = "linux",
            target_arch = "aarch64"
        )
    )),
    allow(
        dead_code,
        reason = "the soft A64 carrier is its first caller; HVF's switched-exit reconciliation joins it (#4125)"
    )
)]
pub(crate) fn requeue_served_native_forward<E: ThreadedEngine>(
    engine: &mut E,
    zone: &ZoneTables,
    slot: SlotId,
    current: carrick_el1_abi::RecordId,
    value: i64,
) -> Result<(), RuntimeError> {
    if !zone.record(current).is_native_owned() {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} record {current:?} is host-owned: its forward is its executor's"
        )));
    }
    let state = engine.snapshot_guest_state_for_publication()?;
    let GuestCpuState::Aarch64V1(cpu) = &state else {
        return Err(RuntimeError::Configuration(
            "a ring-owned forward on a non-AArch64 task".to_owned(),
        ));
    };
    let mut cpu = (**cpu).clone();
    cpu.gprs[0] = value as u64;
    let state = GuestCpuState::from_aarch64_v1(cpu);
    let ctx = zone_ctx_from_state(&state, ZoneExit::Syscall { completed: true })?;
    engine.discard_terminal_syscall_continuation()?;
    // SAFETY: `current` is OnCpu on this slot and the vCPU is stopped: this
    // executor is its only owner until the requeue below.
    unsafe {
        *zone.record(current).ctx_mut() =
            parked_context(&ctx, &state, zone.record(current).identity())?
    };
    let passes = carrick_sched_core::OwedPasses::new();
    let requeued = zone.requeue_checkpoint_tail(slot, current, &passes);
    passes.deliver(carrick_kernel::el1_zone::resched_slot);
    if !requeued.is_queued() {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} could not requeue served ring-owned record {current:?}: {requeued:?}"
        )));
    }
    Ok(())
}

/// Authenticated switched-in record identity (`RecordRef` = `id` +
/// `incarnation`, plus TaskKey `(tid, serial)` and snapshot `generation`),
/// validated against `slot.current()` before any `ctx_mut()` write (#4118).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) struct SwitchedRecordIdentity {
    pub(crate) record: RecordRef,
    pub(crate) tid: u64,
    pub(crate) serial: u64,
    pub(crate) generation: u64,
}

impl SwitchedRecordIdentity {
    /// Capture the live identity of `id` from `zone`.
    pub(crate) fn capture(zone: &ZoneTables, id: carrick_el1_abi::RecordId) -> Self {
        let identity = zone.record(id).identity();
        Self {
            record: zone.record_ref(id),
            tid: identity.tid,
            serial: identity.serial,
            generation: identity.generation,
        }
    }
}

/// Shared disposition for a thread EL1 switched onto `slot` that exited to the
/// host (#4118 / #4142). Both HVF (`reconcile_zone_exit`) and Soft A64
/// (`service_switched`, `service_stop`) call [`settle_switched_current`]
/// so the two backends cannot diverge on ring-owned EL0 preemptions,
/// ring-owned EL0 faults, or host-owned handbacks.
pub(crate) enum SwitchedCurrentDisposition {
    /// Settled: either a host-owned record was handed back to host custody, or
    /// a ring-owned member stopped at a non-fault EL0 boundary (`ZoneExit::El0`)
    /// was saved and requeued onto `slot`'s ring run queue.
    Settled(GuestCpuState),
    /// A ring-owned member stopped at a forwarded syscall (`ZoneExit::Syscall`):
    /// Soft A64 serves the forward through its member-service owner, while HVF
    /// fails closed with [`executor::backend::NativeMemberForwardRefusal`].
    NativeSyscallForward,
}

/// Settle a thread EL1 switched onto `slot` (`expected`) at `exit`: one shared
/// decision for HVF and Soft A64 (#4118 / #4142).
pub(crate) fn settle_switched_current<E: ThreadedEngine>(
    engine: &mut E,
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    zone: &ZoneTables,
    slot: SlotId,
    expected: SwitchedRecordIdentity,
    exit: ZoneExit,
) -> Result<SwitchedCurrentDisposition, RuntimeError> {
    let current = expected.record.id;
    if zone.record(current).is_native_owned() {
        return match exit {
            ZoneExit::El0 => requeue_switched_native_el0(engine, dispatcher, zone, slot, expected)
                .map(SwitchedCurrentDisposition::Settled),
            ZoneExit::Syscall { .. } => Ok(SwitchedCurrentDisposition::NativeSyscallForward),
            ZoneExit::El0Fault => Err(executor::backend::NativeMemberForwardRefusal::record(
                zone,
                slot,
                zone.record_ref(current),
                None,
                "persistent_loaded",
            )
            .into_runtime_error()),
        };
    }
    handback_switched_current(engine, dispatcher, zone, slot, current, exit)
        .map(SwitchedCurrentDisposition::Settled)
}

/// Return `expected`, a ring-owned record currently `OnCpu` on `slot` that
/// stopped at a non-fault EL0 boundary (`ZoneExit::El0`), back to `slot`'s
/// ring run queue with its live EL0 state preserved (#4118 / #4142).
///
/// Validates `slot.current() == Some(expected.record)` (`id` + non-zero
/// `incarnation`), native ownership, TaskKey `(tid, serial)` + `generation`,
/// and `Claim::OnCpu`/`OnCpuRequested` ownership on `slot` BEFORE any boundary
/// settlement, continuation discard, or `ctx_mut()` write.
pub(crate) fn requeue_switched_native_el0<E: ThreadedEngine>(
    engine: &mut E,
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    zone: &ZoneTables,
    slot: SlotId,
    expected: SwitchedRecordIdentity,
) -> Result<GuestCpuState, RuntimeError> {
    let current = expected.record.id;
    let live_ref = zone.current_record_ref(slot).ok_or_else(|| {
        RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} has no current switched record (expected {expected:?})"
        ))
    })?;
    if expected.record.incarnation == 0 || live_ref != expected.record {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} current record {live_ref:?} does not match expected {expected:?}"
        )));
    }
    let rec = zone.record(current);
    if !rec.is_native_owned() {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} record {current:?} is host-owned: hand it back to host custody"
        )));
    }
    let identity = rec.identity();
    if identity.tid == 0
        || identity.serial == 0
        || (identity.tid, identity.serial, identity.generation)
            != (expected.tid, expected.serial, expected.generation)
    {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} record {current:?} identity ({}, {}, {}) does not match expected ({}, {}, {})",
            identity.tid,
            identity.serial,
            identity.generation,
            expected.tid,
            expected.serial,
            expected.generation,
        )));
    }
    let claim = rec.claim();
    if !matches!(
        claim,
        carrick_sched_core::Claim::OnCpu { slot: owner, .. }
            | carrick_sched_core::Claim::OnCpuRequested { slot: owner, .. }
            if owner == slot
    ) {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} record {current:?} is not OnCpu on this slot ({claim:?})"
        )));
    }
    let state = engine.snapshot_guest_state_for_publication()?;
    let boundary =
        carrick_kernel::el1_delegation::settle_el1_boundary_for(slot.raw().into(), dispatcher);
    let (ctx_state, _completed) = settle_served_state(state.clone(), boundary);
    let ctx = zone_ctx_from_state(&ctx_state, ZoneExit::El0)?;
    let parked = parked_context(&ctx, &ctx_state, identity)?;
    engine.discard_terminal_syscall_continuation()?;
    // SAFETY: `current` was just verified `OnCpu` on `slot` with exact
    // `RecordRef` (`id` + `incarnation`) and `(tid, serial, generation)` while
    // the vCPU is stopped: this executor is its only owner until the requeue
    // below.
    unsafe {
        *rec.ctx_mut() = parked;
    };
    let passes = carrick_sched_core::OwedPasses::new();
    let requeued = zone.requeue_checkpoint_tail(slot, current, &passes);
    passes.deliver(carrick_kernel::el1_zone::resched_slot);
    if !requeued.is_queued() {
        return Err(RuntimeError::Configuration(format!(
            "EL1 zone slot {slot:?} could not requeue preempted ring-owned record {current:?}: {requeued:?}"
        )));
    }
    Ok(state)
}

/// Park the stopped thread's live EL0 state in `queue` for a host-served
/// `DispatchOutcome::ZoneFutexWait`: snapshot its registers, re-check the
/// futex word under the bucket lock, allocate and enqueue a zone record, and
/// publish the park. Shared by HVF (`ProductionHvpatchLoopJob::zone_park`)
/// and the soft A64 seat (`SoftA64ExitService`).
///
/// Returns `Ok(Ok((record, seq, state)))` when parked, `Ok(Err(outcome))` when
/// the re-check under the bucket lock settled immediately (e.g. `EAGAIN` or
/// `EFAULT`), or `Err` on a carrier protocol failure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn park_zone_futex_record<E: ThreadedEngine>(
    engine: &mut E,
    context: &carrick_kernel::kernel::KernelContext,
    generation: u64,
    queue: carrick_kernel::el1_zone::ZoneFutexQueue,
    guest_address: carrick_guest_arch::UserVa,
    queue_key: carrick_sched_core::FutexQueueKey,
    value: u32,
    bitset: u32,
    index: u32,
) -> Result<Result<(RecordRef, u32, GuestCpuState), DispatchOutcome>, RuntimeError> {
    let (zone, mm) = (queue.tables(), queue.key());
    let state = engine.snapshot_guest_state_for_publication()?;
    let ctx = zone_ctx_from_state(&state, ZoneExit::Syscall { completed: true })?;
    let identity = ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(context.thread().key().tid.raw()).raw(),
        serial: context.thread().key().serial.raw(),
        mm,
        file_table: context.resources().files().id().raw(),
        generation,
        affinity_source: context.thread().control_slot().affinity_source(),
        affinity: context.thread().affinity().words()[0],
        lifecycle_page: 0,
        control_slot: 0,
    };
    let parked = {
        let Some(bucket) = ZoneTables::bucket_of_key(queue_key) else {
            return Ok(Err(DispatchOutcome::Errno {
                errno: crate::linux_abi::LINUX_EINVAL,
            }));
        };
        let Some(guard) = zone.lock(bucket, &HostLockWait) else {
            return Err(RuntimeError::Configuration(
                "zone park: host bucket lock gave up".to_owned(),
            ));
        };
        match load_zone_futex_word(engine, guest_address.raw()) {
            Err(error) => Err(DispatchOutcome::from_owner_memory_error(error).unwrap_or(
                DispatchOutcome::Errno {
                    errno: crate::linux_abi::LINUX_EFAULT,
                },
            )),
            Ok((word, _)) if word != value => Err(DispatchOutcome::Errno {
                errno: crate::linux_abi::LINUX_EAGAIN,
            }),
            Ok((word, observed_frame)) => match zone.alloc_record(identity) {
                Err(_) => Err(DispatchOutcome::Errno {
                    errno: crate::linux_abi::LINUX_EAGAIN,
                }),
                Ok(record) => {
                    // SAFETY: freshly allocated and not yet published.
                    unsafe {
                        *zone.record(record).ctx_mut() = parked_context(&ctx, &state, identity)?
                    };
                    let seq = zone.next_seq(record);
                    let enrollment = carrick_sched_core::FutexEnrollment {
                        address: guest_address,
                        expected: value,
                        observed: word,
                        frame: observed_frame,
                    };
                    if zone
                        .enqueue_observed_for(
                            &guard,
                            record,
                            seq,
                            queue_key,
                            bitset,
                            index,
                            Some(enrollment),
                        )
                        .is_err()
                    {
                        zone.free_record(record);
                        Err(DispatchOutcome::Errno {
                            errno: crate::linux_abi::LINUX_EAGAIN,
                        })
                    } else {
                        zone.publish_park(record, seq);
                        Ok((record, seq))
                    }
                }
            },
        }
    };
    match parked {
        Ok((record, seq)) => {
            zone.counters
                .host_parks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Ok((zone.record_ref(record), seq, state)))
        }
        Err(outcome) => Ok(Err(outcome)),
    }
}

pub(super) fn publish_zone_handbacks(_kernel: &Kernel, records: &[RecordRef]) {
    carrick_kernel::el1_zone::hand_back(records);
}

/// The zone and this process's key, when the carrier serves its private
/// futexes in the zone.
pub(super) fn zone_for(zone_mm: Option<u64>) -> Option<(&'static ZoneTables, u64)> {
    Some((carrick_kernel::el1_zone::zone()?, zone_mm?))
}

/// The zone and the vCPU slot `engine` runs on, when the carrier schedules
/// threads in the guest.
pub(super) fn zone_slot<E: ThreadedEngine>(engine: &E) -> Option<(&'static ZoneTables, SlotId)> {
    Some((
        carrick_kernel::el1_zone::zone()?,
        engine.mailbox_slot().and_then(SlotId::from_index)?,
    ))
}

pub(super) use carrick_kernel::dispatch::carrier_loop::run_guest;

#[cfg(test)]
#[path = "zone_affinity_tests.rs"]
mod affinity_tests;

/// How long until the guest virtual counter reaches `deadline` (guest
/// `CNTVCT_EL0` is the host's `mach_absolute_time` tick count).
fn until_deadline(deadline: u64) -> std::time::Duration {
    let ticks = deadline.saturating_sub(carrick_host::clock::monotonic_ticks());
    let scale = carrick_host::clock::tick_scale()
        .unwrap_or(carrick_host::clock::TickScale { numer: 1, denom: 1 });
    let ns = u128::from(ticks) * u128::from(scale.numer) / u128::from(scale.denom.max(1));
    std::time::Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
}

impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopJob<E>
where
    E::SiblingSpec: 'static,
{
    /// The zone key of the task this job runs (its address-space id).
    pub(super) fn refresh_zone_key(&mut self, control: &executor::HvpatchQuantumControl<'_, '_>) {
        self.state.zone_mm = carrick_kernel::el1_zone::zone()
            .and(control.binding)
            .map(|binding| binding.identity().mm.raw());
    }

    /// Settle what EL1 did on this vCPU slot since the host last ran it,
    /// before anything uses the exit (the slot is already closed to other
    /// vCPUs). `None`: the thread this job runs is the one that exited;
    /// handle the exit. `Some`: that thread is parked in the zone (it waited
    /// in EL1 while the vCPU switched to another thread, or was preempted
    /// there) and has settled; the exit is abandoned.
    ///
    /// Threads still queued on the slot stay queued (EL1 plan 1d): EL1 runs
    /// them when this vCPU returns to the guest, or an idle vCPU steals them.
    /// A thread EL1 ran here that exited to the host is this executor's to
    /// claim next ([`take_pending_adoption`]), not a run queue's.
    pub(super) fn reconcile_zone_exit(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        exit: ZoneExit,
    ) -> Result<Option<executor::ExecutorExit>, ProductionHvpatchPollError> {
        let Some((zone, slot)) = zone_slot(engine) else {
            return Ok(None);
        };
        let settlement = carrick_kernel::dispatch::carrier_loop::settle_zone_exit(zone, slot);
        let (current, own, requeued) = match settlement {
            ZoneExitSettlement::Released => {
                return self
                    .exit_space_installed(zone, slot, settlement)
                    .map(|()| None);
            }
            ZoneExitSettlement::Requeued { own } => {
                crate::probes::el1_zone_requeue_operation(
                    u32::from(slot.raw()),
                    u32::from(matches!(exit, ZoneExit::Syscall { .. })),
                    own.raw().into(),
                );
                (None, Some(own), true)
            }
            ZoneExitSettlement::Held { current, own } => (current, own, false),
        };
        let state = match (current, own) {
            (None, None) => {
                return self
                    .exit_space_installed(zone, slot, settlement)
                    .map(|()| None);
            }
            (Some(current), _) => {
                self.exit_space_installed(zone, slot, settlement)?;
                // One shared switched-current decision across HVF and Soft A64
                // (#4118 / #4142): ring-owned non-fault EL0 stops requeue onto
                // the slot's ring queue, ring-owned EL0 faults and HVF syscall
                // forwards fail closed with NativeMemberForwardRefusal, and
                // host-owned threads hand back to host custody.
                match settle_switched_current(
                    engine,
                    &self.kernel.dispatcher,
                    zone,
                    slot,
                    SwitchedRecordIdentity::capture(zone, current),
                    exit,
                )? {
                    SwitchedCurrentDisposition::Settled(state) => state,
                    SwitchedCurrentDisposition::NativeSyscallForward => {
                        return Err(executor::backend::NativeMemberForwardRefusal::record(
                            zone,
                            slot,
                            zone.record_ref(current),
                            None,
                            "persistent_loaded",
                        )
                        .into_runtime_error()
                        .into());
                    }
                }
            }
            (None, Some(_)) => {
                // The vCPU left EL1 with no thread on it (the idle exit)
                // with this job's thread parked or preempted: host work, or
                // a queued thread that needs this executor.
                let boundary = carrick_kernel::el1_delegation::settle_el1_boundary_for(
                    slot.raw().into(),
                    &self.kernel.dispatcher,
                );
                let state = engine.snapshot_guest_state_for_publication()?;
                if requeued && matches!(exit, ZoneExit::Syscall { .. }) {
                    // EL1 left through the syscall mailbox with the requeued
                    // record's unexecuted SVC as its frame: no call of this
                    // thread's to complete. The record keeps its context.
                    engine.discard_terminal_syscall_continuation()?;
                }
                // The thread re-issues its syscall when it resumes. A call EL1
                // served whose host commit is owed must re-issue with its
                // ORIGINAL x0, not the result EL1 wrote there (a re-issued
                // `mprotect(0, len)` answered ENOMEM).
                match settle_served_state(state.clone(), boundary) {
                    (replayed, false) => replayed,
                    (_, true) => state,
                }
            }
        };
        let own = own.ok_or_else(|| {
            RuntimeError::Configuration(format!(
                "EL1 zone slot {slot:?} ran another thread but never parked the loaded one"
            ))
        })?;
        // EL1 may have switched the vCPU to another process's address space
        // (EL1 increment 2): the settled thread keeps its own roots. EL1
        // switches away only from a published space, whose two roots are
        // the lease's `TTBR0` value.
        let state = self.with_own_roots(zone, slot, control, state)?;
        // The thread settles into a host zone wait: its record stops being
        // this slot's home, and a deadline this slot's timer kept is the
        // host's to keep now.
        let affinity = self
            .state
            .kernel_thread
            .as_ref()
            .map_or(0, |thread| thread.affinity().words()[0]);
        let (seq, timeout) = match zone.unhome(slot, own, affinity) {
            Some((seq, deadline)) => (seq, Some(until_deadline(deadline))),
            None => (0, None),
        };
        let own = zone.record_ref(own);
        let request = SyscallRequest::new(98, carrick_observability::compat::SyscallArgs([0; 6]));
        let exit = self.settle_into_zone(
            control,
            continuation::quantum::ZoneSave {
                base: state,
                record: own,
                origin: executor::residency::ZoneResumeOrigin::GuestRecord,
            },
            seq,
            ZoneWaitPolicy::Ordinary(timeout),
            request,
        )?;
        Ok(Some(exit))
    }

    /// The vCPU state `state` with this job's own translation roots, when the
    /// address space installed on the vCPU is not the job's.
    fn with_own_roots(
        &self,
        zone: &ZoneTables,
        slot: SlotId,
        control: &executor::HvpatchQuantumControl<'_, '_>,
        state: GuestCpuState,
    ) -> Result<GuestCpuState, ProductionHvpatchPollError> {
        let installed = zone.installed_space(slot);
        if self.state.zone_mm.is_none_or(|mm| mm == installed) {
            return Ok(state);
        }
        let GuestCpuState::Aarch64V1(cpu) = &state else {
            return Ok(state);
        };
        let ttbr0 = control
            .binding
            .and_then(|binding| binding.stage1_ttbr0())
            .ok_or_else(|| {
                RuntimeError::Configuration(format!(
                    "EL1 zone slot {slot:?} switched address spaces under a task with no stage-1 lease"
                ))
            })?;
        let mut cpu = (**cpu).clone();
        cpu.ttbr0 = ttbr0;
        cpu.ttbr1 = ttbr0;
        Ok(GuestCpuState::from_aarch64_v1(cpu))
    }

    /// The thread that exited is on the vCPU, in its own address space: EL1
    /// installed it before it ran the thread (EL1 increment 2). Fail loud on
    /// anything else ([`check_exit_space`]). A terminal continuation is
    /// host-only and its materialized save deliberately vacates this same
    /// slot to maintenance space zero. A resident sibling can observe that
    /// vacated slot after the terminal owner requests this exact thread's
    /// exit. Both states still belong to the exiting group, but no foreign
    /// process space does.
    fn exit_space_installed(
        &self,
        zone: &ZoneTables,
        slot: SlotId,
        settlement: ZoneExitSettlement,
    ) -> Result<(), ProductionHvpatchPollError> {
        let Some(loaded) = self.state.zone_mm else {
            return Ok(());
        };
        let exit_requested = self
            .state
            .kernel_thread
            .as_ref()
            .or_else(|| {
                self.state
                    .service_kernel_context
                    .as_ref()
                    .map(|context| context.thread())
            })
            .is_some_and(|thread| thread.control_slot().host_exit_requested());
        let cause = if exit_requested || self.phase.is_terminal_transition() {
            ZoneStopCause::Terminal
        } else {
            ZoneStopCause::Running
        };
        check_exit_space(zone, slot, settlement, loaded, cause)
            .map_err(|foreign| RuntimeError::Configuration(foreign.to_string()).into())
    }

    /// Whether the address space installed on this job's vCPU is its own:
    /// EL1 stopped mid-operation on the vCPU (a stage-1 COW fault) while it
    /// ran a thread it switched in from another process would have the
    /// fault resolved in this job's address space.
    pub(super) fn check_own_space_at_el1_fault(
        &self,
        engine: &E,
    ) -> Result<(), ProductionHvpatchPollError> {
        match zone_slot(engine) {
            Some((zone, slot)) => {
                self.exit_space_installed(zone, slot, ZoneExitSettlement::Released)
            }
            None => Ok(()),
        }
    }

    /// This job's thread is parked in the zone on `record` (park `seq`,
    /// bounded by `timeout`): settle it into a zone wait whose save keeps its
    /// registers in the record.
    fn settle_into_zone(
        &mut self,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        save: continuation::quantum::ZoneSave,
        seq: u32,
        policy: ZoneWaitPolicy,
        request: SyscallRequest,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let context = self
            .kernel
            .dispatcher
            .capture_kernel_context(self.state.linux_tid)
            .map_err(|error| {
                RuntimeError::Configuration(format!("EL1 zone settle lost Kernel context: {error}"))
            })?;
        let lease = control.execution_lease_mut().map_err(RuntimeError::Trap)?;
        let capture = carrick_kernel::kernel::continuation::ContinuationCapture::from_lease(
            &context,
            lease,
            request,
            carrick_kernel::kernel::continuation::RestartClass::Never,
        )
        .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
        let proof =
            carrick_kernel::el1_zone::mint_host_zone_park(save.record).ok_or_else(|| {
                RuntimeError::Configuration(
                    "EL1 zone settle lost its record incarnation".to_owned(),
                )
            })?;
        let wait = carrick_kernel::kernel::continuation::ZoneWait::new(proof, seq);
        let continuation = match policy {
            ZoneWaitPolicy::KillableOwnerMemory => {
                carrick_kernel::kernel::continuation::BlockedContinuation::from_killable_owner_zone_park(capture, wait)
            }
            ZoneWaitPolicy::Ordinary(timeout) => {
                carrick_kernel::kernel::continuation::BlockedContinuation::from_zone_park(capture, wait, timeout)
            }
        };
        let binding = control.binding.ok_or_else(|| {
            RuntimeError::Configuration("EL1 zone settle without a task binding".to_owned())
        })?;
        binding.set_zone_save(save);
        self.state.service_kernel_context = Some(context);
        self.phase = HvpatchProductionPhase::ResumeZone;
        Ok(self.suspend(
            HvpatchLoopSuspension::BlockedContinuation,
            executor::ExecutorExit::BlockedContinuation {
                continuation: Box::new(continuation),
                vfork_activation: None,
            },
        ))
    }

    /// Park this job's thread in the zone for a futex wait the host serves
    /// (EL1 forwarded it, or never serves it), in the same queues EL1 uses:
    /// `queue`, the waiting address space's one queue as the dispatcher
    /// resolved it from the mm (#685), never this job's cached key. The word
    /// is re-checked under the bucket lock, which every waker takes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn zone_park(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        queue: carrick_kernel::el1_zone::ZoneFutexQueue,
        uaddr: carrick_personality_linux::sched::MmFutexKey,
        object: Option<carrick_sched_core::FutexQueueKey>,
        value: u32,
        bitset: u32,
        timeout: Option<std::time::Duration>,
        index: u32,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let request = self
            .state
            .syscall_completion
            .guest("zone park lost its prepared completion token")?
            .syscall()
            .request;
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("zone park lost its Kernel context".to_owned())
        })?;
        let generation = control
            .current_submission_key()
            .map(|(_, generation)| generation.raw())
            .unwrap_or(0);
        let queue_key = object.unwrap_or(carrick_sched_core::FutexQueueKey::Mm {
            mm: queue.key(),
            uaddr: uaddr.scheduler_address(),
        });
        let (record, seq, state) = match park_zone_futex_record(
            engine,
            context,
            generation,
            queue,
            uaddr.guest_address(),
            queue_key,
            value,
            bitset,
            index,
        )? {
            Ok(parked) => parked,
            Err(outcome) => {
                return self.route_outcome(engine, control, frame, outcome);
            }
        };
        let timeout = self
            .state
            .syscall_completion
            .guest("zone park lost relative futex owner")?
            .relative_futex_wait()
            .retained_remaining(context.task().container().clock())
            .or(timeout);
        engine.discard_terminal_syscall_continuation()?;
        self.state.retire_syscall()?;
        self.settle_into_zone(
            control,
            continuation::quantum::ZoneSave {
                base: state,
                record,
                origin: executor::residency::ZoneResumeOrigin::GuestRecord,
            },
            seq,
            ZoneWaitPolicy::Ordinary(timeout),
            request,
        )
    }

    /// Enroll an exact EL1 owner release before surrendering the executor.
    /// The portal checks the producer revision after linking the record, so a
    /// release racing enrollment returns `Changed` and redispatches here.
    pub(super) fn owner_memory_park(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        wait: carrick_el1_abi::PortalOwnerWait,
        resume: OwnedSyscallResume,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        self.park_owner_memory_action(
            engine,
            control,
            OwnerMemoryAction::Syscall { frame, resume },
            wait,
        )
    }

    /// A host IPC operation met another party's held IPC lock (#1845).
    /// Enroll this thread's zone record on that lock's existing release
    /// handoff, then surrender the executor exactly as an owner-memory
    /// syscall wait does: the same record receipt, killable gate and
    /// [`HvpatchProductionPhase::ResumeOwnerZone`] resumption. A release
    /// that raced enrollment hands the record back at once; nothing spins.
    /// Caught signals and stops stay pending (the retained calls never
    /// return EINTR); terminal cancellation drops and rolls back `pending`.
    pub(super) fn ipc_lock_park(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        pending: Box<carrick_kernel::kernel::continuation::ipc_lock::RetainedIpcLockOperation>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let (exit, request) = match self.state.ipc_user_return {
            Some(request) => (ZoneExit::El0, request),
            None => (
                ZoneExit::Syscall { completed: true },
                self.state
                    .syscall_completion
                    .guest("IPC lock wait lost its prepared completion token")?
                    .syscall()
                    .request,
            ),
        };
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("IPC lock wait lost its Kernel context".to_owned())
        })?;
        let submission_generation = control
            .current_submission_key()
            .map(|(_, generation)| generation.raw())
            .unwrap_or(0);
        let (state, record, seq) = enroll_ipc_lock_zone_record(
            context,
            self.state.zone_mm,
            submission_generation,
            engine,
            Some(exit),
            &pending,
        )?;
        let state = state.ok_or_else(|| {
            RuntimeError::Configuration("IPC lock wait lost its guest snapshot".to_owned())
        })?;
        let origin = self.state.owner_wait_origin()?;
        let resume = OwnedSyscallResume::IpcLock(pending);
        let exit = self.settle_into_zone(
            control,
            continuation::quantum::ZoneSave {
                base: state,
                record,
                origin: match origin {
                    carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0 => {
                        executor::residency::ZoneResumeOrigin::HostEl0
                    }
                    carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap => {
                        executor::residency::ZoneResumeOrigin::HostTrap
                    }
                },
            },
            seq,
            ZoneWaitPolicy::for_owner_resume(&resume),
            request,
        )?;
        self.phase = HvpatchProductionPhase::ResumeOwnerZone {
            frame,
            resume,
            origin,
        };
        Ok(exit)
    }

    pub(super) fn park_retained_memory_owner(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        wait: carrick_el1_abi::PortalOwnerWait,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        self.park_owner_memory_action(engine, control, OwnerMemoryAction::Retained, wait)
    }

    /// A receipt belongs to one root incarnation. Retirement while parked
    /// cancels that fault; it cannot authorize a fault against its successor.
    pub(super) fn fault_wait_receipt_cancelled(
        &self,
        wait: carrick_el1_abi::PortalOwnerWait,
    ) -> bool {
        let Some((zone, _)) = zone_for(self.state.zone_mm) else {
            return true;
        };
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        if region == 0 {
            return true;
        }
        // SAFETY: the engine retains this carrier region across suspension.
        let slots = unsafe {
            &*((region + carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                as *const carrick_el1_abi::MmPortalSlots)
        };
        slots.authenticate_wait(zone, wait).is_err()
    }

    pub(super) fn park_owner_memory_action(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        action: OwnerMemoryAction,
        wait: carrick_el1_abi::PortalOwnerWait,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let terminal_wait = if matches!(action, OwnerMemoryAction::Retained) {
            let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
                RuntimeError::Configuration("terminal memory wait lost its exact context".into())
            })?;
            Some(
                carrick_core::terminal::TerminalMemoryWait::for_mm(
                    context.shared().mm().id().entry_key(),
                    wait,
                )
                .ok_or_else(|| {
                    RuntimeError::Configuration(
                        "terminal memory wait differs from its retained MM".into(),
                    )
                })?,
            )
        } else {
            None
        };
        let zone_mm = terminal_wait
            .as_ref()
            .map_or(self.state.zone_mm, |wait| Some(wait.mm().raw()));
        let wait = terminal_wait.as_ref().map_or(wait, |wait| wait.receipt());
        let (snapshot_exit, request) = match &action {
            OwnerMemoryAction::Syscall { .. } => {
                let (exit, request) = match self.state.ipc_user_return {
                    Some(request) => (ZoneExit::El0, request),
                    None => (
                        ZoneExit::Syscall { completed: true },
                        self.state
                            .syscall_completion
                            .guest("owner wait lost its prepared completion token")?
                            .syscall()
                            .request,
                    ),
                };
                (Some(exit), Some(request))
            }
            OwnerMemoryAction::Retained | OwnerMemoryAction::Fault => (None, None),
        };
        let context = self
            .state
            .service_kernel_context
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::Configuration("owner wait lost its Kernel context".to_owned())
            })?
            .retain_exact();
        let generation = control
            .current_submission_key()
            .map(|(_, generation)| generation.raw())
            .unwrap_or(0);
        match enroll_owner_memory_zone_record(
            &context,
            zone_mm,
            generation,
            engine,
            snapshot_exit,
            wait,
            matches!(action, OwnerMemoryAction::Fault),
        )? {
            OwnerZoneParkAttempt::Parked { state, record, seq } => match (action, state, request) {
                (OwnerMemoryAction::Syscall { frame, resume }, Some(state), Some(request)) => {
                    let origin = self.state.owner_wait_origin()?;
                    let exit = self.settle_into_zone(
                        control,
                        continuation::quantum::ZoneSave {
                            base: state,
                            record,
                            origin: match origin {
                                carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0 => {
                                    executor::residency::ZoneResumeOrigin::HostEl0
                                }
                                carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap => {
                                    executor::residency::ZoneResumeOrigin::HostTrap
                                }
                            },
                        },
                        seq,
                        ZoneWaitPolicy::for_owner_resume(&resume),
                        request,
                    )?;
                    self.phase = HvpatchProductionPhase::ResumeOwnerZone {
                        frame,
                        resume,
                        origin,
                    };
                    Ok(exit)
                }
                (OwnerMemoryAction::Retained, None, None) => {
                    let proof =
                        carrick_kernel::el1_zone::mint_host_zone_park(record).ok_or_else(|| {
                            RuntimeError::Configuration(
                                "retained memory zone park lost its record incarnation".to_owned(),
                            )
                        })?;
                    let wait = carrick_kernel::kernel::continuation::ZoneWait::new(proof, seq);
                    let continuation = carrick_kernel::kernel::continuation::BlockedContinuation::from_retained_memory_zone_park(
                        &context,
                        control.execution_lease_mut().map_err(RuntimeError::Trap)?,
                        wait,
                    ).map_err(|error| RuntimeError::Configuration(error.to_string()))?;
                    // The ordinary CPU save remains authoritative. A terminal
                    // action has no syscall continuation for ZoneSave to fold.
                    let action = self.take_retained_memory_action()?;
                    self.phase = HvpatchProductionPhase::ResumeRetainedOwner {
                        action: Box::new(action),
                    };
                    Ok(self.suspend(
                        HvpatchLoopSuspension::BlockedContinuation,
                        executor::ExecutorExit::BlockedContinuation {
                            continuation: Box::new(continuation),
                            vfork_activation: None,
                        },
                    ))
                }
                (OwnerMemoryAction::Fault, None, None) => {
                    let proof =
                        carrick_kernel::el1_zone::mint_host_zone_park(record).ok_or_else(|| {
                            RuntimeError::Configuration(
                                "fault owner zone park lost its record incarnation".to_owned(),
                            )
                        })?;
                    let zone_wait = carrick_kernel::kernel::continuation::ZoneWait::new(proof, seq);
                    let continuation = carrick_kernel::kernel::continuation::BlockedContinuation::from_fault_owner_zone_park(
                        &context,
                        control.execution_lease_mut().map_err(RuntimeError::Trap)?,
                        zone_wait,
                    ).map_err(|error| RuntimeError::Configuration(error.to_string()))?;
                    // The CPU snapshot owns the uncompleted fault. No MM,
                    // root, descriptor editor or vCPU-slot claim survives.
                    self.phase = HvpatchProductionPhase::ResumeFaultOwner { wait };
                    Ok(self.suspend(
                        HvpatchLoopSuspension::BlockedContinuation,
                        executor::ExecutorExit::BlockedContinuation {
                            continuation: Box::new(continuation),
                            vfork_activation: None,
                        },
                    ))
                }
                _ => {
                    carrick_kernel::el1_zone::cancel(record);
                    Err(
                        RuntimeError::Configuration("owner wait capture changed action".to_owned())
                            .into(),
                    )
                }
            },
            OwnerZoneParkAttempt::Ready { stale } => match action {
                OwnerMemoryAction::Syscall { frame, resume } => {
                    self.resume_owner_ready(engine, control, frame, resume)
                }
                OwnerMemoryAction::Retained => {
                    let action = self.take_retained_memory_action()?;
                    self.drive_retained_memory(engine, control, action)
                }
                OwnerMemoryAction::Fault => self.resume_fault_owner_ready(
                    engine,
                    control,
                    stale.then_some(
                        carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit,
                    ),
                ),
            },
        }
    }

    /// Consume the host-owned handback and retry the still-owned syscall.
    /// No guest return value is fabricated from a notification.
    pub(super) fn resume_owner_zone(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        resume: OwnedSyscallResume,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let mut result = self.consume_owner_zone(control)?;
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("owner zone resume lost context".to_owned())
        })?;
        let cancellation = owner_wait_cancellation_from_result(&result, context);
        let resume = match super::owner_wait::OwnerWait::new((), resume)
            .settle(|| cancellation, |()| true)
        {
            super::owner_wait::Settlement::Resume(resume) => resume,
            super::owner_wait::Settlement::Cancelled(cancellation) => {
                drop(result);
                return self.finish_owner_cancellation(
                    engine,
                    control,
                    frame,
                    cancellation,
                    origin,
                );
            }
            super::owner_wait::Settlement::Waiting(_) => {
                return Err(RuntimeError::Configuration(
                    "settled zone wait was not ready".to_owned(),
                )
                .into());
            }
        };
        let reserved_signum = result.reserved_signal().map(|signal| signal.signum());
        let interruption = owner_wait_interruption(&result.completion).map(DispatchOutcome::from);
        let reserved = result.take_reserved_signal();
        // The restored CPU still owns the pending syscall's EL1 trap frame.
        // Carry the reservation to common completion, which publishes the
        // actual return value before signal delivery at the EL0 boundary.
        // A newly reserved SIGKILL supersedes an ordinary signal held from an
        // earlier owner wake. Dropping the displaced reservation requeues it.
        let previous = self.state.reserved_signal.take();
        self.state.reserved_signal = if reserved_signum == Some(carrick_abi::LINUX_SIGKILL) {
            reserved
        } else {
            previous.or(reserved)
        };
        // Internal completion-output waits retain the completed syscall's
        // restart decision. A fresh interruption still owns its own outcome.
        if interruption.is_some()
            || !matches!(&resume, OwnedSyscallResume::Output(operation) if operation.is_completed_wait())
        {
            self.state.continuation_restart = None;
        }
        let outcome = match interruption {
            Some(outcome) => outcome,
            None => self.state.resume_owned_syscall(
                &self.kernel,
                engine,
                resume,
                control.submission.host_wait_context(),
            )?,
        };
        self.route_outcome(engine, control, frame, outcome)
    }

    pub(super) fn consume_owner_zone(
        &mut self,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<carrick_kernel::kernel::continuation::ContinuationResult, ProductionHvpatchPollError>
    {
        self.consume_owner_zone_for(control, false)
    }

    pub(super) fn consume_fault_owner_zone(
        &mut self,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<carrick_kernel::kernel::continuation::ContinuationResult, ProductionHvpatchPollError>
    {
        self.consume_owner_zone_for(control, true)
    }

    fn consume_owner_zone_for(
        &mut self,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        fault: bool,
    ) -> Result<carrick_kernel::kernel::continuation::ContinuationResult, ProductionHvpatchPollError>
    {
        let context = if fault {
            // Keep the original exact owner. Looking it up by a reused TID
            // could authenticate a successor before retirement is classified.
            self.state
                .service_kernel_context
                .as_ref()
                .ok_or_else(|| {
                    RuntimeError::Configuration("fault wait lost original owner".into())
                })?
                .retain_exact()
        } else {
            self.kernel
                .dispatcher
                .capture_kernel_context(self.state.linux_tid)
                .map_err(|error| {
                    RuntimeError::Configuration(format!("owner wait resume lost context: {error}"))
                })?
        };
        let lease = control.execution_lease_mut().map_err(RuntimeError::Trap)?;
        let continuation = lease.blocked_continuation().ok_or_else(|| {
            RuntimeError::Configuration("owner wait resume lost continuation".to_owned())
        })?;
        let record = continuation
            .zone_wait()
            .map(|wait| wait.record)
            .ok_or_else(|| {
                RuntimeError::Configuration("owner wait resume found a non-zone wait".to_owned())
            })?;
        let event = continuation
            .ready_event()
            .map_err(|error| RuntimeError::Configuration(format!("owner wait event: {error:?}")))?;
        let fresh = if fault {
            context.retain_exact()
        } else {
            context
                .task_binding()
                .capture(self.state.linux_tid)
                .map_err(|error| RuntimeError::Configuration(error.to_string()))?
        };
        let result =
            carrick_kernel::kernel::continuation::resume_continuation(lease, event, &fresh)
                .map_err(|error| {
                    RuntimeError::Configuration(format!("owner wait resume: {error:?}"))
                })?;
        let zone = carrick_kernel::el1_zone::zone().ok_or_else(|| {
            RuntimeError::Configuration("owner wait resume without zone".to_owned())
        })?;
        let allow_missing = fault
            && matches!(
                result.completion,
                carrick_kernel::kernel::continuation::ContinuationCompletion::OwnerCancelled(_)
            );
        consume_owner_zone_record(
            zone,
            record,
            context.thread().key().serial.raw(),
            allow_missing,
        )?;
        self.state.service_kernel_context = Some(context.retain_exact());
        Ok(result)
    }

    /// A zone-parked thread was loaded from its record: apply how its wait
    /// ended, free the record, and deliver any signal at this EL0 boundary.
    pub(super) fn resume_zone(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let context = self
            .kernel
            .dispatcher
            .capture_kernel_context(self.state.linux_tid)
            .map_err(|error| {
                RuntimeError::Configuration(format!("EL1 zone resume lost Kernel context: {error}"))
            })?;
        let lease = control.execution_lease_mut().map_err(RuntimeError::Trap)?;
        let continuation = lease.blocked_continuation().ok_or_else(|| {
            RuntimeError::Configuration("EL1 zone resume lost its zone wait".to_owned())
        })?;
        let record = continuation
            .zone_wait()
            .map(|wait| wait.record)
            .ok_or_else(|| {
                RuntimeError::Configuration("EL1 zone resume on a non-zone wait".to_owned())
            })?;
        let event = continuation
            .ready_event()
            .map_err(|error| RuntimeError::Configuration(format!("zone wait event: {error:?}")))?;
        let fresh = context
            .task_binding()
            .capture(self.state.linux_tid)
            .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
        let mut result =
            carrick_kernel::kernel::continuation::resume_continuation(lease, event, &fresh)
                .map_err(|error| {
                    RuntimeError::Configuration(format!("resume zone wait: {error:?}"))
                })?;
        let reserved = result.take_reserved_signal();
        let zone = carrick_kernel::el1_zone::zone().ok_or_else(|| {
            RuntimeError::Configuration("EL1 zone resume without zone tables".to_owned())
        })?;
        let disposition = match executor::carrier::aarch64::zone_wait_ending(
            zone,
            record,
            executor::carrier::aarch64::ZoneWaitResume::Active,
        )
        .map_err(|error| RuntimeError::Configuration(format!("EL1 {error}")))?
        {
            executor::carrier::aarch64::ZoneWaitEnding::Finished { disposition } => disposition,
            executor::carrier::aarch64::ZoneWaitEnding::TerminalRetired { .. } => {
                return Err(RuntimeError::Configuration(
                    "active EL1 zone wait resume returned TerminalRetired".to_owned(),
                )
                .into());
            }
            executor::carrier::aarch64::ZoneWaitEnding::Custody(rec) => {
                // An IPC operation parked with this thread: the thread is at its
                // SVC with the original registers; the operation (not a wake
                // value) decides the result.
                let handback = rec.handback();
                // SAFETY: the host owns this handed-back record, all of its
                // registrations are unlinked, and this executor loaded its exact
                // task and address space.
                let taken = unsafe { rec.take_object_operation() };
                zone.free_record(record.id);
                self.state.service_kernel_context = Some(context.retain_exact());
                if taken
                    .as_ref()
                    .is_some_and(|token| token.kind().replays_syscall())
                {
                    // Scheduler-owned metadata and edit replays resume the saved SVC
                    // with every original register intact. They own no IPC pin,
                    // and a wake is not their return value.
                    let pc = engine.current_pc()?;
                    if let Some(outcome) = service_signals_threaded(
                        &self.kernel,
                        &context,
                        engine,
                        self.state.this_tid,
                        self.state.fatal_image_generation,
                        None,
                        Some(pc),
                        None,
                        reserved,
                        self.traps,
                    )? {
                        return Ok(self.enter_terminal_with_outcome(engine, outcome));
                    }
                    return Ok(executor::ExecutorExit::Syscall);
                }
                let token = decode_ipc_custody_token(taken)?;
                if let Some(exit) =
                    self.resume_ipc_operation(engine, control, handback, token, reserved.as_ref())?
                {
                    return Ok(exit);
                }
                let pc = engine.current_pc()?;
                if let Some(outcome) = service_signals_threaded(
                    &self.kernel,
                    &context,
                    engine,
                    self.state.this_tid,
                    self.state.fatal_image_generation,
                    None,
                    Some(pc),
                    None,
                    reserved,
                    self.traps,
                )? {
                    return Ok(self.enter_terminal_with_outcome(engine, outcome));
                }
                return Ok(executor::ExecutorExit::Syscall);
            }
        };
        zone.free_record(record.id);
        self.state.service_kernel_context = Some(context.retain_exact());
        if matches!(
            disposition,
            carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(_)
        ) {
            // The materializer restored the native entry. Let its owner finish
            // the retained operation before signal delivery can enter EL0.
            // Dropping an unconsumed reservation returns it to its authority.
            return Ok(executor::ExecutorExit::Syscall);
        }
        let pc = engine.current_pc()?;
        if let Some(outcome) = service_signals_threaded(
            &self.kernel,
            &context,
            engine,
            self.state.this_tid,
            self.state.fatal_image_generation,
            None,
            Some(pc),
            None,
            reserved,
            self.traps,
        )? {
            return Ok(self.enter_terminal_with_outcome(engine, outcome));
        }
        Ok(executor::ExecutorExit::Syscall)
    }
}

// ------------------------------------------------------------------ IPC

use carrick_el1_abi::ipc::pipe::WaitFor;
use carrick_el1_abi::ipc::{IpcMmKey, IpcObjectHandle, IpcOpToken};
use carrick_kernel::kernel::continuation::ipc as host_ipc;
use host_ipc::ObjectWaitSnapshot;

/// What the host does with an EL1 handback frame, decided at the syscall
/// boundary (the frame's `x0`/`x8` already restored to the original call).
pub(super) enum IpcHandbackRoute {
    /// The call is complete with this result (SIGPIPE already marked).
    Complete(IpcCompletion),
    /// The call took no effect: dispatch the original call on the host path.
    /// A timed epoll wait's timeout argument (`x3`) was already rewritten
    /// to what is left of its deadline ([`restart_with_remaining`]).
    Restart,
    /// Destination ownership is unavailable; retain the exact operation.
    OwnerMemory {
        pending: host_ipc::RetainedIpcOperation,
        action: carrick_kernel::dispatch::OwnerMemoryAction,
    },
    /// Effect admission was refused because the process is cancelling; retain
    /// the exact IPC operation so `finish_owner_cancellation` releases its pin
    /// before native exit (`binding.rs:3436-3438`), keeping main's behaviour on
    /// HVF while `drive_ipc_route` keeps its existing refusal.
    Cancelled {
        pending: host_ipc::RetainedIpcOperation,
        cancellation: carrick_kernel::kernel::continuation::OwnerWaitCancellation,
    },
    /// The call must keep waiting: park the thread with its owned operation.
    Park(IpcPark),
}

/// An owned operation the host parks on an object wait queue.
#[derive(::core::fmt::Debug)]
pub(crate) struct IpcPark {
    token: IpcOpToken,
    object: IpcObjectHandle,
    lane: WaitFor,
    snapshot: ObjectWaitSnapshot,
    deadline: Option<u64>,
}

fn lane_index(lane: WaitFor) -> usize {
    match lane {
        WaitFor::Readable => 0,
        WaitFor::Writable => 1,
    }
}

fn ipc_error(what: &str, error: impl std::fmt::Debug) -> RuntimeError {
    RuntimeError::Configuration(format!("IPC {what}: {error:?}"))
}

/// How a finished IPC call (or an interrupted owner wait) completes the
/// original syscall: a value or an errno, and nothing else. The host's IPC
/// step writes exactly this to the guest's result register, so a blocking,
/// owner-memory or terminal outcome can never be reported as a result
/// (#4000: `complete_ipc_el0` used to map every other outcome to `0`).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum IpcCompletion {
    Returned(i64),
    Errno(LinuxErrno),
}

impl IpcCompletion {
    /// Decode a guest return word: a Linux errno range value is an errno.
    pub(crate) fn from_guest_retval(result: i64) -> Self {
        match LinuxErrno::from_guest_retval(result) {
            Some(errno) => Self::Errno(errno),
            None => Self::Returned(result),
        }
    }

    /// The word the guest's result register receives.
    pub(crate) fn guest_retval(self) -> i64 {
        match self {
            Self::Returned(value) => value,
            Self::Errno(errno) => errno.guest_retval(),
        }
    }
}

impl From<IpcCompletion> for DispatchOutcome {
    fn from(completion: IpcCompletion) -> Self {
        match completion {
            IpcCompletion::Returned(value) => DispatchOutcome::Returned { value },
            IpcCompletion::Errno(errno) => DispatchOutcome::Errno { errno },
        }
    }
}

/// Map a completed host IPC outcome onto the syscall result, marking
/// SIGPIPE for the calling thread when owed (unless ignored).
fn ipc_complete(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    tid: ThreadId,
    result: i64,
    sigpipe: bool,
) -> IpcCompletion {
    if sigpipe && !dispatcher.signal_is_ignored(context, carrick_abi::LINUX_SIGPIPE) {
        dispatcher.mark_signal_pending(context, tid, carrick_abi::LINUX_SIGPIPE);
    }
    IpcCompletion::from_guest_retval(result)
}

fn ipc_complete_for_owner(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    tid: ThreadId,
    result: i64,
    sigpipe: bool,
    producer: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcCompletion, RuntimeError> {
    if sigpipe && super::signal_ingress_producer::HostIngressTarget::from_context(context).is_some()
    {
        producer
            .publish_in_zone_standard(
                context,
                carrick_personality_linux::signal::policy::Signal::PIPE,
            )
            .map_err(|error| {
                RuntimeError::Configuration(format!("native SIGPIPE ingress: {error:?}"))
            })?;
        return Ok(IpcCompletion::from_guest_retval(result));
    }
    Ok(ipc_complete(dispatcher, context, tid, result, sigpipe))
}

/// Decode an [`carrick_el1_abi::ipc::IPC_HANDBACK_NR`] frame: restore the
/// original call in `request` and in the vCPU's `x0`/`x8`, then complete,
/// restart or park the owned operation. Wait-queue snapshots are taken
/// before the operation's readiness is checked, so a park cannot miss a
/// notification in between.
pub(super) fn ipc_handback_route<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    tid: ThreadId,
    engine: &mut E,
    zone_mm: Option<u64>,
    request: &mut SyscallRequest,
    producer: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcHandbackRoute, RuntimeError> {
    let region = host_ipc::host_region().ok_or_else(|| {
        RuntimeError::Configuration("IPC handback without a published IPC window".to_owned())
    })?;
    let (token, op) = host_ipc::take_handback(&region, request.arg(0))
        .map_err(|error| ipc_error("handback names no live operation", error))?;
    request.number = carrick_abi::CanonicalNr(u64::from(op.nr));
    request.native_number = carrick_abi::NativeNr(u64::from(op.nr));
    request.args.0[0] = op.orig_x0;
    engine
        .set_reg(carrick_hal::Reg::X(8), u64::from(op.nr))
        .map_err(|error| ipc_error("restore x8", error))?;
    engine
        .set_reg(carrick_hal::Reg::X(0), op.orig_x0)
        .map_err(|error| ipc_error("restore x0", error))?;
    let object = IpcObjectHandle::from_raw(op.object);
    let snapshots =
        carrick_kernel::el1_zone::zone().map(|zone| host_ipc::lane_snapshots(zone, object));
    let outcome = host_ipc::complete_handback(
        context,
        &region,
        token,
        IpcMmKey(zone_mm.unwrap_or(0)),
        engine,
        None,
        &host_ipc::ZoneHostServices::for_dispatcher(dispatcher)
            .map_err(|error| ipc_error("IPC owner", error))?,
    )
    .map_err(|error| ipc_error("handback completion", error))?;
    restart_with_remaining(engine, Some(request), &outcome)?;
    ipc_route(dispatcher, context, tid, outcome, snapshots, producer)
}

/// Apply the typed replay convention. Retained ppoll completion never
/// rewrites an argument: its snapshot, endpoint and deadline remain owned.
fn restart_with_remaining<E: ThreadedEngine>(
    engine: &mut E,
    request: Option<&mut SyscallRequest>,
    outcome: &host_ipc::IpcHostOutcome,
) -> Result<(), RuntimeError> {
    let mut writes = 0;
    if let Some((ordinal, argument, value)) = outcome.replay_argument() {
        let actual = request.as_ref().map_or_else(
            || engine.get_reg(carrick_hal::Reg::X(8)).unwrap_or(u64::MAX),
            |request| request.number.raw(),
        );
        if actual != ordinal.raw() {
            return Err(ipc_error("replay register convention", (actual, ordinal)));
        }
        engine
            .set_reg(carrick_hal::Reg::X(argument as u32), value)
            .map_err(|error| ipc_error("replay argument", error))?;
        if let Some(request) = request {
            request.args.0[argument] = value;
        }
        writes |= 1 << argument;
    }
    let mut args = [0; 6];
    for (index, argument) in args.iter_mut().enumerate() {
        let Ok(value) = engine.get_reg(carrick_hal::Reg::X(index as u32)) else {
            return Ok(());
        };
        *argument = value;
    }
    let (Ok(nr), Ok(pc)) = (engine.get_reg(carrick_hal::Reg::X(8)), engine.current_pc()) else {
        return Ok(());
    };
    carrick_el1_abi::record_host_ipc_replay(
        engine.mailbox_slot(),
        carrick_abi::CanonicalNr(nr),
        pc,
        args,
        writes,
    );
    Ok(())
}

pub(super) fn ipc_route(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    tid: ThreadId,
    outcome: host_ipc::IpcHostOutcome,
    snapshots: Option<[Option<ObjectWaitSnapshot>; 2]>,
    producer: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcHandbackRoute, RuntimeError> {
    Ok(match outcome {
        host_ipc::IpcHostOutcome::Complete { result, sigpipe } => IpcHandbackRoute::Complete(
            ipc_complete_for_owner(dispatcher, context, tid, result, sigpipe, producer)?,
        ),
        host_ipc::IpcHostOutcome::Restart(_) => IpcHandbackRoute::Restart,
        host_ipc::IpcHostOutcome::OwnerMemory { token, outcome } => {
            let pending = host_ipc::RetainedIpcOperation::new(context.kernel(), token)
                .map_err(|error| ipc_error("retain owner copyout", error))?;
            match (*outcome).into_owner_memory_action() {
                Ok(action) => IpcHandbackRoute::OwnerMemory { pending, action },
                Err(other) => match other.into_owner_cancellation() {
                    Ok(cancellation) => IpcHandbackRoute::Cancelled {
                        pending,
                        cancellation,
                    },
                    Err(unexpected) => {
                        return Err(RuntimeError::Configuration(format!(
                            "unexpected IPC owner-memory outcome: {unexpected:?}"
                        )));
                    }
                },
            }
        }
        host_ipc::IpcHostOutcome::Blocked {
            token,
            object,
            lane,
            deadline,
            ..
        } => {
            let snapshot = snapshots.and_then(|s| s[lane_index(lane)]).ok_or_else(|| {
                RuntimeError::Configuration(
                    "IPC operation must wait but its wait queue is unavailable".to_owned(),
                )
            })?;
            IpcHandbackRoute::Park(IpcPark {
                deadline,
                token,
                object,
                lane,
                snapshot,
            })
        }
    })
}

/// Resume a retained IPC operation after its owner-memory dependency settled
/// and route the resulting host outcome. Shared by HVF (`ThreadRuntimeState::resume_ipc_copyout`)
/// and Soft A64 / shared `drive_ipc_route`.
pub(super) fn resume_ipc_copyout_route<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    this_tid: ThreadId,
    zone_mm: Option<u64>,
    engine: &mut E,
    pending: host_ipc::RetainedIpcOperation,
    external_signals: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcHandbackRoute, RuntimeError> {
    let object = pending
        .object()
        .map_err(|error| ipc_error("retained object", error))?;
    let snapshots =
        carrick_kernel::el1_zone::zone().map(|zone| host_ipc::lane_snapshots(zone, object));
    let outcome = pending
        .resume(context, IpcMmKey(zone_mm.unwrap_or(0)), engine)
        .map_err(|error| ipc_error("resume copyout", error))?;
    ipc_route(
        dispatcher,
        context,
        this_tid,
        outcome,
        snapshots,
        external_signals,
    )
}

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E> {
    pub(super) fn resume_ipc_copyout(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        pending: host_ipc::RetainedIpcOperation,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("IPC copyout lost its context".to_owned())
        })?;
        match resume_ipc_copyout_route(
            &kernel.dispatcher,
            context,
            self.this_tid,
            self.zone_mm,
            engine,
            pending,
            &mut self.external_signals,
        )? {
            IpcHandbackRoute::Complete(outcome) => Ok(outcome.into()),
            IpcHandbackRoute::Park(park) => {
                self.pending_ipc_park = Some(park);
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            IpcHandbackRoute::OwnerMemory { pending, action } => {
                self.pending_ipc_owner = Some(pending);
                Ok(action.into_dispatch_outcome())
            }
            IpcHandbackRoute::Cancelled {
                pending,
                cancellation,
            } => {
                self.pending_ipc_owner = Some(pending);
                Ok(DispatchOutcome::OwnerCancelled(cancellation))
            }
            IpcHandbackRoute::Restart => Err(RuntimeError::Configuration(
                "retained IPC copyout restarted its operation".to_owned(),
            )),
        }
    }
}

/// How attempting to park an IPC operation on a zone wait queue ended.
pub(super) enum IpcRecordParkAttempt {
    Parked {
        state: GuestCpuState,
        record: RecordRef,
        seq: u32,
        deadline: Option<u64>,
    },
    /// Readiness changed between the check and the park: the operation
    /// (token returned) runs again.
    Changed(IpcOpToken),
}

/// How the shared IPC park -> `Changed` -> continue loop settled.
pub(super) enum IpcParkDriveOutcome {
    Parked {
        state: GuestCpuState,
        record: RecordRef,
        seq: u32,
        deadline: Option<u64>,
        request: SyscallRequest,
    },
    Complete(IpcCompletion),
    OwnerMemory {
        pending: host_ipc::RetainedIpcOperation,
        action: carrick_kernel::dispatch::OwnerMemoryAction,
    },
    Cancelled {
        pending: host_ipc::RetainedIpcOperation,
        cancellation: carrick_kernel::kernel::continuation::OwnerWaitCancellation,
    },
}

/// How the shared IPC route + owner-memory orchestration loop settled on
/// either HVF or Soft A64. Every variant carries its immutable architectural
/// completion origin (`NativeOwnerWaitOrigin::HostTrap` vs `HostEl0`).
pub(super) enum IpcDriveOutcome {
    Complete {
        outcome: IpcCompletion,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    },
    Restart,
    IpcParked {
        state: GuestCpuState,
        record: RecordRef,
        seq: u32,
        deadline: Option<u64>,
        request: SyscallRequest,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    },
    OwnerZoneParked {
        state: GuestCpuState,
        record: RecordRef,
        seq: u32,
        pending: host_ipc::RetainedIpcOperation,
        request: SyscallRequest,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    },
    OwnerPhysicalParked {
        wait: super::owner_wait::OwnerWait<OwnerPhysicalDependency, host_ipc::RetainedIpcOperation>,
        request: SyscallRequest,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    },
    Cancelled {
        cancellation: carrick_kernel::kernel::continuation::OwnerWaitCancellation,
        origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    },
}

/// Complete an IPC operation whose engine state sits at EL0 `SVC`
/// (`NativeOwnerWaitOrigin::HostEl0`, never a live mailbox `HostTrap` frame):
/// write `x0` and advance `PC += 4`.
pub(super) fn complete_ipc_el0<E: ThreadedEngine>(
    engine: &mut E,
    outcome: IpcCompletion,
) -> Result<i64, RuntimeError> {
    let value = outcome.guest_retval();
    let pc = engine.current_pc()?;
    engine
        .set_reg(carrick_hal::Reg::X(0), value as u64)
        .map_err(|error| ipc_error("resume x0", error))?;
    engine
        .set_reg(carrick_hal::Reg::Pc, pc.wrapping_add(4))
        .map_err(|error| ipc_error("resume pc", error))?;
    Ok(value)
}

/// Interrupt and retire a non-replayable IPC custody token taken from a
/// terminal zone wait (`ZoneWaitResume::Terminal`), through the HVF
/// `host_ipc::interrupt(..., IpcCause::Control)` path. Replayable
/// `Metadata`/`PreparedEdit`/`AnonymousEdit` tokens own no IPC arena slot.
#[allow(
    dead_code,
    reason = "only the soft A64 carrier (aarch64 Linux builds) calls it outside tests; HVF retires via Active handback. An expect would need a backend cfg, which raises neutral backend_cfg debt (#3734)"
)]
pub(super) fn retire_terminal_custody<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    zone_mm: Option<u64>,
    engine: &mut E,
    custody: Option<carrick_sched_core::object_wait::OperationToken>,
) -> Result<(), RuntimeError> {
    let Some(token) = custody else {
        return Ok(());
    };
    if token.kind().replays_syscall() {
        return Ok(());
    }
    let ipc_token = decode_ipc_custody_token(Some(token))?;
    let region = host_ipc::host_region().ok_or_else(|| {
        RuntimeError::Configuration(
            "terminal IPC custody retire without a published window".to_owned(),
        )
    })?;
    let services = host_ipc::ZoneHostServices::for_dispatcher(dispatcher)
        .map_err(|error| ipc_error("terminal IPC owner", error))?;
    let outcome = host_ipc::interrupt(
        context,
        &region,
        ipc_token,
        IpcMmKey(zone_mm.unwrap_or(0)),
        engine,
        host_ipc::IpcCause::Control,
        &services,
    )
    .map_err(|error| ipc_error("terminal interrupt", error))?;
    match outcome {
        host_ipc::IpcHostOutcome::Blocked { token, .. }
        | host_ipc::IpcHostOutcome::OwnerMemory { token, .. } => {
            host_ipc::finish(&region, token, &services)
                .map_err(|error| ipc_error("terminal finish", error))?;
        }
        host_ipc::IpcHostOutcome::Complete { .. } | host_ipc::IpcHostOutcome::Restart(_) => {}
    }
    Ok(())
}

/// Drive an IPC park -> `Changed` -> `ipc_continue_operation` loop on `engine`
/// without discarding a live mailbox continuation while retrying. Shared by
/// HVF (`ProductionHvpatchLoopJob::ipc_park`), `resume_ipc_operation`, and
/// `drive_ipc_route` (Soft A64 + HVF).
#[expect(
    clippy::too_many_arguments,
    reason = "shared IPC park loop across HVF and Soft A64"
)]
pub(super) fn drive_ipc_park_loop<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    this_tid: ThreadId,
    zone_mm: Option<u64>,
    submission_generation: u64,
    engine: &mut E,
    exit: ZoneExit,
    request: SyscallRequest,
    mut park: IpcPark,
    external_signals: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcParkDriveOutcome, RuntimeError> {
    loop {
        match ipc_park_record(
            context,
            zone_mm,
            submission_generation,
            engine,
            exit,
            request,
            park,
        )? {
            IpcRecordParkAttempt::Parked {
                state,
                record,
                seq,
                deadline,
            } => {
                return Ok(IpcParkDriveOutcome::Parked {
                    state,
                    record,
                    seq,
                    deadline,
                    request,
                });
            }
            IpcRecordParkAttempt::Changed(token) => {
                match ipc_continue_operation(
                    dispatcher,
                    context,
                    this_tid,
                    zone_mm,
                    engine,
                    token,
                    external_signals,
                )? {
                    IpcHandbackRoute::Park(next) => park = next,
                    IpcHandbackRoute::Complete(outcome) => {
                        return Ok(IpcParkDriveOutcome::Complete(outcome));
                    }
                    IpcHandbackRoute::OwnerMemory { pending, action } => {
                        return Ok(IpcParkDriveOutcome::OwnerMemory { pending, action });
                    }
                    IpcHandbackRoute::Cancelled {
                        pending,
                        cancellation,
                    } => {
                        return Ok(IpcParkDriveOutcome::Cancelled {
                            pending,
                            cancellation,
                        });
                    }
                    IpcHandbackRoute::Restart => {
                        return Err(RuntimeError::Configuration(
                            "IPC continuation restarted after taking effect".to_owned(),
                        ));
                    }
                }
            }
        }
    }
}

/// Shared IPC route + owner-memory orchestration state machine for HVF and
/// Soft A64. Preserves `origin` (`HostTrap` vs `HostEl0`) across every
/// supply, park, `Changed` retry, owner-memory zone wait, and physical wait,
/// never discarding a live `HostTrap` mailbox continuation before committing
/// an IPC zone park, and never treating owner-memory contention as fatal.
#[expect(
    clippy::too_many_arguments,
    reason = "shared IPC orchestration loop across HVF and Soft A64"
)]
pub(super) fn drive_ipc_route<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    scheduler: Option<&Arc<carrick_kernel::kernel::Scheduler>>,
    this_tid: ThreadId,
    zone_mm: Option<u64>,
    submission_generation: u64,
    engine: &mut E,
    mut mm_executor: Option<&mut carrick_kernel::dispatch::MmExecutorParticipation>,
    origin: carrick_hal::threaded::NativeOwnerWaitOrigin,
    request: SyscallRequest,
    mut route: IpcHandbackRoute,
    external_signals: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcDriveOutcome, RuntimeError> {
    use carrick_hal::threaded::NativeOwnerWaitOrigin;
    loop {
        match route {
            IpcHandbackRoute::Complete(outcome) => {
                return Ok(IpcDriveOutcome::Complete { outcome, origin });
            }
            IpcHandbackRoute::Restart => return Ok(IpcDriveOutcome::Restart),
            IpcHandbackRoute::Park(park) => {
                let exit = match origin {
                    NativeOwnerWaitOrigin::HostTrap => ZoneExit::Syscall { completed: false },
                    NativeOwnerWaitOrigin::HostEl0 => ZoneExit::El0,
                };
                match drive_ipc_park_loop(
                    dispatcher,
                    context,
                    this_tid,
                    zone_mm,
                    submission_generation,
                    engine,
                    exit,
                    request,
                    park,
                    external_signals,
                )? {
                    IpcParkDriveOutcome::Parked {
                        state,
                        record,
                        seq,
                        deadline,
                        request,
                    } => {
                        return Ok(IpcDriveOutcome::IpcParked {
                            state,
                            record,
                            seq,
                            deadline,
                            request,
                            origin,
                        });
                    }
                    IpcParkDriveOutcome::Complete(outcome) => {
                        return Ok(IpcDriveOutcome::Complete { outcome, origin });
                    }
                    IpcParkDriveOutcome::OwnerMemory { pending, action } => {
                        route = IpcHandbackRoute::OwnerMemory { pending, action };
                    }
                    IpcParkDriveOutcome::Cancelled {
                        pending,
                        cancellation,
                    } => {
                        route = IpcHandbackRoute::Cancelled {
                            pending,
                            cancellation,
                        };
                    }
                }
            }
            IpcHandbackRoute::OwnerMemory {
                pending,
                mut action,
            } => {
                let mut pending = Some(pending);
                route = loop {
                    // An IPC operation records its own progress in its arena
                    // record; no owner-memory action it drives commits a
                    // prefix, so no `owner_read_progress` is owed on any
                    // backend (#3918).
                    debug_assert_eq!(
                        action.committed(),
                        0,
                        "an IPC owner-memory route must not carry a committed prefix"
                    );
                    match action {
                        carrick_kernel::dispatch::OwnerMemoryAction::Supply {
                            request: supply_req,
                            ..
                        } => {
                            let executor = mm_executor.as_deref_mut().ok_or_else(|| {
                                RuntimeError::Configuration(
                                    "IPC owner supply lost MM executor participation".to_owned(),
                                )
                            })?;
                            if let Some(wait) = supply_owner_memory_for_executor(
                                dispatcher, context, executor, engine, supply_req,
                            )? {
                                action = match wait {
                                    super::binding::OwnerSupplyWait::Owner(wait) => {
                                        carrick_kernel::dispatch::OwnerMemoryAction::Wait {
                                            wait,
                                            committed: 0,
                                        }
                                    }
                                    super::binding::OwnerSupplyWait::Physical(wait) => {
                                        carrick_kernel::dispatch::OwnerMemoryAction::PhysicalWait {
                                            wait,
                                            committed: 0,
                                        }
                                    }
                                };
                                continue;
                            }
                            let retained = pending.take().ok_or_else(|| {
                                RuntimeError::Configuration(
                                    "IPC owner supply lost retained operation".to_owned(),
                                )
                            })?;
                            match super::owner_wait::OwnerWait::new((), retained).settle(
                                || {
                                    carrick_kernel::kernel::continuation::owner_wait_cancellation(
                                        context,
                                    )
                                },
                                |()| true,
                            ) {
                                super::owner_wait::Settlement::Resume(retained) => {
                                    break resume_ipc_copyout_route(
                                        dispatcher,
                                        context,
                                        this_tid,
                                        zone_mm,
                                        engine,
                                        retained,
                                        external_signals,
                                    )?;
                                }
                                super::owner_wait::Settlement::Cancelled(cancellation) => {
                                    return Ok(IpcDriveOutcome::Cancelled {
                                        cancellation,
                                        origin,
                                    });
                                }
                                super::owner_wait::Settlement::Waiting(_) => {
                                    return Err(RuntimeError::Configuration(
                                        "ready IPC owner supply did not settle".to_owned(),
                                    ));
                                }
                            }
                        }
                        carrick_kernel::dispatch::OwnerMemoryAction::Wait { wait, .. } => {
                            let exit = match origin {
                                NativeOwnerWaitOrigin::HostTrap => {
                                    ZoneExit::Syscall { completed: true }
                                }
                                NativeOwnerWaitOrigin::HostEl0 => ZoneExit::El0,
                            };
                            match enroll_owner_memory_zone_record(
                                context,
                                zone_mm,
                                submission_generation,
                                engine,
                                Some(exit),
                                wait,
                                false,
                            )? {
                                OwnerZoneParkAttempt::Parked {
                                    state: Some(state),
                                    record,
                                    seq,
                                } => {
                                    let retained = pending.take().ok_or_else(|| {
                                        RuntimeError::Configuration(
                                            "IPC owner zone park lost retained operation"
                                                .to_owned(),
                                        )
                                    })?;
                                    return Ok(IpcDriveOutcome::OwnerZoneParked {
                                        state,
                                        record,
                                        seq,
                                        pending: retained,
                                        request,
                                        origin,
                                    });
                                }
                                OwnerZoneParkAttempt::Parked { state: None, .. } => {
                                    return Err(RuntimeError::Configuration(
                                        "IPC owner zone park lost CPU snapshot".to_owned(),
                                    ));
                                }
                                OwnerZoneParkAttempt::Ready { .. } => {
                                    let retained = pending.take().ok_or_else(|| {
                                        RuntimeError::Configuration(
                                            "IPC owner wait retry lost retained operation"
                                                .to_owned(),
                                        )
                                    })?;
                                    match super::owner_wait::OwnerWait::new((), retained).settle(
                                        || {
                                            carrick_kernel::kernel::continuation::owner_wait_cancellation(
                                                context,
                                            )
                                        },
                                        |()| true,
                                    ) {
                                        super::owner_wait::Settlement::Resume(retained) => {
                                            break resume_ipc_copyout_route(
                                                dispatcher,
                                                context,
                                                this_tid,
                                                zone_mm,
                                                engine,
                                                retained,
                                                external_signals,
                                            )?;
                                        }
                                        super::owner_wait::Settlement::Cancelled(cancellation) => {
                                            return Ok(IpcDriveOutcome::Cancelled {
                                                cancellation,
                                                origin,
                                            });
                                        }
                                        super::owner_wait::Settlement::Waiting(_) => {
                                            return Err(RuntimeError::Configuration(
                                                "ready IPC owner wait did not settle".to_owned(),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        carrick_kernel::dispatch::OwnerMemoryAction::PhysicalWait {
                            wait, ..
                        } => {
                            let scheduler = scheduler.ok_or_else(|| {
                                RuntimeError::Configuration(
                                    "IPC physical owner wait lost scheduler".to_owned(),
                                )
                            })?;
                            let retained = pending.take().ok_or_else(|| {
                                RuntimeError::Configuration(
                                    "IPC physical wait lost retained operation".to_owned(),
                                )
                            })?;
                            let (owner_wait, ready_at_enrollment) = enroll_owner_physical_wait(
                                context,
                                Arc::clone(scheduler),
                                wait,
                                retained,
                            );
                            match owner_wait.settle(
                                || {
                                    carrick_kernel::kernel::continuation::owner_wait_cancellation(
                                        context,
                                    )
                                },
                                |(wait, _)| ready_at_enrollment || wait.0.is_ready(),
                            ) {
                                super::owner_wait::Settlement::Cancelled(cancellation) => {
                                    return Ok(IpcDriveOutcome::Cancelled {
                                        cancellation,
                                        origin,
                                    });
                                }
                                super::owner_wait::Settlement::Waiting(wait) => {
                                    return Ok(IpcDriveOutcome::OwnerPhysicalParked {
                                        wait,
                                        request,
                                        origin,
                                    });
                                }
                                super::owner_wait::Settlement::Resume(retained) => {
                                    break resume_ipc_copyout_route(
                                        dispatcher,
                                        context,
                                        this_tid,
                                        zone_mm,
                                        engine,
                                        retained,
                                        external_signals,
                                    )?;
                                }
                            }
                        }
                    }
                };
                if matches!(route, IpcHandbackRoute::Restart) {
                    return Err(RuntimeError::Configuration(
                        "retained IPC copyout restarted its operation".to_owned(),
                    ));
                }
            }
            IpcHandbackRoute::Cancelled {
                pending,
                cancellation,
            } => {
                // Keep main's existing drive_ipc_route refusal for an
                // immediate OwnerCancelled copyout refusal while releasing its
                // retained IPC operation.
                drop(pending);
                return Err(RuntimeError::Configuration(format!(
                    "unexpected IPC owner-memory outcome: {:?}",
                    DispatchOutcome::OwnerCancelled(cancellation)
                )));
            }
        }
    }
}

/// How a resumed zone-parked IPC operation settled on either HVF or Soft A64.
pub(super) enum IpcResumeOutcome {
    /// The operation finished (`Complete` wrote `x0` and advanced `pc += 4`)
    /// or needs syscall restart (`Restart` kept `pc` at `SVC` with original regs).
    Ready,
    /// The operation's host copy needs owner memory supply or wait before continuing.
    OwnerMemory {
        request: SyscallRequest,
        pending: host_ipc::RetainedIpcOperation,
        action: carrick_kernel::dispatch::OwnerMemoryAction,
    },
    /// Effect admission refused with `OwnerCancelled`; retain the exact IPC
    /// operation so HVF's handler releases its pin before native exit.
    Cancelled {
        request: SyscallRequest,
        pending: host_ipc::RetainedIpcOperation,
        cancellation: carrick_kernel::kernel::continuation::OwnerWaitCancellation,
    },
    /// The operation re-parked on the zone wait queue in `record`.
    Parked {
        state: GuestCpuState,
        record: RecordRef,
        seq: u32,
        deadline: Option<u64>,
        request: SyscallRequest,
    },
}

/// Park `context`'s thread on the object wait queue of an IPC operation
/// the host could not finish: the record holds the thread at its `SVC` with
/// the original registers (`request`) and owns the operation token, so an
/// in-guest wake resumes it in EL1 (the adapter takes the token before any fd
/// lookup) and a host claim resumes it through [`resume_ipc_operation`].
pub(super) fn ipc_park_record<E: ThreadedEngine>(
    context: &carrick_kernel::kernel::KernelContext,
    zone_mm: Option<u64>,
    submission_generation: u64,
    engine: &mut E,
    exit: ZoneExit,
    request: SyscallRequest,
    park: IpcPark,
) -> Result<IpcRecordParkAttempt, RuntimeError> {
    let Some((zone, mm)) = zone_for(zone_mm) else {
        return Err(RuntimeError::Configuration(
            "IPC park without in-guest zone tables".to_owned(),
        ));
    };
    let linux_tid = context.thread().key().tid;
    let identity = ThreadIdentity {
        tid: carrick_el1_abi::El1TaskId::from_linux_tid(linux_tid.raw()).raw(),
        serial: context.thread().key().serial.raw(),
        mm,
        file_table: context.resources().files().id().raw(),
        generation: submission_generation,
        affinity_source: context.thread().control_slot().affinity_source(),
        affinity: context.thread().affinity().words()[0],
        lifecycle_page: 0,
        control_slot: 0,
    };
    let state = engine.snapshot_guest_state_for_publication()?;
    // Resume at the SVC with the original call's registers.
    let mut ctx = zone_ctx_from_state(&state, exit)?;
    ctx.native.x[0] = request.args.0[0];
    ctx.native.x[8] = request.number.raw();
    let key = host_ipc::wait_key(park.object, park.lane)
        .ok_or_else(|| ipc_error("wait key", park.object))?;
    let deadline = park.deadline;
    let parked = {
        let guard = zone
            .object_wait(key, &HostLockWait, &|owned| {
                carrick_sched_core::LockWait::complete_object_wake(
                    &carrick_kernel::el1_zone::HostLockWait,
                    owned.zone(),
                    owned,
                )
            })
            .map_err(|error| ipc_error("wait queue", error))?;
        let record = zone
            .alloc_record(identity)
            .map_err(|error| ipc_error("park record", error))?;
        // SAFETY: freshly allocated and not yet published.
        unsafe { *zone.record(record).ctx_mut() = parked_context(&ctx, &state, identity)? };
        let token = host_ipc::to_sched_token(park.token)
            .map_err(|_| RuntimeError::Configuration("IPC token conversion".to_owned()))?;
        // The park's sequence (the same one `park` publishes).
        let seq = zone.next_seq(record);
        match guard.park_until(park.snapshot, record, token, deadline.unwrap_or(0)) {
            Ok(()) => Ok((record, seq)),
            Err((error, token)) => {
                zone.free_record(record);
                Err((error, token))
            }
        }
    };
    match parked {
        Ok((record, seq)) => {
            zone.counters
                .host_parks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(IpcRecordParkAttempt::Parked {
                state,
                record: zone.record_ref(record),
                seq,
                deadline,
            })
        }
        Err((host_ipc::ObjectWaitError::Changed, token)) => {
            let token = host_ipc::from_sched_token(token)
                .ok_or_else(|| RuntimeError::Configuration("IPC token conversion".to_owned()))?;
            Ok(IpcRecordParkAttempt::Changed(token))
        }
        Err((error, _token)) => Err(ipc_error("park refused", error)),
    }
}

/// Run the owned IPC operation again on the host (no signal is pending at
/// this boundary), with fresh wait snapshots taken before the check.
pub(super) fn ipc_continue_operation<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    this_tid: ThreadId,
    zone_mm: Option<u64>,
    engine: &mut E,
    token: IpcOpToken,
    external_signals: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcHandbackRoute, RuntimeError> {
    let region = host_ipc::host_region().ok_or_else(|| {
        RuntimeError::Configuration("IPC continuation without a published window".to_owned())
    })?;
    let op = region
        .operation(&token)
        .map_err(|error| ipc_error("continuation", error))?;
    let object = IpcObjectHandle::from_raw(op.object);
    let snapshots =
        carrick_kernel::el1_zone::zone().map(|zone| host_ipc::lane_snapshots(zone, object));
    let outcome = host_ipc::complete_handback(
        context,
        &region,
        token,
        IpcMmKey(zone_mm.unwrap_or(0)),
        engine,
        None,
        &host_ipc::ZoneHostServices::for_dispatcher(dispatcher)
            .map_err(|error| ipc_error("IPC owner", error))?,
    )
    .map_err(|error| ipc_error("continuation", error))?;
    // Only epoll authorizes an argument rewrite; ppoll retains its operation.
    restart_with_remaining(engine, None, &outcome)?;
    ipc_route(
        dispatcher,
        context,
        this_tid,
        outcome,
        snapshots,
        external_signals,
    )
}

/// Decode a handed-back zone record's scheduler token as an owned IPC
/// operation token. Shared by HVF and Soft A64 `ZoneWaitEnding::Custody`.
pub(super) fn decode_ipc_custody_token(
    taken: Option<carrick_sched_core::object_wait::OperationToken>,
) -> Result<IpcOpToken, RuntimeError> {
    taken.and_then(host_ipc::from_sched_token).ok_or_else(|| {
        RuntimeError::Configuration("EL1 zone resume: IPC operation token is not ours".to_owned())
    })
}

/// A zone record holding an IPC operation was loaded onto `engine` (the
/// thread is at its `SVC` with the original registers): decide the operation
/// by how the wait ended. Shared by HVF (`ProductionHvpatchLoopJob`) and
/// Soft A64 (`SoftA64ExitService`).
#[expect(
    clippy::too_many_arguments,
    reason = "shared IPC custody resume across HVF and Soft A64 lanes"
)]
pub(super) fn resume_ipc_operation<E: ThreadedEngine>(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    this_tid: ThreadId,
    zone_mm: Option<u64>,
    submission_generation: u64,
    engine: &mut E,
    mm_executor: &mut carrick_kernel::dispatch::MmExecutorParticipation,
    handback: Option<Handback>,
    token: IpcOpToken,
    reserved: Option<&carrick_kernel::kernel::continuation::ReservedSignal>,
    external_signals: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<IpcResumeOutcome, RuntimeError> {
    let region = host_ipc::host_region().ok_or_else(|| {
        RuntimeError::Configuration("IPC resume without a published window".to_owned())
    })?;
    // The resumed operation copies into the guest buffer without
    // passing syscall entry again; EL1 work this MM published while it
    // was parked is settled first, as at syscall entry.
    signal::settle_guest_work_before_host_copy(dispatcher, engine, mm_executor)?;
    let mut op = region
        .operation(&token)
        .map_err(|error| ipc_error("resume", error))?;
    let request = SyscallRequest::new(
        u64::from(op.nr),
        carrick_observability::compat::SyscallArgs([
            op.orig_x0,
            engine.get_reg(carrick_hal::Reg::X(1)).unwrap_or(0),
            engine.get_reg(carrick_hal::Reg::X(2)).unwrap_or(0),
            engine.get_reg(carrick_hal::Reg::X(3)).unwrap_or(0),
            engine.get_reg(carrick_hal::Reg::X(4)).unwrap_or(0),
            engine.get_reg(carrick_hal::Reg::X(5)).unwrap_or(0),
        ]),
    );
    let job_control_stopped = context
        .kernel()
        .task_is_job_control_stopped(context.task().key().id);
    let cause = match handback {
        Some(kind @ (Handback::Signal | Handback::GroupStop)) => Some(match reserved {
            // What the signal will do decides the interruption: a handler
            // (its SA_RESTART), a default stop (man 7 signal: some calls
            // fail with EINTR after SIGCONT, others continue), or nothing.
            Some(signal) => {
                let action = signal.action();
                ipc_signal_cause(
                    kind,
                    carrick_kernel::kernel::evaluate_signal_delivery_action(
                        signal.signum(),
                        action,
                    ),
                    action.sa_flags & carrick_abi::LINUX_SA_RESTART != 0,
                )
            }
            None if handback == Some(Handback::GroupStop) => host_ipc::IpcCause::Stop,
            None => host_ipc::IpcCause::Signal { restart: false },
        }),
        // The deadline of a timed park (an epoll wait) the host kept
        // after it settled the slot.
        Some(Handback::Timeout) => Some(host_ipc::IpcCause::Timeout),
        // A control quantum for a job-control stop is a stop; the rest
        // (exec/exit drain, quiesce) never interrupt a call.
        Some(Handback::Control) if job_control_stopped => Some(host_ipc::IpcCause::Stop),
        Some(Handback::Control | Handback::Cancelled) => Some(host_ipc::IpcCause::Control),
        Some(Handback::Woken | Handback::Resumed) => None,
        Some(Handback::Service) | None => {
            return Err(RuntimeError::Configuration(format!(
                "IPC resume with handback {handback:?}"
            )));
        }
    };
    let route = match cause {
        Some(cause) => {
            let snapshots = carrick_kernel::el1_zone::zone()
                .map(|zone| host_ipc::lane_snapshots(zone, IpcObjectHandle::from_raw(op.object)));
            let outcome = host_ipc::interrupt(
                context,
                &region,
                token,
                IpcMmKey(zone_mm.unwrap_or(0)),
                engine,
                cause,
                &host_ipc::ZoneHostServices::for_dispatcher(dispatcher)
                    .map_err(|error| ipc_error("IPC owner", error))?,
            )
            .map_err(|error| ipc_error("interrupt", error))?;
            restart_with_remaining(engine, None, &outcome)?;
            ipc_route(
                dispatcher,
                context,
                this_tid,
                outcome,
                snapshots,
                external_signals,
            )?
        }
        None => {
            // Readiness changed: continue the owned operation here.
            op.handback = carrick_el1_abi::ipc::IpcHandback::Continue;
            region
                .update_operation(&token, op)
                .map_err(|error| ipc_error("resume", error))?;
            ipc_continue_operation(
                dispatcher,
                context,
                this_tid,
                zone_mm,
                engine,
                token,
                external_signals,
            )?
        }
    };
    match route {
        IpcHandbackRoute::Complete(outcome) => {
            complete_ipc_el0(engine, outcome)?;
            Ok(IpcResumeOutcome::Ready)
        }
        IpcHandbackRoute::OwnerMemory { pending, action } => Ok(IpcResumeOutcome::OwnerMemory {
            request,
            pending,
            action,
        }),
        IpcHandbackRoute::Cancelled {
            pending,
            cancellation,
        } => Ok(IpcResumeOutcome::Cancelled {
            request,
            pending,
            cancellation,
        }),
        // At the SVC with the original registers: the call runs
        // again after any handler (it took no effect).
        IpcHandbackRoute::Restart => Ok(IpcResumeOutcome::Ready),
        IpcHandbackRoute::Park(park) => match drive_ipc_park_loop(
            dispatcher,
            context,
            this_tid,
            zone_mm,
            submission_generation,
            engine,
            ZoneExit::El0,
            request,
            park,
            external_signals,
        )? {
            IpcParkDriveOutcome::Complete(outcome) => {
                complete_ipc_el0(engine, outcome)?;
                Ok(IpcResumeOutcome::Ready)
            }
            IpcParkDriveOutcome::OwnerMemory { pending, action } => {
                Ok(IpcResumeOutcome::OwnerMemory {
                    request,
                    pending,
                    action,
                })
            }
            IpcParkDriveOutcome::Cancelled {
                pending,
                cancellation,
            } => Ok(IpcResumeOutcome::Cancelled {
                request,
                pending,
                cancellation,
            }),
            IpcParkDriveOutcome::Parked {
                state,
                record,
                seq,
                deadline,
                request,
            } => Ok(IpcResumeOutcome::Parked {
                state,
                record,
                seq,
                deadline,
                request,
            }),
        },
    }
}

impl<E: ThreadedEngine + 'static> ProductionHvpatchLoopJob<E>
where
    E::SiblingSpec: 'static,
{
    fn settle_ipc_park(
        &mut self,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        state: GuestCpuState,
        record: RecordRef,
        seq: u32,
        deadline: Option<u64>,
        request: SyscallRequest,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        self.settle_into_zone(
            control,
            continuation::quantum::ZoneSave {
                base: state,
                record,
                origin: executor::residency::ZoneResumeOrigin::GuestRecord,
            },
            seq,
            ZoneWaitPolicy::Ordinary(deadline.map(until_deadline)),
            request,
        )
    }

    /// The handback's operation must wait: park it through the shared
    /// [`drive_ipc_park_loop`]; a readiness change before the park runs it
    /// again (completing the syscall if it can).
    pub(super) fn ipc_park(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        park: IpcPark,
    ) -> Result<executor::ExecutorExit, ProductionHvpatchPollError> {
        let (exit, request) = match self.state.ipc_user_return.take() {
            Some(request) => (ZoneExit::El0, request),
            None => (
                ZoneExit::Syscall { completed: false },
                self.state
                    .syscall_completion
                    .guest("IPC park lost its prepared completion token")?
                    .syscall()
                    .request,
            ),
        };
        let context = self
            .kernel
            .dispatcher
            .capture_kernel_context(self.state.linux_tid)
            .map_err(|error| ipc_error("park context", error))?;
        let generation = control
            .current_submission_key()
            .map(|(_, generation)| generation.raw())
            .unwrap_or(0);
        match drive_ipc_park_loop(
            &self.kernel.dispatcher,
            &context,
            self.state.this_tid,
            self.state.zone_mm,
            generation,
            engine,
            exit,
            request,
            park,
            &mut self.state.external_signals,
        )? {
            IpcParkDriveOutcome::Parked {
                state,
                record,
                seq,
                deadline,
                request,
            } => {
                if matches!(exit, ZoneExit::Syscall { .. }) {
                    engine.discard_terminal_syscall_continuation()?;
                    self.state.retire_syscall()?;
                }
                self.settle_ipc_park(control, state, record, seq, deadline, request)
            }
            IpcParkDriveOutcome::Complete(outcome) => {
                if matches!(exit, ZoneExit::El0) {
                    self.state.ipc_user_return = Some(request);
                }
                self.route_outcome(engine, control, frame, outcome.into())
            }
            IpcParkDriveOutcome::OwnerMemory { pending, action } => {
                if matches!(exit, ZoneExit::El0) {
                    self.state.ipc_user_return = Some(request);
                }
                self.state.pending_ipc_owner = Some(pending);
                self.route_outcome(engine, control, frame, action.into_dispatch_outcome())
            }
            IpcParkDriveOutcome::Cancelled {
                pending,
                cancellation,
            } => {
                if matches!(exit, ZoneExit::El0) {
                    self.state.ipc_user_return = Some(request);
                }
                self.state.pending_ipc_owner = Some(pending);
                self.route_outcome(
                    engine,
                    control,
                    frame,
                    DispatchOutcome::OwnerCancelled(cancellation),
                )
            }
        }
    }

    /// A zone record holding an IPC operation was loaded from its record
    /// (the thread is at its SVC with the original registers): decide the
    /// operation by how the wait ended. `Some(exit)`: it parked again or
    /// completed through owner-memory orchestration.
    fn resume_ipc_operation(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        handback: Option<Handback>,
        token: IpcOpToken,
        reserved: Option<&carrick_kernel::kernel::continuation::ReservedSignal>,
    ) -> Result<Option<executor::ExecutorExit>, ProductionHvpatchPollError> {
        let context = self
            .kernel
            .dispatcher
            .capture_kernel_context(self.state.linux_tid)
            .map_err(|error| ipc_error("resume context", error))?;
        let mm_executor = self.state.guest_execution.as_mut().ok_or_else(|| {
            RuntimeError::Configuration("IPC resume without MM executor participation".to_owned())
        })?;
        let generation = control
            .current_submission_key()
            .map(|(_, generation)| generation.raw())
            .unwrap_or(0);
        match resume_ipc_operation(
            &self.kernel.dispatcher,
            &context,
            self.state.this_tid,
            self.state.zone_mm,
            generation,
            engine,
            mm_executor,
            handback,
            token,
            reserved,
            &mut self.state.external_signals,
        )? {
            IpcResumeOutcome::Ready => Ok(None),
            IpcResumeOutcome::OwnerMemory {
                request,
                pending,
                action,
            } => {
                let scheduler = self
                    .kernel
                    .hvpatch_runtime
                    .as_ref()
                    .map(|runtime| runtime.continuation_services(context.kernel()).0);
                let frame = carrick_hal::RawSyscall {
                    current_guest_sp: None,
                    number: request.number,
                    args: request.args.0,
                    guest_abi: request.guest_abi,
                    native_number: request.native_number,
                };
                let driven = drive_ipc_route(
                    &self.kernel.dispatcher,
                    &context,
                    scheduler.as_ref(),
                    self.state.this_tid,
                    self.state.zone_mm,
                    generation,
                    engine,
                    self.state.guest_execution.as_mut(),
                    carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
                    request,
                    IpcHandbackRoute::OwnerMemory { pending, action },
                    &mut self.state.external_signals,
                )?;
                match driven {
                    IpcDriveOutcome::Complete { outcome, origin } => {
                        if origin == carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0 {
                            self.state.ipc_user_return = Some(request);
                        }
                        self.route_outcome(engine, control, frame, outcome.into())
                            .map(Some)
                    }
                    IpcDriveOutcome::Restart => Ok(None),
                    IpcDriveOutcome::IpcParked {
                        state,
                        record,
                        seq,
                        deadline,
                        request,
                        origin,
                    } => {
                        if origin == carrick_hal::threaded::NativeOwnerWaitOrigin::HostTrap {
                            engine.discard_terminal_syscall_continuation()?;
                            self.state.retire_syscall()?;
                        }
                        self.settle_ipc_park(control, state, record, seq, deadline, request)
                            .map(Some)
                    }
                    IpcDriveOutcome::OwnerZoneParked {
                        state,
                        record,
                        seq,
                        pending,
                        request,
                        origin,
                    } => {
                        self.state.ipc_user_return = Some(request);
                        let resume = OwnedSyscallResume::Ipc(pending);
                        let exit = self.settle_into_zone(
                            control,
                            continuation::quantum::ZoneSave {
                                base: state,
                                record,
                                origin: executor::residency::ZoneResumeOrigin::HostEl0,
                            },
                            seq,
                            ZoneWaitPolicy::for_owner_resume(&resume),
                            request,
                        )?;
                        self.phase = HvpatchProductionPhase::ResumeOwnerZone {
                            frame,
                            resume,
                            origin,
                        };
                        Ok(Some(exit))
                    }
                    IpcDriveOutcome::OwnerPhysicalParked {
                        wait,
                        request,
                        origin,
                    } => {
                        self.state.ipc_user_return = Some(request);
                        self.phase = HvpatchProductionPhase::ResumeOwnerPhysical(
                            super::binding::OwnerPhysicalResume::new(
                                origin,
                                frame,
                                wait.map_resume(OwnedSyscallResume::Ipc),
                            ),
                        );
                        Ok(Some(self.suspend(
                            HvpatchLoopSuspension::BlockedContinuation,
                            executor::ExecutorExit::Blocked(
                                carrick_kernel::kernel::objects::BlockedReason::HostWait,
                            ),
                        )))
                    }
                    IpcDriveOutcome::Cancelled {
                        cancellation,
                        origin,
                    } => {
                        self.state.ipc_user_return = Some(request);
                        self.finish_owner_cancellation(engine, control, frame, cancellation, origin)
                            .map(Some)
                    }
                }
            }
            IpcResumeOutcome::Cancelled {
                request,
                pending,
                cancellation,
            } => {
                let scheduler = self
                    .kernel
                    .hvpatch_runtime
                    .as_ref()
                    .map(|runtime| runtime.continuation_services(context.kernel()).0);
                drive_ipc_route(
                    &self.kernel.dispatcher,
                    &context,
                    scheduler.as_ref(),
                    self.state.this_tid,
                    self.state.zone_mm,
                    generation,
                    engine,
                    self.state.guest_execution.as_mut(),
                    carrick_hal::threaded::NativeOwnerWaitOrigin::HostEl0,
                    request,
                    IpcHandbackRoute::Cancelled {
                        pending,
                        cancellation,
                    },
                    &mut self.state.external_signals,
                )?;
                Err(RuntimeError::Configuration(
                    "cancelled IPC resume unexpectedly completed in drive_ipc_route".to_owned(),
                )
                .into())
            }
            IpcResumeOutcome::Parked {
                state,
                record,
                seq,
                deadline,
                request,
            } => self
                .settle_ipc_park(control, state, record, seq, deadline, request)
                .map(Some),
        }
    }
}

/// Preserve a caught handler's policy without losing the owned stop reason.
fn ipc_signal_cause(
    handback: Handback,
    action: carrick_kernel::kernel::SignalDeliveryAction,
    restart: bool,
) -> host_ipc::IpcCause {
    use carrick_kernel::kernel::SignalDeliveryAction;
    match action {
        SignalDeliveryAction::Handler { .. } => host_ipc::IpcCause::Signal { restart },
        SignalDeliveryAction::Stop => host_ipc::IpcCause::Stop,
        SignalDeliveryAction::Ignore if handback == Handback::GroupStop => host_ipc::IpcCause::Stop,
        SignalDeliveryAction::Ignore => host_ipc::IpcCause::Control,
        SignalDeliveryAction::Terminate => host_ipc::IpcCause::Signal { restart: false },
    }
}

#[cfg(test)]
mod ipc_tests {
    //! Host-level bindings for kernel.el1.ipc-continuation at the runtime
    //! boundary: syscall results, SIGPIPE, and the park decision.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use carrick_el1_abi::ipc::{EventMode, IpcOperation, IpcRegion};
    use carrick_kernel::dispatch::SyscallDispatcher;
    use std::alloc::Layout;

    #[test]
    fn parked_arm_context_keeps_root_generation_not_execution_generation() {
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x100)
        else {
            unreachable!();
        };
        let mut cpu = (*cpu).clone();
        cpu.ttbr0 = 0x10000;
        cpu.asid_generation = 101;
        let state = GuestCpuState::from_aarch64_v1(cpu);
        let identity = ThreadIdentity {
            tid: 41,
            serial: 101,
            mm: 1,
            file_table: 5,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let parked = parked_context(&Aarch64ParkedContext::ZERO, &state, identity).unwrap();
        assert_eq!(parked.generation(), 101);
    }

    /// A thread the host takes off its vCPU is parked with where its PC sits
    /// (#2900): only a completed call resumes after its `SVC`. A call rewound
    /// to re-issue it is on its `SVC` and an EL0 stop is at its resume
    /// point, so a later rerun rewinds the first once and the second never.
    #[test]
    fn zone_parks_each_exit_with_its_syscall_position() {
        use carrick_sched_core::SavedSyscallPc::{AfterSyscall, AtSyscall};
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x100)
        else {
            unreachable!();
        };
        let mut cpu = (*cpu).clone();
        cpu.ttbr0 = 0x10000;
        cpu.asid_generation = 101;
        cpu.trap_pc = 0x8000;
        cpu.trap_pstate = 0;
        cpu.syscall_continuation = Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
            sequence: 1,
            state: 1,
            trap_kind: 1,
            response_action: 0,
            flags: 0,
            native_nr: 63,
            args: [7, 0, 0, 0, 0, 0],
            x8: 63,
            resume_pc: 0x4004,
            spsr: 0,
            fp: 0,
            lr: 0,
            sp: 0x7000,
            esr: 0x15 << 26,
            return_value: 0,
            resume_x16: 0,
            resume_x17: 0,
        });
        let state = GuestCpuState::from_aarch64_v1(cpu);
        let identity = ThreadIdentity {
            tid: 41,
            serial: 101,
            mm: 1,
            file_table: 5,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        for (exit, expected, rerun) in [
            (
                ZoneExit::Syscall { completed: true },
                (0x4004, Some(AfterSyscall)),
                0x4000,
            ),
            (
                ZoneExit::Syscall { completed: false },
                (0x4000, Some(AtSyscall)),
                0x4000,
            ),
            (ZoneExit::El0, (0x8000, Some(AtSyscall)), 0x8000),
        ] {
            let saved = zone_ctx_from_state(&state, exit).unwrap();
            let parked = parked_context(&saved, &state, identity).unwrap();
            assert_eq!(
                (parked.native.pc, parked.saved_syscall_pc()),
                expected,
                "{exit:?}"
            );
            assert_eq!(
                parked.saved_syscall_pc().and_then(|position| position
                    .syscall_instruction(parked.native.pc, carrick_guest_arch::AARCH64_SVC_LEN)),
                Some(rerun),
                "{exit:?}: a rerun rewinds at most once"
            );
        }
    }

    #[test]
    fn ignored_signal_preserves_zone_group_stop_interruption() {
        use carrick_kernel::kernel::SignalDeliveryAction;
        assert_eq!(
            ipc_signal_cause(Handback::GroupStop, SignalDeliveryAction::Ignore, false),
            host_ipc::IpcCause::Stop,
        );
        assert_eq!(
            ipc_signal_cause(Handback::Signal, SignalDeliveryAction::Ignore, false),
            host_ipc::IpcCause::Control,
        );
        for restart in [false, true] {
            assert_eq!(
                ipc_signal_cause(
                    Handback::GroupStop,
                    SignalDeliveryAction::Handler { address: 0x1000 },
                    restart,
                ),
                host_ipc::IpcCause::Signal { restart },
            );
        }
    }

    #[test]
    fn ppoll_host_replay_never_writes_signal_mask_or_timespec_arguments() {
        let mut engine = super::super::tests::CrashCaptureTestEngine::default();
        let args = [0x4000, 1, 0x5000, 0, 8, 0];
        let mut request = SyscallRequest::new(73, carrick_observability::compat::SyscallArgs(args));
        let region = region();
        let token = region.begin_operation(IpcOperation::EMPTY).unwrap();
        let outcome = host_ipc::IpcHostOutcome::Blocked {
            token,
            object: IpcObjectHandle::from_raw(IpcOperation::EMPTY.object),
            lane: WaitFor::Readable,
            deadline: Some(5_000_000_000),
            x0: args[0],
            nr: 73,
        };
        restart_with_remaining(&mut engine, Some(&mut request), &outcome).unwrap();
        assert!(engine.written_registers.is_empty());
        assert_eq!(request.args.0, args);
        restart_with_remaining(&mut engine, None, &outcome).unwrap();
        assert!(engine.written_registers.is_empty());
        let host_ipc::IpcHostOutcome::Blocked { token, .. } = outcome else {
            unreachable!()
        };
        region.finish_operation(token, || {}).unwrap();
    }

    #[test]
    fn epoll_replay_convention_cannot_be_applied_to_ppoll() {
        let mut engine = super::super::tests::CrashCaptureTestEngine::default();
        let mut request =
            SyscallRequest::new(73, carrick_observability::compat::SyscallArgs([0; 6]));
        let outcome = host_ipc::IpcHostOutcome::Restart(host_ipc::IpcRestart::EpollPwait {
            x0: 3,
            timeout_ms: 4999,
        });
        assert!(restart_with_remaining(&mut engine, Some(&mut request), &outcome).is_err());
        assert!(engine.written_registers.is_empty());
        request.number = carrick_abi::CanonicalNr(22);
        restart_with_remaining(&mut engine, Some(&mut request), &outcome).unwrap();
        assert_eq!(request.args.0[3], 4999);
        assert_eq!(engine.written_registers, [(carrick_hal::Reg::X(3), 4999)]);
    }

    /// #4000: the IPC step completes the original call at `svc #0` with
    /// exactly its typed result. An errno and a high-bit value both reach
    /// `x0` unchanged and the PC steps past the `svc`; no result becomes `0`
    /// (the removed `_ => 0` arm). The decoder's errno window edges stay
    /// exact: `-4095` is an errno, `-4096` a value.
    #[test]
    fn complete_ipc_el0_writes_the_typed_result_word_and_steps_past_svc() {
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x100)
        else {
            unreachable!();
        };
        let svc_pc = 0x0000_7f3a_c0de_1004;
        let mut cpu = (*cpu).clone();
        cpu.pc = svc_pc;
        let state = GuestCpuState::Aarch64V1(std::sync::Arc::new(cpu));
        let cases = [
            (IpcCompletion::Errno(carrick_abi::LINUX_EAGAIN), -11_i64),
            (IpcCompletion::Returned(0x1_0000_0006), 0x1_0000_0006),
            (IpcCompletion::Errno(carrick_abi::LINUX_EPIPE), -32),
        ];
        for (completion, word) in cases {
            let mut engine = super::super::tests::CrashCaptureTestEngine {
                snapshot_cpu: Some(state.clone()),
                ..Default::default()
            };
            assert_eq!(complete_ipc_el0(&mut engine, completion).unwrap(), word);
            assert_eq!(
                engine.written_registers,
                [
                    (carrick_hal::Reg::X(0), word as u64),
                    (carrick_hal::Reg::Pc, svc_pc + 4),
                ],
                "{completion:?}"
            );
        }
        assert_eq!(
            IpcCompletion::from_guest_retval(-4095),
            IpcCompletion::Errno(carrick_abi::LinuxErrno::new(4095))
        );
        assert_eq!(
            IpcCompletion::from_guest_retval(-4096),
            IpcCompletion::Returned(-4096)
        );
        assert_eq!(
            IpcCompletion::from_guest_retval(0x1_0000_0006),
            IpcCompletion::Returned(0x1_0000_0006)
        );
        // Callers that still route a `DispatchOutcome` (the HVF prepared
        // outcome, the soft A64 HostTrap settle) convert one to one.
        assert_eq!(
            DispatchOutcome::from(IpcCompletion::Errno(carrick_abi::LINUX_EAGAIN)),
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EAGAIN
            }
        );
        assert_eq!(
            DispatchOutcome::from(IpcCompletion::Returned(0x1_0000_0006)),
            DispatchOutcome::Returned {
                value: 0x1_0000_0006
            }
        );
    }

    fn dispatcher_and_context() -> (
        SyscallDispatcher,
        carrick_kernel::kernel::KernelContext,
        ThreadId,
    ) {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("context");
        let tid = ThreadId::synthetic_for_tests(context.thread().key().tid.raw());
        (dispatcher, context, tid)
    }

    fn sigpipe_pending(context: &carrick_kernel::kernel::KernelContext) -> bool {
        context
            .thread()
            .signal_state()
            .pending()
            .contains(carrick_abi::LINUX_SIGPIPE)
    }

    fn region() -> &'static IpcRegion<'static> {
        let dir = unsafe {
            std::alloc::alloc_zeroed(
                Layout::from_size_align(carrick_el1_abi::ipc::IPC_DIRECTORY_BYTES, 4096).unwrap(),
            )
            .cast()
        };
        let pool_len = 1 << 20;
        let pool =
            unsafe { std::alloc::alloc_zeroed(Layout::from_size_align(pool_len, 4096).unwrap()) };
        Box::leak(Box::new(
            unsafe {
                IpcRegion::initialize(
                    dir,
                    carrick_el1_abi::ipc::IPC_DIRECTORY_BYTES,
                    pool,
                    pool_len,
                    3,
                    carrick_el1_abi::ipc::IpcLimits::ZONE,
                )
            }
            .unwrap()
            // A fixture venue whose carrier reads no descriptor ceiling.
            .with_ceiling(&carrick_el1_abi::NoCeilingReader),
        ))
    }

    fn zone() -> Box<ZoneTables> {
        // SAFETY: all-zero is the valid empty zone.
        unsafe { Box::from_raw(std::alloc::alloc_zeroed(Layout::new::<ZoneTables>()).cast()) }
    }

    /// `slot`'s `CurrentTask` in a published test EL1 region: where EL1
    /// records the boundary a slot's last served call owes the host.
    fn region_current_task(
        region: &carrick_test_support::TestEl1Region,
        slot: SlotId,
    ) -> &carrick_el1_abi::CurrentTask {
        // SAFETY: `TestEl1Region` provides ABI alignment and owns the backing
        // pages for every slot's `CurrentTask`.
        unsafe {
            &*region
                .as_ptr()
                .add(
                    carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                        + slot.index() * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .cast::<carrick_el1_abi::CurrentTask>()
        }
    }

    #[test]
    fn el1_ipc_completion_maps_results_and_marks_sigpipe_unless_ignored() {
        let (dispatcher, context, tid) = dispatcher_and_context();
        assert_eq!(
            ipc_complete(&dispatcher, &context, tid, 65536, true),
            IpcCompletion::Returned(65536)
        );
        assert!(sigpipe_pending(&context), "SIGPIPE after a partial write");
        context
            .thread()
            .update_signal_state(|s| s.replace_pending_entries(&[]));
        let epipe = carrick_abi::LINUX_EPIPE.guest_retval();
        assert_eq!(
            ipc_complete(&dispatcher, &context, tid, epipe, false),
            IpcCompletion::Errno(carrick_abi::LINUX_EPIPE)
        );
        assert!(!sigpipe_pending(&context), "no SIGPIPE unless requested");
        let mut ign = carrick_abi::LinuxSigaction::empty();
        ign.sa_handler = carrick_abi::LINUX_SIG_IGN;
        let signal =
            carrick_kernel::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGPIPE)
                .unwrap();
        context.shared().sighand().install_action(signal, ign);
        ipc_complete(&dispatcher, &context, tid, epipe, true);
        assert!(!sigpipe_pending(&context), "SIG_IGN suppresses SIGPIPE");
    }

    #[test]
    fn native_ipc_epipe_admits_sigpipe_before_returning_errno_32() {
        use carrick_kernel::kernel::continuation::test_support::publish;
        use carrick_sched_core::{RecordId, RecordRef};

        let (dispatcher, context, tid) = dispatcher_and_context();
        assert_eq!(publish(&context, 0x735).raw(), 1);
        let control = context.thread().control_slot();
        control.bind_zone_record(RecordRef {
            id: RecordId::from_raw(7).unwrap(),
            incarnation: 11,
        });
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let mut producer = super::signal_ingress_producer::HostSignalIngressProducer::new();

        assert_eq!(
            ipc_complete_for_owner(
                &dispatcher,
                &context,
                tid,
                carrick_abi::LINUX_EPIPE.guest_retval(),
                true,
                &mut producer,
            )
            .unwrap(),
            IpcCompletion::Errno(carrick_abi::LINUX_EPIPE)
        );
        let pending = control.take_in_zone_standard_signals();
        let sigpipe = carrick_personality_linux::signal::policy::Signal::PIPE;
        assert!(pending.contains(sigpipe));
        assert!(pending.without(sigpipe).is_empty());
    }

    #[test]
    fn el1_ipc_blocked_operation_parks_with_its_lane_snapshot_or_fails_closed() {
        let (dispatcher, context, tid) = dispatcher_and_context();
        let region = region();
        let zone = zone();
        let object = region
            .create_eventfd(0, EventMode::Counter, &HostLockWait)
            .unwrap();
        let blocked = |token| host_ipc::IpcHostOutcome::Blocked {
            token,
            object,
            lane: WaitFor::Writable,
            deadline: None,
            x0: 3,
            nr: 64,
        };
        // Snapshots taken before the readiness check, both lanes.
        let snapshots = host_ipc::lane_snapshots(&zone, object);
        assert!(snapshots.iter().all(Option::is_some));
        let token = region.begin_operation(IpcOperation::EMPTY).unwrap();
        let mut producer = super::signal_ingress_producer::HostSignalIngressProducer::new();
        let route = ipc_route(
            &dispatcher,
            &context,
            tid,
            blocked(token),
            Some(snapshots),
            &mut producer,
        )
        .unwrap();
        let IpcHandbackRoute::Park(park) = route else {
            panic!("a blocked operation parks");
        };
        assert_eq!(park.lane, WaitFor::Writable);
        assert_eq!(
            Some(park.snapshot),
            snapshots[1],
            "the writer lane's snapshot"
        );
        assert_eq!(park.object, object);
        // A notification between the check and the park is never missed:
        // the park is refused as Changed and the operation runs again.
        let key = host_ipc::wait_key(object, WaitFor::Writable).unwrap();
        {
            let guard = zone
                .object_wait(key, &HostLockWait, &|owned| {
                    carrick_sched_core::LockWait::complete_object_wake(
                        &carrick_kernel::el1_zone::HostLockWait,
                        owned.zone(),
                        owned,
                    )
                })
                .unwrap();
            guard
                .notify_object_host(
                    &mut |_| {},
                    &mut |_| {},
                    &carrick_sched_core::OwedPasses::new(),
                )
                .unwrap();
        }
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 1,
                serial: 1,
                mm: 7,
                file_table: 5,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let guard = zone
            .object_wait(key, &HostLockWait, &|owned| {
                carrick_sched_core::LockWait::complete_object_wake(
                    &carrick_kernel::el1_zone::HostLockWait,
                    owned.zone(),
                    owned,
                )
            })
            .unwrap();
        let token = host_ipc::to_sched_token(park.token).unwrap();
        let refused = guard.park(park.snapshot, record, token);
        assert!(matches!(
            refused,
            Err((host_ipc::ObjectWaitError::Changed, _))
        ));
        drop(guard);
        // Without a wait queue, a blocked operation fails closed.
        let token = region.begin_operation(IpcOperation::EMPTY).unwrap();
        assert!(
            ipc_route(
                &dispatcher,
                &context,
                tid,
                blocked(token),
                None,
                &mut producer,
            )
            .is_err()
        );
    }

    fn syscall_state(nr: u64, x0: u64) -> GuestCpuState {
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x100)
        else {
            unreachable!()
        };
        let mut cpu = (*cpu).clone();
        cpu.gprs[8] = nr;
        cpu.gprs[0] = x0;
        cpu.gprs[1] = 0x20000;
        GuestCpuState::from_aarch64_v1(cpu)
    }

    fn x0_x1(state: &GuestCpuState) -> (u64, u64) {
        match state {
            GuestCpuState::Aarch64V1(cpu) => (cpu.gprs[0], cpu.gprs[1]),
            _ => unreachable!(),
        }
    }

    /// A full VMA journal leaves `mprotect` with its commit owed, and EL1 has
    /// already written the result 0 into x0. The re-issued call must carry
    /// the original address, not 0.
    #[test]
    fn a_commit_owed_call_replays_with_its_original_address() {
        let boundary = Some(carrick_el1_abi::ServedBoundary::ReplayOriginal { x0: 0x60_0000_5000 });
        let (state, completed) = settle_served_state(syscall_state(226, 0), boundary);
        assert!(!completed, "the host commit is still owed");
        assert_eq!(x0_x1(&state), (0x60_0000_5000, 0x20000));
    }

    /// A call that merely left served (a drain that could not finish, an
    /// owed wake) is complete: its x0 is the result and it is never re-run,
    /// whatever its number (a journaled `mprotect` that blocked in a drain
    /// was re-run as `mprotect(0, len)` and answered ENOMEM).
    #[test]
    fn a_completed_served_call_is_not_replayed_even_for_mprotect() {
        let (state, completed) = settle_served_state(
            syscall_state(226, 0),
            Some(carrick_el1_abi::ServedBoundary::Completed),
        );
        assert!(completed);
        assert_eq!(x0_x1(&state).0, 0, "the result stays");
        let (state, completed) = settle_served_state(syscall_state(226, 0x5000), None);
        assert!(!completed);
        assert_eq!(x0_x1(&state).0, 0x5000, "a forwarded call keeps its frame");
        let neg_four = (-4_i64) as u64;
        let (state, completed) = settle_served_state(
            syscall_state(260, 0xdead),
            Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: neg_four }),
        );
        assert!(
            completed,
            "EL1 already rewound ELR onto svc #0; keep resume_pc without subtracting 4 again"
        );
        assert_eq!(x0_x1(&state).0, neg_four);
    }

    /// Build a live `HostTrap` CPU snapshot standing in the EL1 syscall vector
    /// with a real `Aarch64SyscallContinuationV1` holding EL0's return state.
    fn live_host_trap_state(
        mm: u64,
        asid: u64,
        nr: u64,
        orig_x0: u64,
        resume_pc: u64,
    ) -> GuestCpuState {
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x100)
        else {
            unreachable!();
        };
        let mut cpu = (*cpu).clone();
        cpu.ttbr0 = 0x10000;
        cpu.asid_generation = asid;
        cpu.mm_generation = mm;
        // Standing in the EL1 vector (EL1h: pstate & 0xf == 5), NOT EL0.
        cpu.pc = 0xffff_0000_0000_1200;
        cpu.pstate = 0x5;
        cpu.trap_pc = 0xffff_0000_0000_1200;
        cpu.trap_pstate = 0x5;
        cpu.elr_el1 = 0xffff_0000_0000_9990;
        cpu.spsr_el1 = 0x5;
        cpu.gprs[0] = orig_x0;
        cpu.gprs[8] = nr;
        cpu.syscall_continuation = Some(carrick_hal::threaded::Aarch64SyscallContinuationV1 {
            sequence: 7,
            state: 1,
            trap_kind: 1,
            response_action: 0,
            flags: 0,
            native_nr: nr,
            args: [orig_x0, 0x71_1020, 6, 0, 0, 0],
            x8: nr,
            resume_pc,
            spsr: 0x2000_0000,
            fp: 0x8000_0000_0000_8888,
            lr: 0x8000_0000_0000_9999,
            sp: 0x7000,
            esr: 0x15 << 26,
            return_value: 0,
            resume_x16: 0xdead_beef_0000_0016,
            resume_x17: 0xfeed_face_0000_0017,
        });
        GuestCpuState::from_aarch64_v1(cpu)
    }

    fn pipe_read_operation(
        context: &carrick_kernel::kernel::KernelContext,
        mm: u64,
        buf_va: u64,
        payload: Option<&[u8]>,
    ) -> (
        std::sync::Arc<carrick_kernel::el1_ipc::HostIpc>,
        IpcObjectHandle,
        IpcOpToken,
    ) {
        use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags};
        use carrick_el1_abi::ipc::{
            End, IpcBacking, IpcHandback, IpcOpKind, IpcUserVa, WriteProgress,
        };
        let owner = context.kernel().ipc().unwrap();
        let object = owner.create_pipe(65536).unwrap();
        let region = owner.region();
        let pin = region
            .fd(host_ipc::HostIpcWait)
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
            .fd(host_ipc::HostIpcWait)
            .install_pin(table, Fd(3), &pin, false)
            .unwrap();
        if let Some(bytes) = payload {
            let mut guard = region.lock(object, &host_ipc::HostIpcWait).unwrap();
            guard.provide_ring_from_stock().unwrap();
            assert_eq!(
                guard.pipe().unwrap().try_write(bytes).result,
                Ok(bytes.len())
            );
        }
        let token = region
            .begin_operation(IpcOperation {
                kind: IpcOpKind::PipeRead,
                pin: pin.into_raw(),
                object: object.to_raw(),
                mm: IpcMmKey(mm),
                buf: IpcUserVa(buf_va),
                progress: WriteProgress::new(6),
                orig_x0: 3,
                nr: 63,
                handback: IpcHandback::Continue,
                ..IpcOperation::EMPTY
            })
            .unwrap();
        (owner, object, token)
    }

    fn dummy_supply_request(mm: u64) -> carrick_guest_mem::MemorySupplyRequest {
        use std::num::NonZeroU64;
        let nz = |v| NonZeroU64::new(v).unwrap();
        carrick_guest_mem::MemorySupplyRequest::Grant(carrick_el1_abi::PortalGrantWindow {
            operation: carrick_el1_abi::PortalOperation {
                carrier: nz(712),
                mm: carrick_el1_abi::ReservationMm::new(mm).unwrap(),
                incarnation: nz(1),
                sequence: nz(1),
            },
            mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
            range: carrick_el1_abi::ReservationRange::new(0x71_1000, 0x71_2000).unwrap(),
            protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
            fault_page: 0x71_1000,
            host_backing: None,
            fork_sequence: None,
        })
    }

    /// #3901 N1 production witness: a live `IPC_HANDBACK_NR` (`HostTrap`)
    /// operation that hits `OwnerMemorySupply`:
    /// 1. must NEVER discard the live mailbox continuation before supply,
    /// 2. on `Complete`, must return `IpcDriveOutcome::Complete { origin: HostTrap }`
    ///    without advancing `PC` in the EL1 vector, and
    /// 3. on `Park` after supply (empty pipe), must park using
    ///    `ZoneExit::Syscall { completed: false }` (rewinding to `resume_pc - 4`
    ///    and preserving EL0 `sp`/`lr`/`fp`/`x16`/`x17`/`spsr`), never `ZoneExit::El0`.
    #[test]
    fn drive_ipc_route_host_trap_owner_memory_preserves_mailbox_continuation_and_parks_at_syscall()
    {
        use carrick_hal::threaded::NativeOwnerWaitOrigin;

        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let (dispatcher, context, this_tid) = dispatcher_and_context();
        let mm = context.shared().mm().id().raw();
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut mm_executor = dispatcher
            .enter_mm_executor_for_thread(
                Some(Arc::clone(context.thread())),
                kicker,
                this_tid,
                super::test_execution_slot(),
            )
            .expect("mm executor participation");
        let zone = Box::leak(zone());
        let buf_va = 0x71_1020_u64;
        let request = SyscallRequest::new(
            63,
            carrick_observability::compat::SyscallArgs([3, buf_va, 6, 0, 0, 0]),
        );

        // Subcase A: HostTrap + OwnerMemorySupply -> Complete.
        let (owner, _object, token) = pipe_read_operation(&context, mm, buf_va, Some(b"retain"));
        let mut engine = super::super::tests::CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(live_host_trap_state(mm, 101, 63, 3, 0x4004)),
            write_bytes_supply_once: Some(dummy_supply_request(mm)),
            ..Default::default()
        };
        let mut producer = super::signal_ingress_producer::HostSignalIngressProducer::new();
        crate::host_globals_tests::with_test_zone(zone, || {
            let outcome = host_ipc::complete_handback(
                &context,
                &owner.region(),
                token,
                IpcMmKey(mm),
                &mut engine,
                None,
                &host_ipc::ZoneHostServices::for_dispatcher(&dispatcher).unwrap(),
            )
            .unwrap();
            let route = ipc_route(
                &dispatcher,
                &context,
                this_tid,
                outcome,
                None,
                &mut producer,
            )
            .unwrap();
            assert!(
                matches!(route, IpcHandbackRoute::OwnerMemory { .. }),
                "first copyout into untouched page must route to OwnerMemory"
            );
            let driven = drive_ipc_route(
                &dispatcher,
                &context,
                None,
                this_tid,
                Some(mm),
                11,
                &mut engine,
                Some(&mut mm_executor),
                NativeOwnerWaitOrigin::HostTrap,
                request,
                route,
                &mut producer,
            )
            .unwrap();
            match driven {
                IpcDriveOutcome::Complete { outcome, origin } => {
                    assert_eq!(origin, NativeOwnerWaitOrigin::HostTrap);
                    assert_eq!(outcome, IpcCompletion::Returned(6));
                }
                other => panic!(
                    "expected HostTrap Complete after supply, got {:?}",
                    std::mem::discriminant(&other)
                ),
            }
            assert_eq!(
                engine.terminal_continuation_discards, 0,
                "HostTrap OwnerMemory completion must NEVER discard the mailbox continuation"
            );
            assert!(
                !engine
                    .written_registers
                    .iter()
                    .any(|(reg, _)| *reg == carrick_hal::Reg::Pc),
                "HostTrap completion must NEVER advance PC directly in EL1: {:?}",
                engine.written_registers
            );
            assert_eq!(
                engine
                    .supply_memory_calls
                    .load(std::sync::atomic::Ordering::Acquire),
                1
            );
            assert_eq!(
                engine.guest_memory.get(&buf_va).map(Vec::as_slice),
                Some(b"retain".as_slice())
            );
        });

        // Subcase B: HostTrap + OwnerMemorySupply -> Park (pipe empty after supply).
        // Must park using ZoneExit::Syscall { completed: false } (capturing EL0
        // return state from the live mailbox continuation at resume_pc - 4),
        // NEVER ZoneExit::El0 (which would save EL1's trap/vector PC).
        let (owner_b, object_b, token_b) = pipe_read_operation(&context, mm, buf_va, None);
        let pending_b = host_ipc::RetainedIpcOperation::new(context.kernel(), token_b).unwrap();
        let initial_route_b = IpcHandbackRoute::OwnerMemory {
            pending: pending_b,
            action: carrick_kernel::dispatch::OwnerMemoryAction::Supply {
                request: dummy_supply_request(mm),
                committed: 0,
            },
        };
        let mut engine_b = super::super::tests::CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(live_host_trap_state(mm, 101, 63, 3, 0x4004)),
            ..Default::default()
        };
        crate::host_globals_tests::with_test_zone(zone, || {
            let driven = drive_ipc_route(
                &dispatcher,
                &context,
                None,
                this_tid,
                Some(mm),
                11,
                &mut engine_b,
                Some(&mut mm_executor),
                NativeOwnerWaitOrigin::HostTrap,
                request,
                initial_route_b,
                &mut producer,
            )
            .unwrap();
            let IpcDriveOutcome::IpcParked { record, origin, .. } = driven else {
                panic!("empty pipe after supply must park");
            };
            assert_eq!(origin, NativeOwnerWaitOrigin::HostTrap);
            assert_eq!(
                engine_b.terminal_continuation_discards, 0,
                "drive_ipc_route preserves mailbox continuation until caller commits park"
            );
            let rec = zone.live(record).expect("parked record live");
            // SAFETY: single-threaded test owns the freshly parked record.
            let parked_ctx = unsafe { *rec.ctx_mut() };
            assert_eq!(
                parked_ctx.native.pc, 0x4000,
                "HostTrap IPC park must rewind to EL0 SVC (resume_pc - 4), not EL1 vector PC"
            );
            assert_eq!(parked_ctx.native.sp_el0, 0x7000);
            assert_eq!(parked_ctx.native.x[29], 0x8000_0000_0000_8888);
            assert_eq!(parked_ctx.native.x[30], 0x8000_0000_0000_9999);
            assert_eq!(parked_ctx.native.x[16], 0xdead_beef_0000_0016);
            assert_eq!(parked_ctx.native.x[17], 0xfeed_face_0000_0017);
            assert_eq!(parked_ctx.native.pstate, 0x2000_0000);
            assert_eq!(
                parked_ctx.saved_syscall_pc(),
                Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
            );
            // Clean up parked record and IPC operation.
            let key = host_ipc::wait_key(object_b, WaitFor::Readable).unwrap();
            let guard = zone
                .object_wait(key, &HostLockWait, &|owned| {
                    carrick_sched_core::LockWait::complete_object_wake(
                        &HostLockWait,
                        owned.zone(),
                        owned,
                    )
                })
                .unwrap();
            let _ = guard.notify_object_host(
                &mut |_| {},
                &mut |_| {},
                &carrick_sched_core::OwedPasses::new(),
            );
            drop(guard);
            let taken = unsafe { rec.take_object_operation() };
            zone.free_record(record.id);
            let tok = decode_ipc_custody_token(taken).unwrap();
            let _ = host_ipc::finish(
                &owner_b.region(),
                tok,
                &host_ipc::ZoneHostServices::for_dispatcher(&dispatcher).unwrap(),
            );
        });
    }

    /// #3901 P1-1 production witness: `OwnerMemoryWait` and `OwnerPhysicalWait`
    /// park ("not now") rather than failing with `unserved`, preserve `HostTrap`
    /// mailbox continuations across park/resume, reject a foreign metadata receipt
    /// serial on wake, refuse premature/spurious physical wakes, handle `Changed`
    /// races at enrollment, and release the IPC slot & pin on cancellation.
    #[test]
    fn drive_ipc_route_parks_owner_memory_wait_and_physical_wait_and_enforces_cancellation_and_receipts()
     {
        use carrick_hal::threaded::NativeOwnerWaitOrigin;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct TestPhysicalBacking {
            ready: AtomicBool,
            wake: parking_lot::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        }
        impl std::fmt::Debug for TestPhysicalBacking {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("TestPhysicalBacking")
            }
        }
        impl carrick_guest_mem::PhysicalMemoryWait for TestPhysicalBacking {
            fn is_ready(&self) -> bool {
                self.ready.load(Ordering::Acquire)
            }
            fn enroll(
                &self,
                wake: Arc<dyn Fn() + Send + Sync>,
            ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
                *self.wake.lock() = Some(wake);
                (Box::new(()), self.is_ready())
            }
        }

        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let (dispatcher, context, this_tid) = dispatcher_and_context();
        let mm_raw = context.shared().mm().id().raw();
        let kicker: Arc<dyn VcpuRegistry> = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let mut mm_executor = dispatcher
            .enter_mm_executor_for_thread(
                Some(Arc::clone(context.thread())),
                kicker,
                this_tid,
                super::test_execution_slot(),
            )
            .expect("mm executor participation");
        let scheduler = Arc::new(carrick_kernel::kernel::Scheduler::new(Arc::clone(
            context.kernel(),
        )));

        let owner_portal = super::super::tests::TestOwnerZonePortal::new_leaked(mm_raw, 719);
        let zone = owner_portal.zone;
        let _published = host_globals.publish_el1_region(owner_portal.region_ptr);

        let buf_va = 0x71_1020_u64;
        let request = SyscallRequest::new(
            63,
            carrick_observability::compat::SyscallArgs([3, buf_va, 6, 0, 0, 0]),
        );
        let mut producer = super::signal_ingress_producer::HostSignalIngressProducer::new();

        crate::host_globals_tests::with_test_zone(zone, || {
            // Subcase A: OwnerMemoryWait -> OwnerZoneParked -> negative foreign-serial
            // refusal -> release -> resume -> Complete.
            let editor = super::super::tests::TestOwnerZonePortal::try_begin_editor(
                zone, mm_raw, mm_raw, 1, 1,
            );
            let wait = owner_portal.observe_editor_wait();
            let (_owner_a, _obj_a, token_a) =
                pipe_read_operation(&context, mm_raw, buf_va, Some(b"retain"));
            let pending_a = host_ipc::RetainedIpcOperation::new(context.kernel(), token_a).unwrap();
            let mut engine_a = super::super::tests::CrashCaptureTestEngine {
                exec_support: true,
                snapshot_cpu: Some(live_host_trap_state(mm_raw, 101, 63, 3, 0x4004)),
                ..Default::default()
            };
            let driven = drive_ipc_route(
                &dispatcher,
                &context,
                Some(&scheduler),
                this_tid,
                Some(mm_raw),
                11,
                &mut engine_a,
                Some(&mut mm_executor),
                NativeOwnerWaitOrigin::HostTrap,
                request,
                IpcHandbackRoute::OwnerMemory {
                    pending: pending_a,
                    action: carrick_kernel::dispatch::OwnerMemoryAction::Wait {
                        wait,
                        committed: 0,
                    },
                },
                &mut producer,
            )
            .unwrap();
            let IpcDriveOutcome::OwnerZoneParked {
                record,
                pending,
                origin,
                ..
            } = driven
            else {
                panic!("OwnerMemoryWait must park as OwnerZoneParked, never unserved");
            };
            assert_eq!(origin, NativeOwnerWaitOrigin::HostTrap);
            assert_eq!(
                engine_a.terminal_continuation_discards, 0,
                "OwnerZoneParked must keep the live HostTrap mailbox continuation"
            );
            // Negative witness: a live parked record whose metadata receipt
            // serial does not match the caller's expected serial is rejected.
            let foreign_wait = owner_portal.observe_editor_wait();
            let OwnerZoneParkAttempt::Parked {
                record: foreign_ref,
                ..
            } = enroll_owner_memory_zone_record(
                &context,
                Some(mm_raw),
                11,
                &mut engine_a,
                Some(ZoneExit::Syscall { completed: true }),
                foreign_wait,
                false,
            )
            .unwrap()
            else {
                panic!("foreign-serial negative witness must enroll a live parked record");
            };
            let foreign_err = consume_owner_zone_record(
                zone,
                foreign_ref,
                context.thread().key().serial.raw().wrapping_add(77),
                false,
            )
            .expect_err("consume_owner_zone_record must reject a mismatched metadata serial");
            assert!(
                foreign_err.to_string().contains("another operation"),
                "expected foreign-serial refusal, got: {foreign_err}"
            );
            // Release editor -> record hands back -> authenticate & resume to Complete.
            drop(editor);
            consume_owner_zone_record(zone, record, context.thread().key().serial.raw(), false)
                .unwrap();
            let next_route = resume_ipc_copyout_route(
                &dispatcher,
                &context,
                this_tid,
                Some(mm_raw),
                &mut engine_a,
                pending,
                &mut producer,
            )
            .unwrap();
            let completed = drive_ipc_route(
                &dispatcher,
                &context,
                Some(&scheduler),
                this_tid,
                Some(mm_raw),
                11,
                &mut engine_a,
                Some(&mut mm_executor),
                origin,
                request,
                next_route,
                &mut producer,
            )
            .unwrap();
            assert!(matches!(
                completed,
                IpcDriveOutcome::Complete {
                    outcome: IpcCompletion::Returned(6),
                    origin: NativeOwnerWaitOrigin::HostTrap,
                }
            ));
            assert_eq!(
                engine_a.guest_memory.get(&buf_va).map(Vec::as_slice),
                Some(b"retain".as_slice())
            );

            // Subcase B: Changed race at OwnerMemoryWait enrollment retries immediately.
            let editor_b = super::super::tests::TestOwnerZonePortal::try_begin_editor(
                zone, mm_raw, mm_raw, 1, 1,
            );
            let stale_wait = owner_portal.observe_editor_wait();
            drop(editor_b);
            let (_owner_b, _obj_b, token_b) =
                pipe_read_operation(&context, mm_raw, buf_va, Some(b"raced!"));
            let pending_b = host_ipc::RetainedIpcOperation::new(context.kernel(), token_b).unwrap();
            let mut engine_b = super::super::tests::CrashCaptureTestEngine {
                exec_support: true,
                snapshot_cpu: Some(live_host_trap_state(mm_raw, 101, 63, 3, 0x4004)),
                ..Default::default()
            };
            let raced = drive_ipc_route(
                &dispatcher,
                &context,
                Some(&scheduler),
                this_tid,
                Some(mm_raw),
                11,
                &mut engine_b,
                Some(&mut mm_executor),
                NativeOwnerWaitOrigin::HostTrap,
                request,
                IpcHandbackRoute::OwnerMemory {
                    pending: pending_b,
                    action: carrick_kernel::dispatch::OwnerMemoryAction::Wait {
                        wait: stale_wait,
                        committed: 0,
                    },
                },
                &mut producer,
            )
            .unwrap();
            assert!(matches!(
                raced,
                IpcDriveOutcome::Complete {
                    outcome: IpcCompletion::Returned(6),
                    origin: NativeOwnerWaitOrigin::HostTrap,
                }
            ));
            assert_eq!(
                engine_b.guest_memory.get(&buf_va).map(Vec::as_slice),
                Some(b"raced!".as_slice())
            );

            // Subcase C: OwnerPhysicalWait parks, refuses spurious wake, then
            // resumes and completes on physical readiness.
            let backing = Arc::new(TestPhysicalBacking {
                ready: AtomicBool::new(false),
                wake: parking_lot::Mutex::new(None),
            });
            let phys_wait = carrick_guest_mem::OwnedMemoryWait(backing.clone());
            let (_owner_c, _obj_c, token_c) =
                pipe_read_operation(&context, mm_raw, buf_va, Some(b"physOK"));
            let pending_c = host_ipc::RetainedIpcOperation::new(context.kernel(), token_c).unwrap();
            let mut engine_c = super::super::tests::CrashCaptureTestEngine {
                exec_support: true,
                snapshot_cpu: Some(live_host_trap_state(mm_raw, 101, 63, 3, 0x4004)),
                ..Default::default()
            };
            engine_c
                .supply_memory_outcomes
                .lock()
                .unwrap()
                .push_back(Err(carrick_guest_mem::MemoryError::Physical(phys_wait)));
            let parked_phys = drive_ipc_route(
                &dispatcher,
                &context,
                Some(&scheduler),
                this_tid,
                Some(mm_raw),
                11,
                &mut engine_c,
                Some(&mut mm_executor),
                NativeOwnerWaitOrigin::HostTrap,
                request,
                IpcHandbackRoute::OwnerMemory {
                    pending: pending_c,
                    action: carrick_kernel::dispatch::OwnerMemoryAction::Supply {
                        request: dummy_supply_request(mm_raw),
                        committed: 0,
                    },
                },
                &mut producer,
            )
            .unwrap();
            let IpcDriveOutcome::OwnerPhysicalParked { wait, origin, .. } = parked_phys else {
                panic!("OwnerPhysicalWait must park as OwnerPhysicalParked, never unserved");
            };
            assert_eq!(origin, NativeOwnerWaitOrigin::HostTrap);
            assert_eq!(engine_c.terminal_continuation_discards, 0);
            // Spurious wake while !ready must stay Waiting.
            let super::owner_wait::Settlement::Waiting(wait) =
                wait.settle(|| None, |(w, _)| w.0.is_ready())
            else {
                panic!("unready physical wait must stay Waiting on spurious wake");
            };
            // Release physical backing -> settle returns Resume -> completes.
            backing.ready.store(true, Ordering::Release);
            let super::owner_wait::Settlement::Resume(retained_c) =
                wait.settle(|| None, |(w, _)| w.0.is_ready())
            else {
                panic!("ready physical wait must settle to Resume");
            };
            let next_route_c = resume_ipc_copyout_route(
                &dispatcher,
                &context,
                this_tid,
                Some(mm_raw),
                &mut engine_c,
                retained_c,
                &mut producer,
            )
            .unwrap();
            let done_c = drive_ipc_route(
                &dispatcher,
                &context,
                Some(&scheduler),
                this_tid,
                Some(mm_raw),
                11,
                &mut engine_c,
                Some(&mut mm_executor),
                origin,
                request,
                next_route_c,
                &mut producer,
            )
            .unwrap();
            assert!(matches!(
                done_c,
                IpcDriveOutcome::Complete {
                    outcome: IpcCompletion::Returned(6),
                    origin: NativeOwnerWaitOrigin::HostTrap,
                }
            ));
            assert_eq!(
                engine_c.guest_memory.get(&buf_va).map(Vec::as_slice),
                Some(b"physOK".as_slice())
            );

            // Subcase D: Cancellation drops RetainedIpcOperation and retires the
            // IPC operation slot & pipe pin (no leak).
            let (owner_d, _obj_d, token_d) =
                pipe_read_operation(&context, mm_raw, buf_va, Some(b"cancel"));
            let raw_d = token_d.into_raw();
            let pending_d =
                host_ipc::RetainedIpcOperation::new(context.kernel(), IpcOpToken::from_raw(raw_d))
                    .unwrap();
            let cancelled = super::owner_wait::OwnerWait::new((), pending_d).settle(
                || Some(carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit),
                |()| true,
            );
            assert!(matches!(
                cancelled,
                super::owner_wait::Settlement::Cancelled(
                    carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit
                )
            ));
            assert!(
                owner_d
                    .region()
                    .operation(&IpcOpToken::from_raw(raw_d))
                    .is_err(),
                "cancelling a retained IPC operation must retire its arena slot and pin"
            );
        });
    }

    /// #4258 L7b.0 witness: `IpcHandbackRoute` is `pub(super)`, so a rustdoc
    /// `compile_fail` doctest would fail on privacy rather than on the field
    /// type (#4258 errata 5). This `cfg(test)` type assertion proves directly
    /// that `IpcHandbackRoute::OwnerMemory` accepts and yields only
    /// `carrick_kernel::dispatch::OwnerMemoryAction`, never a `DispatchOutcome`,
    /// and that `ipc_route` rejects any non-owner-memory outcome at the route
    /// boundary while releasing the IPC arena slot and pin.
    #[test]
    fn ipc_route_rejects_non_owner_memory_outcome_and_releases_slot() {
        let _construct_typed: fn(
            host_ipc::RetainedIpcOperation,
            carrick_kernel::dispatch::OwnerMemoryAction,
        ) -> IpcHandbackRoute = |pending, action| IpcHandbackRoute::OwnerMemory { pending, action };
        let _extract_exhaustive = |route: IpcHandbackRoute| match route {
            IpcHandbackRoute::OwnerMemory { pending: _, action } => match action {
                carrick_kernel::dispatch::OwnerMemoryAction::Supply { .. }
                | carrick_kernel::dispatch::OwnerMemoryAction::Wait { .. }
                | carrick_kernel::dispatch::OwnerMemoryAction::PhysicalWait { .. } => {
                    Some(action.committed())
                }
            },
            IpcHandbackRoute::Complete(_)
            | IpcHandbackRoute::Cancelled { .. }
            | IpcHandbackRoute::Restart
            | IpcHandbackRoute::Park(_) => None,
        };
        let _ = (_construct_typed, _extract_exhaustive);

        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let (dispatcher, context, this_tid) = dispatcher_and_context();
        let mm_raw = context.shared().mm().id().raw();
        let (owner, _object, token) = pipe_read_operation(&context, mm_raw, 0x71_1020, None);
        let raw = token.into_raw();
        let mut producer = super::signal_ingress_producer::HostSignalIngressProducer::new();

        let err = match ipc_route(
            &dispatcher,
            &context,
            this_tid,
            host_ipc::IpcHostOutcome::OwnerMemory {
                token: IpcOpToken::from_raw(raw),
                outcome: Box::new(DispatchOutcome::Returned { value: 0 }),
            },
            None,
            &mut producer,
        ) {
            Ok(_) => panic!("ipc_route must reject a non-owner-memory DispatchOutcome"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("unexpected IPC owner-memory outcome"),
            "unexpected error from ipc_route: {err}"
        );
        assert!(
            owner
                .region()
                .operation(&IpcOpToken::from_raw(raw))
                .is_err(),
            "rejecting a non-owner-memory outcome must release the IPC arena slot and pin"
        );
    }

    /// #4258 L7b.0 witness: `copyout::admit_effect` can return
    /// `CopyoutRefusal(DispatchOutcome::OwnerCancelled(_))` inside
    /// `IpcHostOutcome::OwnerMemory` (`ipc.rs:756,1048,1082`). On main, HVF's
    /// `mod.rs:1791`, `zone.rs:2409`, and `zone.rs:3342` route it to
    /// `binding.rs:4316` (`finish_owner_cancellation`) with `pending_ipc_owner`
    /// still attached (`binding.rs:3436-3438`). `ipc_route` must not reject it
    /// as `RuntimeError::Configuration`.
    #[test]
    fn ipc_route_routes_owner_cancelled_copyout_refusal_preserving_pending_op() {
        use carrick_hal::threaded::NativeOwnerWaitOrigin;
        use carrick_kernel::kernel::continuation::OwnerWaitCancellation;

        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let (dispatcher, context, this_tid) = dispatcher_and_context();
        let mm_raw = context.shared().mm().id().raw();
        let (owner, _object, token) = pipe_read_operation(&context, mm_raw, 0x71_1020, None);
        let raw = token.into_raw();
        let mut producer = super::signal_ingress_producer::HostSignalIngressProducer::new();

        let route = ipc_route(
            &dispatcher,
            &context,
            this_tid,
            host_ipc::IpcHostOutcome::OwnerMemory {
                token: IpcOpToken::from_raw(raw),
                outcome: Box::new(DispatchOutcome::OwnerCancelled(
                    OwnerWaitCancellation::NativeFatal,
                )),
            },
            None,
            &mut producer,
        )
        .expect("ipc_route must not reject OwnerCancelled as Configuration error");

        let IpcHandbackRoute::Cancelled {
            pending,
            cancellation,
        } = route
        else {
            panic!("OwnerCancelled must route to IpcHandbackRoute::Cancelled");
        };
        assert_eq!(cancellation, OwnerWaitCancellation::NativeFatal);
        assert!(
            pending.object().is_ok(),
            "Cancelled route must retain pending IPC operation until finish_owner_cancellation drops it"
        );

        // drive_ipc_route keeps main's existing refusal on OwnerCancelled and
        // releases the retained IPC operation.
        let mut engine = super::super::tests::CrashCaptureTestEngine::default();
        let request = SyscallRequest::new(
            63,
            carrick_observability::compat::SyscallArgs([3, 0x71_1020, 6, 0, 0, 0]),
        );
        let err = match drive_ipc_route(
            &dispatcher,
            &context,
            None,
            this_tid,
            Some(mm_raw),
            11,
            &mut engine,
            None,
            NativeOwnerWaitOrigin::HostTrap,
            request,
            IpcHandbackRoute::Cancelled {
                pending,
                cancellation,
            },
            &mut producer,
        ) {
            Ok(_) => panic!("drive_ipc_route must keep main's OwnerCancelled refusal"),
            Err(err) => err,
        };
        assert_eq!(
            err.to_string(),
            "configuration refused: unexpected IPC owner-memory outcome: OwnerCancelled(NativeFatal)"
        );
        assert!(
            owner
                .region()
                .operation(&IpcOpToken::from_raw(raw))
                .is_err(),
            "drive_ipc_route refusing OwnerCancelled must release the IPC arena slot and pin"
        );
    }

    /// #3901 P1-4 production witness: `ZoneWaitResume::Terminal` returns the
    /// record's custody token instead of dropping it, and
    /// `retire_terminal_custody` interrupts non-replayable IPC operations
    /// (both PipeRead and PollWait) through `host_ipc::interrupt(..., Control)`,
    /// retiring their IPC arena slots and pins cleanly, while leaving
    /// replayable Metadata tokens untouched.
    #[test]
    fn terminal_zone_wait_interrupts_ipc_custody_and_retires_operation_slot() {
        use carrick_el1_abi::ipc::fd::{AccessMode, Description, Fd, StatusFlags};
        use carrick_el1_abi::ipc::{End, IpcBacking, IpcHandback, IpcOpKind};

        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let (dispatcher, context, _tid) = dispatcher_and_context();
        let mm = context.shared().mm().id().raw();
        let zone = Box::leak(zone());
        let mut engine = super::super::tests::CrashCaptureTestEngine::default();
        let identity = ThreadIdentity {
            tid: 1,
            serial: context.thread().key().serial.raw(),
            mm,
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };

        // Subcase A: PipeRead custody token -> interrupted and retired.
        let (owner, object, token) = pipe_read_operation(&context, mm, 0x71_1020, None);
        struct ClearIpcWindow;
        impl Drop for ClearIpcWindow {
            fn drop(&mut self) {
                carrick_el1_abi::record_ipc_window_host(None);
            }
        }
        // SAFETY: `owner` outlives `_ipc_window` across this test.
        let window = unsafe {
            carrick_el1_abi::IpcWindow::new(
                owner.directory_ptr() as usize,
                owner.directory_len(),
                owner.pool_ptr() as usize,
                owner.pool_len(),
            )
        };
        carrick_el1_abi::record_ipc_window_host(window);
        let _ipc_window = ClearIpcWindow;
        let raw_token = token.into_raw();
        let key = host_ipc::wait_key(object, WaitFor::Readable).unwrap();
        let snapshot = host_ipc::lane_snapshots(zone, object)[0].unwrap();
        let rec_id = zone.alloc_record(identity).unwrap();
        let rec_ref = zone.record_ref(rec_id);
        {
            let guard = zone
                .object_wait(key, &HostLockWait, &|owned| {
                    carrick_sched_core::LockWait::complete_object_wake(
                        &HostLockWait,
                        owned.zone(),
                        owned,
                    )
                })
                .unwrap();
            let sched_tok = host_ipc::to_sched_token(IpcOpToken::from_raw(raw_token)).unwrap();
            guard.park(snapshot, rec_id, sched_tok).unwrap();
            guard
                .notify_object_host(
                    &mut |_| {},
                    &mut |_| {},
                    &carrick_sched_core::OwedPasses::new(),
                )
                .unwrap();
        }
        let ending = executor::carrier::aarch64::zone_wait_ending(
            zone,
            rec_ref,
            executor::carrier::aarch64::ZoneWaitResume::Terminal,
        )
        .unwrap();
        let executor::carrier::aarch64::ZoneWaitEnding::TerminalRetired { custody } = ending else {
            panic!("Terminal mode must return TerminalRetired");
        };
        assert!(custody.is_some(), "Terminal mode must return custody token");
        assert!(zone.live(rec_ref).is_none(), "record must be freed");
        assert!(
            owner
                .region()
                .operation(&IpcOpToken::from_raw(raw_token))
                .is_ok(),
            "operation is still live before retire_terminal_custody"
        );
        retire_terminal_custody(&dispatcher, &context, Some(mm), &mut engine, custody).unwrap();
        assert!(
            owner
                .region()
                .operation(&IpcOpToken::from_raw(raw_token))
                .is_err(),
            "retire_terminal_custody must interrupt and retire the PipeRead IPC operation slot"
        );

        // Subcase B: PollWait custody token (host_ipc::interrupt(..., Control)
        // returns Blocked for readiness waits; retire_terminal_custody must
        // still finish the slot so nothing leaks).
        let poll_obj = owner.create_pipe(65536).unwrap();
        let poll_pin = owner
            .region()
            .fd(host_ipc::HostIpcWait)
            .create_pinned(Description::new(
                IpcBacking::Pipe {
                    object: poll_obj,
                    end: End::Reader,
                }
                .encode(),
                AccessMode::ReadOnly,
                StatusFlags::default(),
            ))
            .unwrap();
        let poll_table = owner.create_table(1024, 64).unwrap();
        owner
            .region()
            .fd(host_ipc::HostIpcWait)
            .install_pin(poll_table, Fd(4), &poll_pin, false)
            .unwrap();
        let mut poll_value = [0u8; 8];
        poll_value[..4].copy_from_slice(&4i32.to_ne_bytes());
        poll_value[4..6].copy_from_slice(&(carrick_abi::LINUX_POLLIN as i16).to_ne_bytes());
        let poll_token = owner
            .region()
            .begin_operation(IpcOperation {
                kind: IpcOpKind::PollWait,
                pin: poll_pin.into_raw(),
                object: poll_obj.to_raw(),
                mm: IpcMmKey(mm),
                value: carrick_el1_abi::ipc::IpcEventValue(u64::from_ne_bytes(poll_value)),
                orig_x0: 0x71_2000,
                nr: 73,
                handback: IpcHandback::Continue,
                ..IpcOperation::EMPTY
            })
            .unwrap();
        let raw_poll = poll_token.into_raw();
        let poll_key = host_ipc::wait_key(poll_obj, WaitFor::Readable).unwrap();
        let poll_snap = host_ipc::lane_snapshots(zone, poll_obj)[0].unwrap();
        let poll_rec_id = zone.alloc_record(identity).unwrap();
        let poll_rec_ref = zone.record_ref(poll_rec_id);
        {
            let guard = zone
                .object_wait(poll_key, &HostLockWait, &|owned| {
                    carrick_sched_core::LockWait::complete_object_wake(
                        &HostLockWait,
                        owned.zone(),
                        owned,
                    )
                })
                .unwrap();
            let sched_tok = host_ipc::to_sched_token(IpcOpToken::from_raw(raw_poll)).unwrap();
            guard.park(poll_snap, poll_rec_id, sched_tok).unwrap();
            guard
                .notify_object_host(
                    &mut |_| {},
                    &mut |_| {},
                    &carrick_sched_core::OwedPasses::new(),
                )
                .unwrap();
        }
        let executor::carrier::aarch64::ZoneWaitEnding::TerminalRetired {
            custody: poll_custody,
        } = executor::carrier::aarch64::zone_wait_ending(
            zone,
            poll_rec_ref,
            executor::carrier::aarch64::ZoneWaitResume::Terminal,
        )
        .unwrap()
        else {
            panic!("Terminal mode must return TerminalRetired for PollWait");
        };
        retire_terminal_custody(&dispatcher, &context, Some(mm), &mut engine, poll_custody)
            .unwrap();
        assert!(
            owner
                .region()
                .operation(&IpcOpToken::from_raw(raw_poll))
                .is_err(),
            "retire_terminal_custody must retire PollWait slot even when Control returns Blocked"
        );

        // Subcase C: Replayable Metadata token -> no IPC arena touch.
        let meta_token =
            carrick_sched_core::object_wait::OperationToken::metadata_request(42).unwrap();
        retire_terminal_custody(
            &dispatcher,
            &context,
            Some(mm),
            &mut engine,
            Some(meta_token),
        )
        .unwrap();
    }

    /// #4118 P0 (Bug D, `soft_run_two_threads_epoll_pwait_resumes_ipc_custody`):
    /// returning a served ring-owned member's host forward onto its slot must
    /// place it at the run-queue tail behind any already-queued peer (e.g. a
    /// preempted leader waiting to enter `epoll_pwait`), without inflating
    /// `el1_preemptions`, while still placing it at head when the slot is empty
    /// and refusing host-owned records.
    #[test]
    fn requeue_served_native_forward_places_member_at_tail_behind_preempted_peer() {
        let zone = Box::leak(zone());
        let slot = SlotId::new(0);
        let passes = carrick_sched_core::OwedPasses::new();
        let make_identity = |tid: u64, serial: u64| ThreadIdentity {
            tid,
            serial,
            mm: 0x4118,
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let peer = zone.alloc_record(make_identity(10, 10)).unwrap();
        let member = zone.alloc_record(make_identity(11, 11)).unwrap();
        assert!(zone.mark_native_owned(member));

        // Preempted peer is already waiting on slot 0; member is about to be
        // requeued onto slot 0 after its host forward completes.
        assert!(zone.requeue_preempted(slot, peer, &passes).is_queued());
        let preemptions_before = zone
            .counters
            .el1_preemptions
            .load(std::sync::atomic::Ordering::Relaxed);

        let mut engine = super::super::tests::CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                    gprs: [0; 31],
                    pc: 0x4000,
                    pstate: 0,
                    trap_pc: 0,
                    trap_pstate: 0,
                    sp_el0: 0x2000,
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
                    last_syscall_nr: Some(222),
                    last_syscall_orig_x0: 0,
                    last_fault_esr: 0,
                    last_exit_class: 0,
                    is_forked_child: false,
                    syscall_continuation: Some(
                        carrick_hal::threaded::Aarch64SyscallContinuationV1 {
                            sequence: 1,
                            state: 0,
                            trap_kind: 0,
                            response_action: 0,
                            flags: 0,
                            native_nr: 222,
                            args: [0; 6],
                            x8: 222,
                            resume_pc: 0x4004,
                            spsr: 0,
                            fp: 0x2100,
                            lr: 0x4010,
                            sp: 0x2000,
                            esr: 0,
                            return_value: 0,
                            resume_x16: 0,
                            resume_x17: 0,
                        },
                    ),
                    mm_generation: 0x4118,
                    asid_generation: 0x4118,
                },
            )),
            ..Default::default()
        };
        requeue_served_native_forward(&mut engine, zone, slot, member, 0x2000).unwrap();

        assert_eq!(
            zone.runnable_head(slot),
            Some(peer),
            "served native forward must queue behind an already-waiting peer, not cut ahead of it"
        );
        assert_eq!(zone.slot(slot).queued(), 2);
        assert_eq!(
            zone.counters
                .el1_preemptions
                .load(std::sync::atomic::Ordering::Relaxed),
            preemptions_before,
            "a served native forward is not an EL1 preemption"
        );

        // Negative: a host-owned record must still be refused.
        let host_rec = zone.alloc_record(make_identity(12, 12)).unwrap();
        assert!(
            requeue_served_native_forward(&mut engine, zone, slot, host_rec, 0).is_err(),
            "host-owned record must be refused by requeue_served_native_forward"
        );
    }

    /// #4118 / #4142: a ring-owned member (including a ring-born clone thread
    /// with `generation == 0`) switched onto `slot` that stops at a non-fault
    /// EL0 boundary must be requeued onto `slot`'s ring run queue with live EL0
    /// state preserved and zero host adoptions/refusals, while host-owned
    /// records are refused.
    #[test]
    fn requeue_switched_native_el0_preserves_el0_state_requeues_behind_peer_and_refuses_host_record()
     {
        // The requeue settles the slot's EL1 boundary through the published
        // region: hold the host-globals lease so no other test's owed
        // boundary is visible on slot 0 while this one runs.
        let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let zone = Box::leak(zone());
        let slot = SlotId::new(0);
        let passes = carrick_sched_core::OwedPasses::new();
        let make_identity = |tid: u64, serial: u64, generation: u64| ThreadIdentity {
            tid,
            serial,
            mm: 1,
            file_table: 1,
            generation,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let space_idx = zone.spaces.publish_closed(1, 0x1000, 0x2000).unwrap();
        zone.spaces.open(space_idx);
        zone.publish_slot(slot, 1, None, 1, &passes);
        let peer = zone.alloc_record(make_identity(20, 20, 0)).unwrap();
        // Ring-born clone thread (`generation == 0`, matching `lifecycle.rs:1738`).
        let member = zone.alloc_record(make_identity(21, 210, 0)).unwrap();
        assert!(zone.mark_native_owned(member));

        assert!(zone.requeue_preempted(slot, member, &passes).is_queued());
        assert_eq!(zone.switch_in(slot, &passes), Some(member));
        assert!(zone.requeue_preempted(slot, peer, &passes).is_queued());

        let mut gprs = [0u64; 31];
        gprs[0] = 0xdead_beef_cafe_0001;
        gprs[1] = 0x1122_3344_5566_7788;
        let mut engine = super::super::tests::CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                    gprs,
                    pc: 0x6000_1234,
                    pstate: 0x2000_0000,
                    // Distinct live, EL0t trap and EL1 vector PCs: the requeue
                    // must save the trap source for an EL0t stop.
                    trap_pc: 0x6000_5678,
                    trap_pstate: 0x2000_0000,
                    sp_el0: 0x7fff_f000,
                    elr_el1: 0x6000_9abc,
                    spsr_el1: 0x2000_0000,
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
                    tpidr_el0: 0x6000_8000,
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
                    mm_generation: 0x4142,
                    asid_generation: 0x4142,
                },
            )),
            ..Default::default()
        };
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
        let adoptions_before = zone
            .counters
            .exit_adoptions
            .load(std::sync::atomic::Ordering::Relaxed);
        let refusals_before = zone
            .counters
            .native_member_forward_refusals
            .load(std::sync::atomic::Ordering::Relaxed);

        let expected = SwitchedRecordIdentity::capture(zone, member);
        let state =
            requeue_switched_native_el0(&mut engine, &dispatcher, zone, slot, expected).unwrap();
        assert!(matches!(
            state,
            carrick_hal::threaded::GuestCpuState::Aarch64V1(ref cpu) if cpu.pc == 0x6000_1234 && cpu.gprs[0] == 0xdead_beef_cafe_0001
        ));
        assert_eq!(zone.slot(slot).current(), None);
        assert_eq!(zone.runnable_head(slot), Some(peer));
        assert_eq!(zone.slot(slot).queued(), 2);
        assert_eq!(
            zone.counters
                .exit_adoptions
                .load(std::sync::atomic::Ordering::Relaxed),
            adoptions_before
        );
        assert_eq!(
            zone.counters
                .native_member_forward_refusals
                .load(std::sync::atomic::Ordering::Relaxed),
            refusals_before
        );
        // SAFETY: member is queued off-CPU in this unit test.
        let saved = unsafe { *zone.record(member).ctx_mut() };
        assert_eq!(
            saved.native.pc, 0x6000_5678,
            "an EL0t stop saves the trap PC, not the live PC or the EL1 vector's ELR"
        );
        assert_eq!(saved.native.sp_el0, 0x7fff_f000);
        assert_eq!(saved.native.x[0], 0xdead_beef_cafe_0001);
        assert_eq!(saved.native.x[1], 0x1122_3344_5566_7788);

        // Negative: host-owned record even when OnCpu on slot must be refused.
        let host_rec = zone.alloc_record(make_identity(22, 22, 1)).unwrap();
        assert!(zone.requeue_preempted(slot, host_rec, &passes).is_queued());
        // Drain peer & member so host_rec becomes OnCpu.
        assert_eq!(zone.switch_in(slot, &passes), Some(peer));
        assert!(
            zone.requeue_checkpoint_tail(slot, peer, &passes)
                .is_queued()
        );
        assert_eq!(zone.switch_in(slot, &passes), Some(member));
        assert!(
            zone.requeue_checkpoint_tail(slot, member, &passes)
                .is_queued()
        );
        assert_eq!(zone.switch_in(slot, &passes), Some(host_rec));
        let host_expected = SwitchedRecordIdentity::capture(zone, host_rec);
        assert!(
            requeue_switched_native_el0(&mut engine, &dispatcher, zone, slot, host_expected)
                .is_err(),
            "host-owned record must be refused by requeue_switched_native_el0"
        );
    }

    /// #4118 P1: the requeue settles the boundary the switched member's own
    /// last served call left on `slot` (`settle_el1_boundary_for`) before it
    /// parks the member's context. A `ReplayOriginal { x0 }` restores the
    /// member's original argument 0 in its saved ctx, and the slot owes
    /// nothing afterwards: the next thread to stop on `slot` cannot inherit
    /// the member's boundary (HVF's loaded `(Some(current), _)` arm would
    /// otherwise consume it with the loaded thread's state).
    #[test]
    fn requeue_switched_native_el0_settles_the_members_owed_boundary_into_its_ctx() {
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let region = carrick_test_support::TestEl1Region::zeroed();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        let zone = Box::leak(zone());
        let slot = SlotId::new(0);
        let passes = carrick_sched_core::OwedPasses::new();
        let space_idx = zone.spaces.publish_closed(1, 0x1000, 0x2000).unwrap();
        zone.spaces.open(space_idx);
        zone.publish_slot(slot, 1, None, 1, &passes);
        let member = zone
            .alloc_record(ThreadIdentity {
                tid: 41,
                serial: 4118,
                mm: 1,
                file_table: 1,
                generation: 0,
                affinity: 1,
                ..Default::default()
            })
            .unwrap();
        assert!(zone.mark_native_owned(member));
        assert!(zone.requeue_preempted(slot, member, &passes).is_queued());
        assert_eq!(zone.switch_in(slot, &passes), Some(member));

        // The member's served call left a host commit owed: replay with its
        // original x0 (asymmetric high-bit value, distinct from the live x0).
        const ORIGINAL_X0: u64 = 0x8000_4118_00f0_0d01;
        const LIVE_X0: u64 = 0x0000_0000_0000_0041;
        let owed = region_current_task(&region, slot);
        owed.linux.record_commit_owed(ORIGINAL_X0);
        assert!(owed.linux.served_boundary_pending());

        let mut gprs = [0u64; 31];
        gprs[0] = LIVE_X0;
        gprs[1] = 0x7766_5544_3322_1100;
        let mut engine = super::super::tests::CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                    gprs,
                    pc: 0x6100_0010,
                    pstate: 0x2000_0000,
                    trap_pc: 0x6100_0020,
                    trap_pstate: 0x2000_0000,
                    sp_el0: 0x7fff_d000,
                    elr_el1: 0x6100_0030,
                    spsr_el1: 0x2000_0000,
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
                    mm_generation: 0x4118,
                    asid_generation: 0x4118,
                },
            )),
            ..Default::default()
        };
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
        let expected = SwitchedRecordIdentity::capture(zone, member);
        requeue_switched_native_el0(&mut engine, &dispatcher, zone, slot, expected).unwrap();

        assert!(
            !owed.linux.served_boundary_pending(),
            "the member's requeue must settle the boundary it owes on the slot"
        );
        assert_eq!(owed.linux.take_served_boundary(), None);
        assert_eq!(zone.slot(slot).current(), None);
        assert_eq!(zone.runnable_head(slot), Some(member));
        // SAFETY: member is queued off-CPU in this unit test.
        let saved = unsafe { *zone.record(member).ctx_mut() };
        assert_eq!(
            saved.native.x[0], ORIGINAL_X0,
            "the settled ReplayOriginal boundary restores the member's original x0"
        );
        assert_eq!(saved.native.x[1], 0x7766_5544_3322_1100);
        assert_eq!(saved.native.pc, 0x6100_0020);
        assert_eq!(saved.native.sp_el0, 0x7fff_d000);
    }

    /// #4118 / #4142: `requeue_switched_native_el0` must validate
    /// `slot.current() == Some(expected.record)` (`id` + non-zero
    /// `incarnation`), TaskKey `(tid, serial)` + `generation`, and `OnCpu`
    /// ownership BEFORE any boundary settlement, `ctx_mut()` write or enqueue
    /// attempt. Row 4 is the `Claim::OnCpu` precheck's own negative: the
    /// record is still `slot.current()` with an exact identity, but EL1 has
    /// already published its guest park (`Claim::Parked`) before switching it
    /// out. The refusal leaves its ctx byte-identical, its claim and the
    /// slot's current untouched, and the slot's owed `ServedBoundary` unsettled.
    #[test]
    fn requeue_switched_native_el0_refuses_off_slot_free_and_stale_identity_without_mutating_ctx() {
        use zerocopy::FromZeros as _;
        let zone = Box::leak(zone());
        let slot = SlotId::new(0);
        let passes = carrick_sched_core::OwedPasses::new();
        let make_identity = |tid: u64, serial: u64, generation: u64| ThreadIdentity {
            tid,
            serial,
            mm: 0,
            file_table: 1,
            generation,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let on_cpu = zone.alloc_record(make_identity(30, 300, 1)).unwrap();
        let off_slot = zone.alloc_record(make_identity(31, 310, 1)).unwrap();
        let free_rec = zone.alloc_record(make_identity(32, 320, 1)).unwrap();
        assert!(zone.mark_native_owned(on_cpu));
        assert!(zone.mark_native_owned(off_slot));
        assert!(zone.mark_native_owned(free_rec));

        assert!(zone.requeue_preempted(slot, on_cpu, &passes).is_queued());
        assert_eq!(zone.switch_in(slot, &passes), Some(on_cpu));
        assert!(zone.requeue_preempted(slot, off_slot, &passes).is_queued());

        let mut sentinel_on_cpu = Aarch64ParkedContext::new_zeroed();
        sentinel_on_cpu.native.pc = 0xfeed_face_0000;
        sentinel_on_cpu.native.x[0] = 0xdead_0000_beef_0000;
        let mut sentinel_off = Aarch64ParkedContext::new_zeroed();
        sentinel_off.native.pc = 0xfeed_face_0001;
        sentinel_off.native.x[0] = 0xdead_0000_beef_0001;
        let mut sentinel_free = Aarch64ParkedContext::new_zeroed();
        sentinel_free.native.pc = 0xfeed_face_0002;
        sentinel_free.native.x[0] = 0xdead_0000_beef_0002;
        // SAFETY: records are not executing on any vCPU in this unit test.
        unsafe {
            *zone.record(on_cpu).ctx_mut() = sentinel_on_cpu;
            *zone.record(off_slot).ctx_mut() = sentinel_off;
            *zone.record(free_rec).ctx_mut() = sentinel_free;
        }

        let mut gprs = [0u64; 31];
        gprs[0] = 0xbaad_f00d_cafe_9999;
        let mut engine = super::super::tests::CrashCaptureTestEngine {
            exec_support: true,
            snapshot_cpu: Some(carrick_hal::threaded::GuestCpuState::from_aarch64_v1(
                carrick_hal::threaded::Aarch64TaskCpuStateV1 {
                    gprs,
                    pc: 0x6000_9999,
                    pstate: 0x2000_0000,
                    trap_pc: 0x6000_9999,
                    trap_pstate: 0x2000_0000,
                    sp_el0: 0x7fff_e000,
                    elr_el1: 0x6000_9999,
                    spsr_el1: 0x2000_0000,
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
                    mm_generation: 0x4142,
                    asid_generation: 0x4142,
                },
            )),
            ..Default::default()
        };
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
        // The slot owes a boundary (a forwarded call's ReplayOriginal) that a
        // refusal must leave for the slot's real owner to settle.
        let host_globals = carrick_test_support::HostGlobalsLease::acquire();
        let region = carrick_test_support::TestEl1Region::zeroed();
        let _published = host_globals.publish_el1_region(region.as_ptr());
        let owed = region_current_task(&region, slot);
        owed.linux.record_commit_owed(0x8000_4118_0000_0a5a);
        assert!(owed.linux.served_boundary_pending());

        // 1. Off-slot `Claim::Queued` record refused without mutating ctx_mut().
        assert!(
            requeue_switched_native_el0(
                &mut engine,
                &dispatcher,
                zone,
                slot,
                SwitchedRecordIdentity::capture(zone, off_slot),
            )
            .is_err()
        );
        // SAFETY: off_slot is queued off-CPU.
        let after_off = unsafe { *zone.record(off_slot).ctx_mut() };
        assert_eq!(
            (after_off.native.pc, after_off.native.x[0]),
            (sentinel_off.native.pc, sentinel_off.native.x[0]),
            "refused off-slot record must keep ctx_mut byte-identical"
        );

        // 2. `Claim::Free` native-owned record refused without mutating ctx_mut() or enqueueing.
        let queued_before = zone.slot(slot).queued();
        assert!(
            requeue_switched_native_el0(
                &mut engine,
                &dispatcher,
                zone,
                slot,
                SwitchedRecordIdentity::capture(zone, free_rec),
            )
            .is_err()
        );
        // SAFETY: free_rec is never on any vCPU.
        let after_free = unsafe { *zone.record(free_rec).ctx_mut() };
        assert_eq!(
            (after_free.native.pc, after_free.native.x[0]),
            (sentinel_free.native.pc, sentinel_free.native.x[0]),
            "refused Claim::Free record must keep ctx_mut byte-identical"
        );
        assert_eq!(zone.slot(slot).queued(), queued_before);
        assert!(matches!(
            zone.record(free_rec).claim(),
            carrick_sched_core::Claim::Free
        ));

        // 3. Stale incarnation, wrong TaskKey (tid/serial), and wrong generation
        //    on the live OnCpu record must all be refused without mutating ctx_mut().
        let live = SwitchedRecordIdentity::capture(zone, on_cpu);
        for bad in [
            SwitchedRecordIdentity {
                record: RecordRef {
                    incarnation: live.record.incarnation.wrapping_add(1),
                    ..live.record
                },
                ..live
            },
            SwitchedRecordIdentity {
                record: RecordRef {
                    incarnation: 0,
                    ..live.record
                },
                ..live
            },
            SwitchedRecordIdentity {
                tid: live.tid + 1,
                ..live
            },
            SwitchedRecordIdentity {
                serial: live.serial + 1,
                ..live
            },
            SwitchedRecordIdentity {
                generation: live.generation + 1,
                ..live
            },
        ] {
            assert!(
                requeue_switched_native_el0(&mut engine, &dispatcher, zone, slot, bad).is_err(),
                "mismatched/stale SwitchedRecordIdentity {bad:?} must be refused"
            );
            // SAFETY: on_cpu is stopped in this unit test.
            let after_on_cpu = unsafe { *zone.record(on_cpu).ctx_mut() };
            assert_eq!(
                (after_on_cpu.native.pc, after_on_cpu.native.x[0]),
                (sentinel_on_cpu.native.pc, sentinel_on_cpu.native.x[0]),
                "refused stale/mismatched identity {bad:?} must keep ctx_mut byte-identical"
            );
            assert_eq!(zone.slot(slot).current(), Some(on_cpu));
            assert!(
                owed.linux.served_boundary_pending(),
                "refused stale/mismatched identity {bad:?} must leave the slot's boundary owed"
            );
        }

        // 4. Current on `slot` with an exact identity, but no longer OnCpu:
        //    EL1 published the running record's guest park (the production
        //    `publish_guest_park` CAS OnCpu -> Parked) and the vCPU stopped
        //    before EL1 switched it out. Only the `Claim::OnCpu` precheck
        //    refuses this before the boundary settles and ctx is written.
        let seq = zone.next_seq(on_cpu);
        {
            let guard = zone.futex_bucket(0, 0x4118_9000);
            zone.enqueue(&guard, on_cpu, seq, 0, 0x4118_9000, u32::MAX, 0)
                .unwrap();
            assert!(zone.publish_guest_park(&guard, slot, on_cpu, seq));
        }
        assert_eq!(
            zone.record(on_cpu).claim(),
            carrick_sched_core::Claim::Parked { seq }
        );
        assert_eq!(zone.slot(slot).current(), Some(on_cpu));
        let parked_identity = SwitchedRecordIdentity::capture(zone, on_cpu);
        assert_eq!(
            parked_identity, live,
            "the parked record keeps its exact identity"
        );
        let queued_before = zone.slot(slot).queued();
        let err =
            requeue_switched_native_el0(&mut engine, &dispatcher, zone, slot, parked_identity)
                .expect_err("a current record EL1 already parked must not be requeued");
        // SAFETY: on_cpu is stopped in this unit test.
        let after_parked = unsafe { *zone.record(on_cpu).ctx_mut() };
        assert_eq!(
            after_parked, sentinel_on_cpu,
            "a refused parked record must keep ctx_mut byte-identical"
        );
        assert_eq!(
            zone.record(on_cpu).claim(),
            carrick_sched_core::Claim::Parked { seq }
        );
        assert_eq!(zone.slot(slot).current(), Some(on_cpu));
        assert_eq!(zone.slot(slot).queued(), queued_before);
        assert_eq!(
            owed.linux.take_served_boundary(),
            Some(carrick_el1_abi::ServedBoundary::ReplayOriginal {
                x0: 0x8000_4118_0000_0a5a
            }),
            "a refused requeue must leave the slot's owed boundary unsettled"
        );
        assert!(
            err.to_string().contains("is not OnCpu on this slot"),
            "refused by the OnCpu precheck, not a later step: {err}"
        );
    }

    /// #4118 P0 #1: on a loaded HVF lane, a switched-in native-owned member
    /// must NEVER be transferred to host custody by `handback_switched_current`;
    /// it returns the typed, counted, named
    /// `RuntimeError::NativeMemberForwardUnsupported` outcome and leaves the
    /// zone record, `exit_adoptions`, and pending adoption queue untouched.
    #[test]
    fn handback_switched_current_refuses_native_owned_member_without_host_adoption() {
        let zone = Box::leak(zone());
        let slot = SlotId::from_index(0).unwrap();
        let passes = carrick_sched_core::OwedPasses::new();
        let member = zone
            .alloc_record(ThreadIdentity {
                tid: 4125,
                serial: 4125,
                mm: 0,
                file_table: 4,
                generation: 1,
                affinity: 1,
                ..Default::default()
            })
            .unwrap();
        assert!(zone.mark_native_owned(member));
        assert!(zone.requeue_preempted(slot, member, &passes).is_queued());
        assert_eq!(zone.switch_in(slot, &passes), Some(member));

        let mut engine = super::super::tests::CrashCaptureTestEngine::default();
        let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
        let adoptions_before = zone
            .counters
            .exit_adoptions
            .load(std::sync::atomic::Ordering::Relaxed);
        let err = handback_switched_current(
            &mut engine,
            &dispatcher,
            zone,
            slot,
            member,
            ZoneExit::Syscall { completed: false },
        )
        .expect_err("native-owned member must never be handed back to host custody");
        assert!(
            matches!(
                err,
                RuntimeError::NativeMemberForwardUnsupported {
                    lane: "persistent_loaded",
                    slot: 0,
                    record,
                    incarnation,
                    native: None,
                } if record == member.raw() && incarnation == zone.record_ref(member).incarnation
            ),
            "expected typed NativeMemberForwardUnsupported, got {err:?}"
        );
        assert_eq!(
            zone.counters
                .native_member_forward_refusals
                .load(std::sync::atomic::Ordering::Acquire),
            1,
            "per-carrier zone refusal counter must increment by exactly 1"
        );
        assert_eq!(
            zone.counters
                .exit_adoptions
                .load(std::sync::atomic::Ordering::Relaxed),
            adoptions_before,
            "refused native-owned member must not increment exit_adoptions"
        );
        assert!(
            matches!(
                zone.record(member).claim(),
                carrick_sched_core::Claim::OnCpu { .. }
            ),
            "refused native-owned member must remain untouched on its slot claim"
        );
    }
}
