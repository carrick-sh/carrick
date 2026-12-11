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
use carrick_kernel::dispatch::carrier_loop::ZoneExitSettlement;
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
    /// Stopped at an EL0 instruction (a kick, a direct EL0 abort, a halt) or
    /// at an EL0 fault the EL1 vector forwarded (resume at the faulting
    /// instruction).
    El0,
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
            ZoneExit::Syscall { completed: false } | ZoneExit::El0 => {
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
        ZoneExit::El0 => {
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
) -> Option<DispatchOutcome> {
    // A producer notification is not a guest result. A signal interruption
    // must, however, complete the original syscall before entering a handler.
    // service_outcome preserves any committed read prefix and derives restart
    // from the original syscall, not this internal zone wait's Never policy.
    match completion {
        carrick_kernel::kernel::continuation::ContinuationCompletion::Errno(errno)
            if *errno == carrick_abi::LINUX_EINTR =>
        {
            Some(DispatchOutcome::Errno { errno: *errno })
        }
        _ => None,
    }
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
    // Delivers what the served call owed (inotify, IPC).
    let boundary =
        carrick_kernel::el1_delegation::settle_el1_boundary_for(slot.raw().into(), dispatcher);
    let state = engine.snapshot_guest_state_for_publication()?;
    let (ctx_state, completed) = settle_served_state(state.clone(), boundary);
    let ctx = zone_ctx_from_state(
        &ctx_state,
        match exit {
            ZoneExit::Syscall { .. } => ZoneExit::Syscall { completed },
            ZoneExit::El0 => ZoneExit::El0,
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
    scheduler_address: u64,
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
        let Some(guard) = zone.lock(
            ZoneTables::bucket_of_with_context(mm, scheduler_address),
            &HostLockWait,
        ) else {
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
                        .enqueue_observed(
                            &guard,
                            record,
                            seq,
                            mm,
                            scheduler_address,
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

/// Exact native expiry target with retained carrier mapping custody.
pub(crate) struct NativeDeadlineTarget {
    zone: &'static carrick_el1_abi::ZoneTables,
    _mapping: Box<dyn Send + Sync>,
    numer: std::num::NonZeroU32,
    denom: std::num::NonZeroU32,
}
impl NativeDeadlineTarget {
    /// The HVF binding uses host monotonic ticks for guest CNTVCT. Validate
    /// its scale before any executor can transfer a native deadline.
    pub(crate) fn new(
        zone: &'static carrick_el1_abi::ZoneTables,
        mapping: Box<dyn Send + Sync>,
    ) -> Option<Self> {
        let scale = carrick_host::clock::tick_scale()?;
        Some(Self {
            zone,
            _mapping: mapping,
            numer: std::num::NonZeroU32::new(scale.numer)?,
            denom: std::num::NonZeroU32::new(scale.denom)?,
        })
    }
}
impl crate::deadline_driver::DeadlineTarget for NativeDeadlineTarget {
    fn remaining(&self) -> Option<std::time::Duration> {
        self.zone.native_timed_park().map(|park| {
            let ticks = park
                .deadline
                .raw()
                .saturating_sub(carrick_host::clock::monotonic_ticks());
            // Round upwards: even a sub-nanosecond residual must sleep rather
            // than repeatedly ask the index about a deadline still in future.
            let ns = (u128::from(ticks) * u128::from(self.numer.get()))
                .div_ceil(u128::from(self.denom.get()));
            std::time::Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
        })
    }
    fn expire(&self) {
        carrick_kernel::el1_zone::expire_native_timers(
            self.zone,
            carrick_guest_arch::CounterTick::new(carrick_host::clock::monotonic_ticks()),
        );
    }
}

/// How long until the guest virtual counter reaches `deadline` (guest
/// `CNTVCT_EL0` is the host's `mach_absolute_time` tick count).
fn until_deadline(deadline: u64) -> std::time::Duration {
    let ticks = deadline.saturating_sub(carrick_host::clock::monotonic_ticks());
    let scale = carrick_host::clock::tick_scale()
        .unwrap_or(carrick_host::clock::TickScale { numer: 1, denom: 1 });
    let ns = u128::from(ticks) * u128::from(scale.numer) / u128::from(scale.denom.max(1));
    std::time::Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
}

fn owns_installed_space(
    zone_mm: Option<u64>,
    installed: u64,
    terminal: bool,
    exit_requested: bool,
) -> bool {
    zone_mm.is_none_or(|mm| mm == installed || ((terminal || exit_requested) && installed == 0))
}

#[cfg(test)]
mod terminal_space_tests {
    use super::owns_installed_space;

    #[test]
    fn sibling_owned_terminal_accepts_its_vacated_zone_slot() {
        assert!(owns_installed_space(Some(1), 0, false, true));
        assert!(!owns_installed_space(Some(1), 2, false, true));
        assert!(!owns_installed_space(Some(1), 0, false, false));
    }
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
        let (current, own, requeued) =
            match carrick_kernel::dispatch::carrier_loop::settle_zone_exit(zone, slot) {
                ZoneExitSettlement::Released => {
                    return self.own_space_installed(zone, slot).map(|()| None);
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
            (None, None) => return self.own_space_installed(zone, slot).map(|()| None),
            (Some(current), _) => {
                // Another thread is on the vCPU. Take it off with its live
                // state; this executor claims it next. This job's thread,
                // which EL1 parked, settles below.
                handback_switched_current(
                    engine,
                    &self.kernel.dispatcher,
                    zone,
                    slot,
                    current,
                    exit,
                )?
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

    /// This job's own thread is on the vCPU again: EL1 installed its address
    /// space before it ran it (EL1 increment 2), so the exit is this
    /// thread's to handle. Anything else would let the host resolve a fault
    /// or run a syscall against the wrong address space: fail loud. A terminal
    /// continuation is host-only and its materialized save deliberately
    /// vacates this same slot to maintenance space zero. A resident sibling
    /// can observe that vacated slot after the terminal owner requests this
    /// exact thread's exit. Both states still belong to the exiting group,
    /// but no foreign process space does.
    fn own_space_installed(
        &self,
        zone: &ZoneTables,
        slot: SlotId,
    ) -> Result<(), ProductionHvpatchPollError> {
        let installed = zone.installed_space(slot);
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
        match self.state.zone_mm {
            Some(mm)
                if !owns_installed_space(
                    self.state.zone_mm,
                    installed,
                    self.phase.is_terminal_transition(),
                    exit_requested,
                ) =>
            {
                Err(RuntimeError::Configuration(format!(
                    "EL1 zone slot {slot:?} returned the loaded thread of address space {mm} \
                 with address space {installed} installed"
                ))
                .into())
            }
            _ => Ok(()),
        }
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
            Some((zone, slot)) => self.own_space_installed(zone, slot),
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
        let wait = carrick_kernel::kernel::continuation::ZoneWait::new(save.record, seq);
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
        let (record, seq, state) = match park_zone_futex_record(
            engine,
            context,
            generation,
            queue,
            uaddr.guest_address(),
            uaddr.scheduler_address(),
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
        use carrick_sched_core::object_wait::OperationToken;
        let Some((zone, mm)) = zone_for(self.state.zone_mm) else {
            return Err(RuntimeError::Configuration(
                "IPC lock wait has no exact carrier zone".to_owned(),
            )
            .into());
        };
        if !std::ptr::eq(zone, pending.zone()) {
            return Err(RuntimeError::Configuration(
                "IPC lock wait names another carrier's zone".to_owned(),
            )
            .into());
        }
        let state = engine.snapshot_guest_state_for_publication()?;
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
        let ctx = zone_ctx_from_state(&state, exit)?;
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("IPC lock wait lost its Kernel context".to_owned())
        })?;
        let identity = ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(self.state.linux_tid.raw()).raw(),
            serial: context.thread().key().serial.raw(),
            mm,
            file_table: context.resources().files().id().raw(),
            generation: control
                .current_submission_key()
                .map(|(_, generation)| generation.raw())
                .unwrap_or(0),
            affinity_source: context.thread().control_slot().affinity_source(),
            affinity: context.thread().affinity().words()[0],
            lifecycle_page: 0,
            control_slot: 0,
        };
        // The owner-wait receipt `consume_owner_zone` authenticates.
        let token = OperationToken::metadata_request(context.thread().key().serial.raw())
            .ok_or_else(|| {
                RuntimeError::Configuration("IPC lock wait serial is zero".to_owned())
            })?;
        let record = zone.alloc_record(identity).map_err(|error| {
            RuntimeError::Configuration(format!("IPC lock wait record unavailable: {error:?}"))
        })?;
        // SAFETY: this freshly allocated record has not been published.
        unsafe { *zone.record(record).ctx_mut() = parked_context(&ctx, &state, identity)? };
        let seq = zone.next_seq(record);
        if let Err((error, _token)) = pending.defer(record, token) {
            // Nothing was transferred; a release race is not an error here
            // (it hands the enrolled record back), so this is an invariant.
            zone.free_record(record);
            return Err(RuntimeError::Configuration(format!(
                "IPC lock wait enrollment refused: {error:?}"
            ))
            .into());
        }
        zone.counters
            .host_parks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let origin = self.state.owner_wait_origin()?;
        let resume = OwnedSyscallResume::IpcLock(pending);
        let exit = self.settle_into_zone(
            control,
            continuation::quantum::ZoneSave {
                base: state,
                record: zone.record_ref(record),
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
        use carrick_sched_core::object_wait::{ObjectWaitError, OperationToken};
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
        let Some((zone, mm)) = zone_for(zone_mm) else {
            return Err(RuntimeError::Configuration(
                "owner memory wait has no exact carrier zone".to_owned(),
            )
            .into());
        };
        let region = carrick_el1_abi::get_el1_region_host_ptr();
        if region == 0 {
            return Err(RuntimeError::Configuration(
                "owner memory wait has no carrier portal".to_owned(),
            )
            .into());
        }
        // SAFETY: the live engine retains this carrier's complete ABI region;
        // authenticate_wait independently checks its relation to `zone`.
        let slots = unsafe {
            &*((region + carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                as *const carrick_el1_abi::MmPortalSlots)
        };
        let syscall_state = match &action {
            OwnerMemoryAction::Syscall { .. } => {
                let state = engine.snapshot_guest_state_for_publication()?;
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
                let ctx = zone_ctx_from_state(&state, exit)?;
                Some((state, ctx, request))
            }
            OwnerMemoryAction::Retained | OwnerMemoryAction::Fault => None,
        };
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("owner wait lost its Kernel context".to_owned())
        })?;
        let identity = ThreadIdentity {
            tid: carrick_el1_abi::El1TaskId::from_linux_tid(self.state.linux_tid.raw()).raw(),
            serial: context.thread().key().serial.raw(),
            mm,
            file_table: context.resources().files().id().raw(),
            generation: control
                .current_submission_key()
                .map(|(_, generation)| generation.raw())
                .unwrap_or(0),
            affinity_source: context.thread().control_slot().affinity_source(),
            affinity: context.thread().affinity().words()[0],
            lifecycle_page: 0,
            control_slot: 0,
        };
        let enrollment = match slots.authenticate_wait(zone, wait) {
            Ok(enrollment) => enrollment,
            Err(ObjectWaitError::Stale) if matches!(action, OwnerMemoryAction::Fault) => {
                return self.resume_fault_owner_ready(
                    engine,
                    control,
                    Some(carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit),
                );
            }
            Err(error) => {
                return Err(RuntimeError::Configuration(format!(
                    "owner wait receipt rejected: {error:?}"
                ))
                .into());
            }
        };
        let token = OperationToken::metadata_request(context.thread().key().serial.raw())
            .ok_or_else(|| RuntimeError::Configuration("owner wait serial is zero".to_owned()))?;
        let record = zone.alloc_record(identity).map_err(|error| {
            RuntimeError::Configuration(format!("owner wait record unavailable: {error:?}"))
        })?;
        // SAFETY: this freshly allocated record has not been published.
        if let Some((state, ctx, _)) = &syscall_state {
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
                match (action, syscall_state) {
                    (OwnerMemoryAction::Syscall { frame, resume }, Some((state, _, request))) => {
                        let origin = self.state.owner_wait_origin()?;
                        let exit = self.settle_into_zone(
                            control,
                            continuation::quantum::ZoneSave {
                                base: state,
                                record: zone.record_ref(record),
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
                    (OwnerMemoryAction::Retained, None) => {
                        let wait = carrick_kernel::kernel::continuation::ZoneWait::new(
                            zone.record_ref(record),
                            seq,
                        );
                        let continuation = carrick_kernel::kernel::continuation::BlockedContinuation::from_retained_memory_zone_park(
                            context,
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
                    (OwnerMemoryAction::Fault, None) => {
                        let zone_wait = carrick_kernel::kernel::continuation::ZoneWait::new(
                            zone.record_ref(record),
                            seq,
                        );
                        let continuation = carrick_kernel::kernel::continuation::BlockedContinuation::from_fault_owner_zone_park(
                            context,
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
                        carrick_kernel::el1_zone::cancel(zone.record_ref(record));
                        Err(RuntimeError::Configuration(
                            "owner wait capture changed action".to_owned(),
                        )
                        .into())
                    }
                }
            }
            Err((error @ (ObjectWaitError::Changed | ObjectWaitError::Stale), _token)) => {
                zone.free_record(record);
                match action {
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
                        matches!(error, ObjectWaitError::Stale).then_some(
                            carrick_kernel::kernel::continuation::OwnerWaitCancellation::GroupExit,
                        ),
                    ),
                }
            }
            Err((error, _token)) => {
                zone.free_record(record);
                Err(RuntimeError::Configuration(format!(
                    "owner wait enrollment refused: {error:?}"
                ))
                .into())
            }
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
        use carrick_kernel::kernel::continuation::{ContinuationCompletion, OwnerWaitCancellation};
        let cancellation = match result.completion {
            ContinuationCompletion::OwnerCancelled(cancellation) => Some(cancellation),
            _ if result
                .reserved_signal()
                .is_some_and(|signal| signal.signum() == carrick_abi::LINUX_SIGKILL) =>
            {
                Some(OwnerWaitCancellation::Carrier)
            }
            _ => None,
        };
        let context = self.state.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("owner zone resume lost context".to_owned())
        })?;
        let resume = match super::owner_wait::OwnerWait::new((), resume).settle(
            || {
                cancellation.or_else(|| {
                    carrick_kernel::kernel::continuation::owner_wait_cancellation(context)
                })
            },
            |()| true,
        ) {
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
        let interruption = owner_wait_interruption(&result.completion);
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
        let Some(rec) = zone.live(record) else {
            if fault
                && matches!(
                    result.completion,
                    carrick_kernel::kernel::continuation::ContinuationCompletion::OwnerCancelled(_)
                )
            {
                self.state.service_kernel_context = Some(context.retain_exact());
                return Ok(result);
            }
            return Err(RuntimeError::Configuration(format!(
                "owner wait record {record:?} is gone"
            ))
            .into());
        };
        // SAFETY: the host owns this handed-back record and has consumed its
        // exact completion event. The token is the metadata-form receipt
        // installed by owner_memory_park, not an IPC operation.
        let token = unsafe { rec.take_object_operation() };
        zone.free_record(record.id);
        if token.and_then(|token| token.metadata_generation())
            != Some(context.thread().key().serial.raw())
        {
            return Err(RuntimeError::Configuration(
                "owner wait wake returned another operation".to_owned(),
            )
            .into());
        }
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
        let (x0, disposition) = match executor::carrier::aarch64::zone_wait_ending(
            zone,
            record,
            executor::carrier::aarch64::ZoneWaitResume::Active,
        )
        .map_err(|error| RuntimeError::Configuration(format!("EL1 {error}")))?
        {
            executor::carrier::aarch64::ZoneWaitEnding::Finished {
                value, disposition, ..
            } => (value, disposition),
            executor::carrier::aarch64::ZoneWaitEnding::TerminalRetired => {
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
        if disposition == carrick_sched_core::object_wait::ResumeDisposition::UserReturn
            && let Some(value) = x0
        {
            engine
                .set_reg(carrick_hal::Reg::X(0), value as u64)
                .map_err(|error| {
                    RuntimeError::Configuration(format!("EL1 zone resume x0: {error}"))
                })?;
        }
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
    /// The call is complete with this outcome (SIGPIPE already marked).
    Complete(DispatchOutcome),
    /// The call took no effect: dispatch the original call on the host path.
    /// A timed epoll wait's timeout argument (`x3`) was already rewritten
    /// to what is left of its deadline ([`restart_with_remaining`]).
    Restart,
    /// Destination ownership is unavailable; retain the exact operation.
    OwnerMemory {
        pending: host_ipc::RetainedIpcOperation,
        outcome: DispatchOutcome,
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

/// Map a completed host IPC outcome onto the syscall result, marking
/// SIGPIPE for the calling thread when owed (unless ignored).
fn ipc_complete(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    tid: ThreadId,
    result: i64,
    sigpipe: bool,
) -> DispatchOutcome {
    if sigpipe && !dispatcher.signal_is_ignored(context, carrick_abi::LINUX_SIGPIPE) {
        dispatcher.mark_signal_pending(context, tid, carrick_abi::LINUX_SIGPIPE);
    }
    ipc_result(result)
}

fn ipc_result(result: i64) -> DispatchOutcome {
    match LinuxErrno::from_guest_retval(result) {
        Some(errno) => DispatchOutcome::Errno { errno },
        None => DispatchOutcome::Returned { value: result },
    }
}

fn ipc_complete_for_owner(
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    context: &carrick_kernel::kernel::KernelContext,
    tid: ThreadId,
    result: i64,
    sigpipe: bool,
    producer: &mut super::signal_ingress_producer::HostSignalIngressProducer,
) -> Result<DispatchOutcome, RuntimeError> {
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
        return Ok(ipc_result(result));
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
        host_ipc::IpcHostOutcome::OwnerMemory { token, outcome } => IpcHandbackRoute::OwnerMemory {
            pending: host_ipc::RetainedIpcOperation::new(context.kernel(), token)
                .map_err(|error| ipc_error("retain owner copyout", error))?,
            outcome: *outcome,
        },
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

impl<E: ThreadedEngine + 'static> ThreadRuntimeState<E> {
    pub(super) fn resume_ipc_copyout(
        &mut self,
        kernel: &Kernel,
        engine: &mut E,
        pending: host_ipc::RetainedIpcOperation,
    ) -> Result<DispatchOutcome, RuntimeError> {
        let object = pending
            .object()
            .map_err(|error| ipc_error("retained object", error))?;
        let snapshots =
            carrick_kernel::el1_zone::zone().map(|zone| host_ipc::lane_snapshots(zone, object));
        let context = self.service_kernel_context.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("IPC copyout lost its context".to_owned())
        })?;
        let outcome = pending
            .resume(context, IpcMmKey(self.zone_mm.unwrap_or(0)), engine)
            .map_err(|error| ipc_error("resume copyout", error))?;
        match ipc_route(
            &kernel.dispatcher,
            context,
            self.this_tid,
            outcome,
            snapshots,
            &mut self.external_signals,
        )? {
            IpcHandbackRoute::Complete(outcome) => Ok(outcome),
            IpcHandbackRoute::Park(park) => {
                self.pending_ipc_park = Some(park);
                Ok(DispatchOutcome::Returned { value: 0 })
            }
            IpcHandbackRoute::OwnerMemory { pending, outcome } => {
                self.pending_ipc_owner = Some(pending);
                Ok(outcome)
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

/// How an attempt to park an IPC operation on an HVPatch job ended.
enum IpcParkAttempt {
    Parked(executor::ExecutorExit),
    /// Readiness changed between the check and the park: the operation
    /// (token returned) runs again.
    Changed(IpcOpToken),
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
        outcome: DispatchOutcome,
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
    let mut route = match cause {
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
    loop {
        match route {
            IpcHandbackRoute::Complete(outcome) => {
                let value = match outcome {
                    DispatchOutcome::Errno { errno } => errno.guest_retval(),
                    DispatchOutcome::Returned { value } => value,
                    _ => 0,
                };
                let pc = engine.current_pc()?;
                engine
                    .set_reg(carrick_hal::Reg::X(0), value as u64)
                    .map_err(|error| ipc_error("resume x0", error))?;
                engine
                    .set_reg(carrick_hal::Reg::Pc, pc.wrapping_add(4))
                    .map_err(|error| ipc_error("resume pc", error))?;
                return Ok(IpcResumeOutcome::Ready);
            }
            IpcHandbackRoute::OwnerMemory { pending, outcome } => {
                return Ok(IpcResumeOutcome::OwnerMemory {
                    request,
                    pending,
                    outcome,
                });
            }
            // At the SVC with the original registers: the call runs
            // again after any handler (it took no effect).
            IpcHandbackRoute::Restart => return Ok(IpcResumeOutcome::Ready),
            IpcHandbackRoute::Park(park) => {
                match ipc_park_record(
                    context,
                    zone_mm,
                    submission_generation,
                    engine,
                    ZoneExit::El0,
                    request,
                    park,
                )? {
                    IpcRecordParkAttempt::Parked {
                        state,
                        record,
                        seq,
                        deadline,
                    } => {
                        return Ok(IpcResumeOutcome::Parked {
                            state,
                            record,
                            seq,
                            deadline,
                            request,
                        });
                    }
                    IpcRecordParkAttempt::Changed(token) => {
                        route = ipc_continue_operation(
                            dispatcher,
                            context,
                            this_tid,
                            zone_mm,
                            engine,
                            token,
                            external_signals,
                        )?;
                    }
                }
            }
        }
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

    /// Park this job's thread on the object wait queue of an IPC operation
    /// the host could not finish, then settle the job into a zone wait.
    fn ipc_park_attempt(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        exit: ZoneExit,
        request: SyscallRequest,
        park: IpcPark,
    ) -> Result<IpcParkAttempt, ProductionHvpatchPollError> {
        let context = self
            .kernel
            .dispatcher
            .capture_kernel_context(self.state.linux_tid)
            .map_err(|error| ipc_error("park context", error))?;
        let generation = control
            .current_submission_key()
            .map(|(_, generation)| generation.raw())
            .unwrap_or(0);
        match ipc_park_record(
            &context,
            self.state.zone_mm,
            generation,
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
                if matches!(exit, ZoneExit::Syscall { .. }) {
                    engine.discard_terminal_syscall_continuation()?;
                    self.state.retire_syscall()?;
                }
                self.settle_ipc_park(control, state, record, seq, deadline, request)
                    .map(IpcParkAttempt::Parked)
            }
            IpcRecordParkAttempt::Changed(token) => Ok(IpcParkAttempt::Changed(token)),
        }
    }

    /// Run the owned operation again on the host (no signal is pending at
    /// this boundary), with fresh wait snapshots taken before the check.
    fn ipc_continue(
        &mut self,
        engine: &mut E,
        token: IpcOpToken,
    ) -> Result<IpcHandbackRoute, ProductionHvpatchPollError> {
        let context = self
            .kernel
            .dispatcher
            .capture_kernel_context(self.state.linux_tid)
            .map_err(|error| ipc_error("continuation context", error))?;
        Ok(ipc_continue_operation(
            &self.kernel.dispatcher,
            &context,
            self.state.this_tid,
            self.state.zone_mm,
            engine,
            token,
            &mut self.state.external_signals,
        )?)
    }

    /// The handback's operation must wait: park it; a readiness change
    /// before the park runs it again (completing the syscall if it can).
    pub(super) fn ipc_park(
        &mut self,
        engine: &mut E,
        control: &mut executor::HvpatchQuantumControl<'_, '_>,
        frame: carrick_hal::RawSyscall,
        mut park: IpcPark,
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
        loop {
            match self.ipc_park_attempt(engine, control, exit, request, park)? {
                IpcParkAttempt::Parked(exit) => return Ok(exit),
                IpcParkAttempt::Changed(token) => match self.ipc_continue(engine, token)? {
                    IpcHandbackRoute::Park(next) => park = next,
                    IpcHandbackRoute::Complete(outcome) => {
                        if matches!(exit, ZoneExit::El0) {
                            self.state.ipc_user_return = Some(request);
                        }
                        return self.route_outcome(engine, control, frame, outcome);
                    }
                    IpcHandbackRoute::OwnerMemory { pending, outcome } => {
                        if matches!(exit, ZoneExit::El0) {
                            self.state.ipc_user_return = Some(request);
                        }
                        self.state.pending_ipc_owner = Some(pending);
                        return self.route_outcome(engine, control, frame, outcome);
                    }
                    IpcHandbackRoute::Restart => {
                        return Err(RuntimeError::Configuration(
                            "IPC continuation restarted after taking effect".to_owned(),
                        )
                        .into());
                    }
                },
            }
        }
    }

    /// A zone record holding an IPC operation was loaded from its record
    /// (the thread is at its SVC with the original registers): decide the
    /// operation by how the wait ended. `Some(exit)`: it parked again.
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
                outcome,
            } => {
                self.state.ipc_user_return = Some(request);
                self.state.pending_ipc_owner = Some(pending);
                let frame = carrick_hal::RawSyscall {
                    current_guest_sp: None,
                    number: request.number,
                    args: request.args.0,
                    guest_abi: request.guest_abi,
                    native_number: request.native_number,
                };
                self.route_outcome(engine, control, frame, outcome)
                    .map(Some)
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

    #[test]
    fn el1_ipc_completion_maps_results_and_marks_sigpipe_unless_ignored() {
        let (dispatcher, context, tid) = dispatcher_and_context();
        assert_eq!(
            ipc_complete(&dispatcher, &context, tid, 65536, true),
            DispatchOutcome::Returned { value: 65536 }
        );
        assert!(sigpipe_pending(&context), "SIGPIPE after a partial write");
        context
            .thread()
            .update_signal_state(|s| s.replace_pending_entries(&[]));
        let epipe = carrick_abi::LINUX_EPIPE.guest_retval();
        assert_eq!(
            ipc_complete(&dispatcher, &context, tid, epipe, false),
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EPIPE
            }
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
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EPIPE
            }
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
    }
}
