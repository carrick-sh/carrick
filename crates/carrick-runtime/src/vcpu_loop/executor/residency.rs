//! Lazy vCPU register residency tracking and materialization authority for HVPatch executors.

use crate::trap::TrapError;
use carrick_hal::threaded::GuestCpuState;
use carrick_kernel::kernel::objects::ExecutorId;

/// Typed residency generation counter for a persistent executor vCPU.
///
/// Bumping this generation invalidates any previous resident tokens held by
/// tasks that ran on this vCPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ResidencyGeneration(u64);

impl ResidencyGeneration {
    pub const INITIAL: Self = Self(1);

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Self {
        Self(self.0.wrapping_add(1).max(1))
    }
}

/// Which authority owns completion after an exact zone handback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneResumeOrigin {
    /// The guest operation owns the record's completed architectural state.
    GuestRecord,
    /// A host operation retains its original mailbox syscall continuation.
    HostTrap,
    /// A host operation retains an EL0 syscall frame without a mailbox trap.
    HostEl0,
}

/// The authoritative register residency of a parked task.
///
/// A task is either `Materialized` with an exact architectural [`GuestCpuState`],
/// or `Resident` on an executor's vCPU with an exact [`ResidencyGeneration`].
///
/// Under the "rule in a comment is a bug" standard, this enum has no method
/// returning registers directly from `Resident`; consumers that need registers
/// must go through the typed accessor (`materialize` / `materialize_with`), which
/// requests materialization from the owning executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TaskCpuResidency {
    Materialized(GuestCpuState),
    Resident {
        executor: ExecutorId,
        generation: ResidencyGeneration,
    },
    /// Parked in the in-guest zone. On host handback, `origin` selects
    /// either the record's completed guest context or the retained host
    /// frame in `base`; a host wake alone never completes the syscall.
    Zone {
        base: GuestCpuState,
        record: carrick_el1_abi::RecordRef,
        origin: ZoneResumeOrigin,
    },
}

impl TaskCpuResidency {
    pub fn is_resident_on(&self, executor: ExecutorId, generation: ResidencyGeneration) -> bool {
        match self {
            Self::Resident {
                executor: resident_executor,
                generation: resident_generation,
            } => *resident_executor == executor && *resident_generation == generation,
            Self::Materialized(_) | Self::Zone { .. } => false,
        }
    }

    pub fn resident_authority(&self) -> Option<(ExecutorId, ResidencyGeneration)> {
        match self {
            Self::Resident {
                executor,
                generation,
            } => Some((*executor, *generation)),
            Self::Materialized(_) | Self::Zone { .. } => None,
        }
    }

    pub fn as_materialized(&self) -> Option<&GuestCpuState> {
        match self {
            Self::Materialized(cpu) => Some(cpu),
            Self::Resident { .. } | Self::Zone { .. } => None,
        }
    }

    /// Obtain the materialized CPU state through the typed accessor.
    ///
    /// If currently resident, forces snapshot through `materialize`, transitions
    /// self to `Materialized`, and returns a reference to the registers.
    pub fn materialize_with(
        &mut self,
        materialize: impl FnOnce(ExecutorId, ResidencyGeneration) -> Result<GuestCpuState, TrapError>,
    ) -> Result<&GuestCpuState, TrapError> {
        if let Self::Zone {
            base,
            record,
            origin,
        } = self
        {
            let cpu = materialize_zone(
                base,
                *record,
                *origin,
                carrick_hal::trap::ZoneRestoreSite::MaterializeAccessor,
            )?;
            *self = Self::Materialized(cpu);
        }
        match self {
            Self::Zone { .. } => unreachable!("zone residency materialized above"),
            Self::Materialized(cpu) => Ok(cpu),
            Self::Resident {
                executor,
                generation,
            } => {
                let cpu = materialize(*executor, *generation)?;
                *self = Self::Materialized(cpu);
                match self {
                    Self::Materialized(cpu) => Ok(cpu),
                    Self::Resident { .. } | Self::Zone { .. } => unreachable!(),
                }
            }
        }
    }
}

/// Restore a zone-parked task after its exact record returns to the host.
/// Guest operations resume from the record's EL0 context. A host-owned
/// operation only received a notification: its original syscall snapshot
/// remains authoritative until the host completes that operation.
pub(crate) fn materialize_zone(
    base: &GuestCpuState,
    record: carrick_el1_abi::RecordRef,
    origin: ZoneResumeOrigin,
    site: carrick_hal::trap::ZoneRestoreSite,
) -> Result<GuestCpuState, TrapError> {
    let zone = carrick_el1_abi::zone_tables()
        .ok_or_else(|| TrapError::Hypervisor("zone residency without zone tables".to_owned()))?;
    materialize_zone_at(zone, base, record, origin, site)
}

#[cfg(test)]
fn materialize_zone_in(
    zone: &carrick_el1_abi::ZoneTables,
    base: &GuestCpuState,
    record: carrick_el1_abi::RecordRef,
    origin: ZoneResumeOrigin,
) -> Result<GuestCpuState, TrapError> {
    materialize_zone_at(
        zone,
        base,
        record,
        origin,
        carrick_hal::trap::ZoneRestoreSite::MaterializeAccessor,
    )
}

pub(crate) fn materialize_zone_at(
    zone: &carrick_el1_abi::ZoneTables,
    base: &GuestCpuState,
    record: carrick_el1_abi::RecordRef,
    origin: ZoneResumeOrigin,
    site: carrick_hal::trap::ZoneRestoreSite,
) -> Result<GuestCpuState, TrapError> {
    let GuestCpuState::Aarch64V1(base) = base else {
        return Err(TrapError::Hypervisor(
            "zone residency on a non-AArch64 task".to_owned(),
        ));
    };
    let rec = zone
        .live(record)
        .ok_or(TrapError::ZoneContinuationMissing { record, site })?;
    if !matches!(rec.claim(), carrick_el1_abi::Claim::Host { .. }) {
        return Err(TrapError::Hypervisor(format!(
            "zone record {record:?} is not host-owned: {:?}",
            rec.claim()
        )));
    }
    if rec.object_host_continuation() {
        let valid_origin = match origin {
            ZoneResumeOrigin::HostTrap => base.syscall_continuation.is_some(),
            ZoneResumeOrigin::HostEl0 => {
                base.syscall_continuation.is_none() && base.pstate & 0xf == 0
            }
            ZoneResumeOrigin::GuestRecord => false,
        };
        if !rec.holds_custody() || !valid_origin {
            return Err(TrapError::Hypervisor(
                "host-owned zone wait lost its operation or completion origin".to_owned(),
            ));
        }
        // park_host_rechecked excludes guest execution of this operation.
        // Its record is a wake receipt, not a completed EL0 syscall frame.
        // Preserve either the mailbox request or the direct EL0 SVC frame
        // across repeated owner waits and executor migration. Only the host
        // completion advances either origin past its syscall.
        return Ok(GuestCpuState::Aarch64V1(base.clone()));
    }
    if origin != ZoneResumeOrigin::GuestRecord {
        return Err(TrapError::Hypervisor(
            "host completion origin on a guest-owned zone operation".to_owned(),
        ));
    }
    // SAFETY: the host owns the record (checked above); its context is
    // frozen until the loader frees it.
    let parked = unsafe { *rec.ctx_mut() };
    // How the call it parked in ended, decided once from the record (#4099):
    // every ARM carrier that loads a zone-parked task resumes it with that
    // ending in `x0`.
    let ending = crate::vcpu_loop::executor::carrier::aarch64::SyscallEnding::of_parked(
        rec, &parked, record,
    )
    .map_err(TrapError::Hypervisor)?;
    let disposition = rec.resume_disposition();
    let ctx = parked.host_resume(disposition).ok_or_else(|| {
        TrapError::Hypervisor(format!(
            "owned zone continuation cannot resume on host: \
             record={record:?} disposition={disposition:?} \
             pc={:#x} pstate={:#x}",
            parked.native.pc, parked.native.pstate,
        ))
    })?;
    let mut state = (**base).clone();
    state.gprs = ctx.x;
    ending.apply(&mut state.gprs[0]);
    // Zone settlement retained this job's translation state through its
    // stage-1 lease, even if EL1 switched to another task or the idle root.
    // The record owns the EL0 registers, not a hardware TTBR: scheduler-only
    // saves can leave its address metadata empty, and native lifecycle saves
    // carry a physical root without ASID bits. Preserve the task-owned TTBR
    // and use that same authority for both halves of its address space.
    state.ttbr1 = base.ttbr0;
    state.pc = ctx.pc;
    state.pstate = ctx.pstate;
    state.trap_pc = ctx.pc;
    state.trap_pstate = ctx.pstate;
    state.elr_el1 = ctx.pc;
    state.spsr_el1 = ctx.pstate;
    state.sp_el0 = ctx.sp_el0;
    state.tpidr_el0 = ctx.tpidr_el0;
    state.tpidrro_el0 = ctx.tpidrro_el0;
    state.contextidr_el1 = ctx.contextidr_el1;
    state.vregs = ctx.v;
    state.fpsr = ctx.fpsr as u32;
    state.fpcr = ctx.fpcr as u32;
    state.pending_resume_pc = None;
    state.last_syscall_nr = None;
    state.last_syscall_orig_x0 = 0;
    state.last_fault_esr = 0;
    state.syscall_continuation = None;
    Ok(GuestCpuState::from_aarch64_v1(state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_el1_abi::ZoneTables;
    use carrick_hal::threaded::Aarch64SyscallContinuationV1;
    use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken, OwnedObjectWakeEffects};
    use carrick_sched_core::{BoundedSpin, RecordRef, ThreadIdentity, Waker};
    use std::cell::RefCell;

    fn zone() -> Box<ZoneTables> {
        // SAFETY: the shared zone ABI has an all-zero initial state. Heap
        // allocation avoids placing the complete carrier tables on the stack.
        unsafe {
            let raw = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>());
            assert!(!raw.is_null());
            Box::from_raw(raw.cast())
        }
    }

    fn pending_read() -> GuestCpuState {
        let GuestCpuState::Aarch64V1(cpu) =
            crate::vcpu_loop::executor::tests::test_guest_cpu_state(0x100)
        else {
            panic!("AArch64 fixture");
        };
        let mut cpu = (*cpu).clone();
        cpu.ttbr0 = (1 << 48) | 0x10000;
        cpu.ttbr1 = cpu.ttbr0;
        cpu.trap_pc = 0x8000;
        cpu.trap_pstate = 0x3c5;
        cpu.pending_resume_pc = Some(0x4004);
        cpu.last_syscall_nr = Some(63);
        cpu.last_syscall_orig_x0 = 7;
        cpu.syscall_continuation = Some(Aarch64SyscallContinuationV1 {
            sequence: 73,
            state: 1,
            trap_kind: 1,
            response_action: 0,
            flags: 0,
            native_nr: 63,
            args: [7, 0x6000, 0x2000, 0, 0, 0],
            x8: 63,
            resume_pc: 0x4004,
            spsr: 0,
            fp: 0x7000,
            lr: 0x4100,
            sp: 0x7100,
            esr: 0x15 << 26,
            return_value: 0,
            resume_x16: 0x1616,
            resume_x17: 0x1717,
        });
        GuestCpuState::from_aarch64_v1(cpu)
    }

    #[test]
    fn host_owned_memory_wait_keeps_syscall_through_two_wakes() {
        exercise_zone_wakes(true);
    }

    #[test]
    fn guest_zone_wait_resumes_el0_without_replaying_the_completed_syscall() {
        exercise_zone_wakes(false);
    }

    #[test]
    fn native_terminal_host_wake_does_not_return_after_exit_group() {
        let mut native = carrick_el1_abi::ThreadCtx::ZERO;
        native.pc = 0x4004;
        native.x[0] = 7;
        native.x[8] = 94;
        carrick_el1_linux::aarch64_process_tests::with_native_terminal_host_handback(
            native,
            |zone, record| {
                let restored = materialize_zone_in(
                    zone,
                    &pending_read(),
                    record,
                    ZoneResumeOrigin::GuestRecord,
                )
                .unwrap();
                let GuestCpuState::Aarch64V1(cpu) = restored else {
                    panic!("AArch64 owner");
                };
                assert_ne!(
                    (cpu.pc, cpu.pstate & 0xf),
                    (native.pc, 0),
                    "terminal readiness must re-enter retained owner custody, never return from exit_group to EL0"
                );
                assert_eq!(
                    (cpu.ttbr0, cpu.ttbr1),
                    ((1 << 48) | 0x10000, (1 << 48) | 0x10000),
                    "a physical parked root must not erase the task's ASID"
                );
                let mut restored = native;
                restored.pc = cpu.pc;
                restored.pstate = cpu.pstate;
                restored.x = cpu.gprs;
                restored
            },
        );
    }

    fn exercise_zone_wakes(host_owned: bool) -> (Box<ZoneTables>, RecordRef) {
        let origin = if host_owned {
            ZoneResumeOrigin::HostTrap
        } else {
            ZoneResumeOrigin::GuestRecord
        };
        let zone = zone();
        let key = ObjectWaitKey::metadata_request(17).unwrap();
        let delivered = RefCell::new(Vec::new());
        let complete =
            |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
                let (_, effects) =
                    owned.deliver_handbacks(&mut |record| delivered.borrow_mut().push(record));
                assert!(!effects.queued_own);
            };
        zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
            .unwrap();
        let original = pending_read();
        let mut saved = original.clone();
        let mut retired = None;
        for round in 0..if host_owned { 2 } else { 1 } {
            let source = zone
                .admit_object_notification(key, &BoundedSpin(0), &complete)
                .unwrap();
            let record = zone
                .alloc_record(ThreadIdentity {
                    tid: 101,
                    serial: 101,
                    mm: 1,
                    file_table: 1,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let reference = zone.record_ref(record);
            let ctx = crate::vcpu_loop::zone::zone_ctx_from_state(
                &saved,
                crate::vcpu_loop::zone::ZoneExit::Syscall { completed: true },
            )
            .expect("a repeated owner wait still owns its syscall");
            // SAFETY: this newly allocated record has not been published.
            unsafe {
                *zone.record(record).ctx_mut() = carrick_el1_abi::Aarch64ParkedContext::admitted(
                    carrick_sched_core::Aarch64EntryContext::saved(&ctx),
                    0,
                    1,
                    1,
                )
            };
            {
                let guard = zone
                    .object_wait_with_completion(key, &BoundedSpin(0), &complete)
                    .unwrap();
                let operation = OperationToken::metadata_request(17).unwrap();
                // SAFETY: this fixture owns the object state exclusively; its
                // predicate is held blocked until the explicit source release.
                let snapshot = unsafe {
                    carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
                        guard.snapshot(),
                    )
                }
                .observed();
                if host_owned {
                    guard.park_host_rechecked(snapshot, record, operation, || true)
                } else {
                    guard.park_rechecked(snapshot, record, operation, || true)
                }
                .unwrap();
            }
            assert!(materialize_zone_in(&zone, &saved, reference, origin).is_err());
            source.publish(Waker::Host, &complete);
            assert_eq!(delivered.borrow_mut().pop(), Some(reference));
            let wrong_origin = if host_owned {
                ZoneResumeOrigin::GuestRecord
            } else {
                ZoneResumeOrigin::HostTrap
            };
            assert!(materialize_zone_in(&zone, &saved, reference, wrong_origin).is_err());
            saved = materialize_zone_in(&zone, &saved, reference, origin).unwrap();
            let GuestCpuState::Aarch64V1(cpu) = &saved else {
                panic!("AArch64 restore");
            };
            if host_owned {
                assert_eq!(
                    cpu.syscall_continuation
                        .as_ref()
                        .map(|request| request.sequence),
                    Some(73),
                    "owner wake {round} must retain the original request"
                );
                assert_eq!(
                    saved, original,
                    "a host notification is not a syscall return"
                );
            } else {
                assert!(cpu.syscall_continuation.is_none());
                assert!(cpu.pending_resume_pc.is_none());
                assert!(cpu.last_syscall_nr.is_none());
                assert_eq!(
                    (cpu.trap_pc, cpu.trap_pstate),
                    (ctx.native.pc, ctx.native.pstate)
                );
                assert_eq!(cpu.gprs, ctx.native.x);
                assert_eq!(
                    (cpu.ttbr0, cpu.ttbr1),
                    ((1 << 48) | 0x10000, (1 << 48) | 0x10000),
                    "a scheduler-only save has no translation authority"
                );
            }
            let rec = zone.record(record);
            assert_eq!(rec.object_host_continuation(), host_owned);
            // SAFETY: the completion handed this exact record to the host.
            assert_eq!(
                unsafe { rec.take_object_operation() }
                    .unwrap()
                    .metadata_generation(),
                Some(17)
            );
            // SAFETY: the same host owns the record; consuming is one-shot.
            assert!(unsafe { rec.take_object_operation() }.is_none());
            zone.free_record(record);
            assert!(materialize_zone_in(&zone, &saved, reference, origin).is_err());
            retired = Some(reference);
        }
        (zone, retired.unwrap())
    }

    /// How a plain zone wait's record comes back to the host in
    /// [`materialized_after`].
    #[derive(Clone, Copy, Debug)]
    enum PlainWaitEnd {
        /// A futex wake takes it (`Woken`, the waiter's index).
        Wake,
        /// The host claims it for this kind.
        Claim(carrick_el1_abi::Handback),
        /// EL1 preempted it at an arbitrary instruction (no call in flight)
        /// and queued it `Resumed`; the host claims it for a control action.
        Preempted,
    }

    const PLAIN_WAIT_GATE: u64 = 0x0000_7f5a_0042_4000;
    const PLAIN_WAIT_INDEX: u32 = 5;
    const PLAIN_WAIT_LIVE_X0: u64 = 0x8000_dead_beef_cafe;

    /// #4099: a thread parked in a plain futex wait on the ring (its record
    /// saved at `position`, after or at its `SVC`, `x0` the futex word) comes
    /// back to the host by `end`, and the zone materializer every ARM carrier
    /// loads it through (`materialize_zone_at`, the HVF job's and the soft A64
    /// seat's one path) builds its registers. Returns its (pc, x0).
    fn materialized_after(
        position: carrick_sched_core::SavedSyscallPc,
        owner: bool,
        end: PlainWaitEnd,
    ) -> (u64, u64) {
        materialized_at_word(
            carrick_guest_arch::SavedSyscallPcWord::new(position),
            owner,
            end,
        )
        .unwrap_or_else(|error| panic!("{end:?}: materialize: {error}"))
    }

    /// [`materialized_after`] with the position word saved verbatim.
    fn materialized_at_word(
        position: carrick_guest_arch::SavedSyscallPcWord,
        owner: bool,
        end: PlainWaitEnd,
    ) -> Result<(u64, u64), TrapError> {
        use carrick_kernel::el1_zone::HostLockWait;
        let zone = zone();
        let mm = 1;
        let id = zone
            .alloc_record(ThreadIdentity {
                tid: 103,
                serial: 103,
                mm,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let record = zone.record_ref(id);
        let passes = carrick_sched_core::OwedPasses::new();
        let complete = |owned: OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            carrick_sched_core::LockWait::complete_object_wake(&HostLockWait, owned.zone(), owned)
        };
        // SAFETY: the record is unpublished; this party owns its context.
        unsafe {
            let rec = zone.record(id);
            if owner {
                rec.publish_owner_continuation(
                    carrick_sched_core::object_wait::OwnerEntry::Syscall,
                );
            }
            let ctx = rec.ctx_mut();
            ctx.native.pstate = 0;
            ctx.native.x[8] = 98;
            ctx.native.x[1] = 128;
            match end {
                PlainWaitEnd::Preempted => {
                    ctx.replace_saved_pc_word(0x400500, position);
                    ctx.native.x[0] = PLAIN_WAIT_LIVE_X0;
                }
                _ => {
                    ctx.replace_saved_pc_word(0x4001fc, position);
                    ctx.native.x[0] = PLAIN_WAIT_GATE;
                }
            }
        }
        if let PlainWaitEnd::Preempted = end {
            assert!(matches!(
                zone.requeue_preempted(carrick_sched_core::SlotId::new(0), id, &passes),
                carrick_sched_core::Requeue::Queued
            ));
            assert_eq!(
                zone.claim_for_host(
                    record,
                    None,
                    carrick_el1_abi::Handback::Control,
                    &HostLockWait,
                    &complete,
                    &passes,
                ),
                carrick_el1_abi::HostClaim::Claimed
            );
        } else {
            let seq = {
                let guard = zone.futex_bucket(mm, PLAIN_WAIT_GATE);
                let seq = zone.next_seq(id);
                zone.enqueue(
                    &guard,
                    id,
                    seq,
                    mm,
                    PLAIN_WAIT_GATE,
                    u32::MAX,
                    PLAIN_WAIT_INDEX,
                )
                .unwrap();
                zone.publish_park(id, seq);
                seq
            };
            match end {
                PlainWaitEnd::Wake => {
                    let guard = zone.futex_bucket(mm, PLAIN_WAIT_GATE);
                    let mut woken = [carrick_sched_core::WakeRecord::Empty];
                    assert_eq!(
                        zone.wake(&guard, mm, PLAIN_WAIT_GATE, u32::MAX, 1, &mut woken),
                        1
                    );
                    drop(guard);
                    let [mut woken] = woken;
                    assert_eq!(woken.take_ready(&HostLockWait, &complete), Some(record));
                }
                PlainWaitEnd::Claim(kind) => assert_eq!(
                    zone.claim_for_host(record, Some(seq), kind, &HostLockWait, &complete, &passes),
                    carrick_el1_abi::HostClaim::Claimed
                ),
                PlainWaitEnd::Preempted => unreachable!(),
            }
        }
        assert!(
            matches!(zone.record(id).claim(), carrick_el1_abi::Claim::Host { .. }),
            "{end:?}: the host owns the record: {:?}",
            zone.record(id).claim()
        );
        let restored = materialize_zone_in(
            &zone,
            &pending_read(),
            record,
            ZoneResumeOrigin::GuestRecord,
        )?;
        let GuestCpuState::Aarch64V1(cpu) = restored else {
            panic!("AArch64 restore");
        };
        Ok((cpu.pc, cpu.gprs[0]))
    }

    /// #4099: a record saved with a corrupt syscall position is refused, the
    /// way EL1's switch-in refuses it: its call's ending is never guessed as
    /// if it were saved after its `SVC`.
    #[test]
    fn a_materialized_wait_refuses_a_corrupt_saved_position() {
        let corrupt = carrick_guest_arch::SavedSyscallPcWord::from_stored(0x00de_ad00);
        assert_eq!(corrupt.get(), None, "the fixture word is corrupt");
        let refused = materialized_at_word(corrupt, false, PlainWaitEnd::Wake)
            .expect_err("a corrupt saved position is refused");
        assert!(
            refused.to_string().contains("corrupt syscall position"),
            "{refused}"
        );
    }

    /// #4099: a finished plain wait resumes with its call's ending in `x0`
    /// on every ARM carrier: the wake's waiter index, `-ETIMEDOUT`, `-EINTR`
    /// or a control action's spurious `0`, never the futex word's address.
    #[test]
    fn a_materialized_plain_wait_resumes_with_its_calls_ending() {
        use carrick_el1_abi::Handback;
        use carrick_sched_core::SavedSyscallPc::AfterSyscall;
        for (end, value) in [
            (PlainWaitEnd::Wake, u64::from(PLAIN_WAIT_INDEX)),
            (
                PlainWaitEnd::Claim(Handback::Timeout),
                carrick_abi::LINUX_ETIMEDOUT.guest_retval() as u64,
            ),
            (
                PlainWaitEnd::Claim(Handback::Signal),
                carrick_abi::LINUX_EINTR.guest_retval() as u64,
            ),
            (PlainWaitEnd::Claim(Handback::Control), 0),
        ] {
            assert_eq!(
                materialized_after(AfterSyscall, false, end),
                (0x4001fc, value),
                "{end:?}"
            );
        }
    }

    /// #4099: a wait saved at its `SVC` replays the call with its original
    /// `x0`, and a thread EL1 preempted at an arbitrary instruction keeps its
    /// live `x0`: neither is a call's ending.
    #[test]
    fn a_materialized_replay_or_preempted_thread_keeps_its_x0() {
        use carrick_sched_core::SavedSyscallPc::{AfterSyscall, AtSyscall};
        assert_eq!(
            materialized_after(AtSyscall, false, PlainWaitEnd::Wake),
            (0x4001fc, PLAIN_WAIT_GATE),
            "a wait saved at its SVC replays with its original x0"
        );
        assert_eq!(
            materialized_after(AfterSyscall, false, PlainWaitEnd::Preempted),
            (0x400500, PLAIN_WAIT_LIVE_X0),
            "a preempted thread keeps its live x0"
        );
    }

    /// #4099/#4157: a wait an owner continuation finishes keeps its original
    /// `x0` AND rewinds its `AfterSyscall` PC to the `SVC` instruction via
    /// `host_resume`, so the resumed thread re-enters its owner continuation.
    #[test]
    fn a_materialized_owner_continuation_keeps_its_x0() {
        let (pc, x0) = materialized_after(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
            true,
            PlainWaitEnd::Wake,
        );
        assert_eq!(
            (pc, x0),
            (
                0x4001fc - carrick_guest_arch::AARCH64_SVC_LEN,
                PLAIN_WAIT_GATE
            ),
            "owner continuation after SVC must rewind to SVC and keep original x0"
        );
    }

    /// #4157: steady-state zone materialization (`materialize_zone_at`, and
    /// Soft A64's exact entry `materialize_zone_guest_record`) shares the same
    /// `host_resume` lowering as first-entry adoption: `AtSyscall` is never
    /// double-rewound, EL0 flags survive, and `OwnerEntry::Exception`,
    /// zero/underflowing PC, misaligned PC, non-EL0 `pstate`, and corrupt
    /// `saved_syscall_pc` are refused.
    #[test]
    fn a_materialized_owner_continuation_at_syscall_keeps_pc_and_refuses_invalid_resume() {
        use carrick_kernel::el1_zone::HostLockWait;
        use carrick_sched_core::SavedSyscallPc::{AfterSyscall, AtSyscall};
        use carrick_sched_core::object_wait::{OwnedObjectWakeEffects, OwnerEntry};

        // `AtSyscall` stays at its SVC (no double rewind) and keeps original x0.
        assert_eq!(
            materialized_after(AtSyscall, true, PlainWaitEnd::Wake),
            (0x4001fc, PLAIN_WAIT_GATE),
            "owner continuation already at SVC must not double-rewind"
        );

        let setup_owner_record = |entry: OwnerEntry,
                                  pc: u64,
                                  pstate: u64,
                                  word: carrick_guest_arch::SavedSyscallPcWord|
         -> (Box<ZoneTables>, RecordRef) {
            let zone = zone();
            let mm = 1;
            let id = zone
                .alloc_record(ThreadIdentity {
                    tid: 109,
                    serial: 109,
                    mm,
                    file_table: 1,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let record = zone.record_ref(id);
            let passes = carrick_sched_core::OwedPasses::new();
            let complete =
                |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
                    carrick_sched_core::LockWait::complete_object_wake(
                        &HostLockWait,
                        owned.zone(),
                        owned,
                    )
                };
            // SAFETY: the record is unpublished; this test owns it.
            unsafe {
                let rec = zone.record(id);
                rec.publish_owner_continuation(entry);
                let ctx = rec.ctx_mut();
                ctx.native.pstate = pstate;
                ctx.native.x[8] = 98;
                ctx.native.x[0] = PLAIN_WAIT_GATE;
                ctx.replace_saved_pc_word(pc, word);
            }
            let seq = {
                let guard = zone.futex_bucket(mm, PLAIN_WAIT_GATE);
                let seq = zone.next_seq(id);
                zone.enqueue(
                    &guard,
                    id,
                    seq,
                    mm,
                    PLAIN_WAIT_GATE,
                    u32::MAX,
                    PLAIN_WAIT_INDEX,
                )
                .unwrap();
                zone.publish_park(id, seq);
                seq
            };
            assert_eq!(
                zone.claim_for_host(
                    record,
                    Some(seq),
                    carrick_el1_abi::Handback::Control,
                    &HostLockWait,
                    &complete,
                    &passes,
                ),
                carrick_el1_abi::HostClaim::Claimed
            );
            (zone, record)
        };

        // Soft A64's production entry (`executor::materialize_zone_guest_record`)
        // rewinds an asymmetric high-bit `AfterSyscall` PC and preserves NZCV EL0 flags.
        let high_pc = 0x0000_aaaa_c0de_41fc_u64;
        let el0_nzcv = 0x6000_0000_u64;
        let (soft_zone, soft_record) = setup_owner_record(
            OwnerEntry::Syscall,
            high_pc,
            el0_nzcv,
            carrick_guest_arch::SavedSyscallPcWord::new(AfterSyscall),
        );
        let restored = crate::vcpu_loop::executor::materialize_zone_guest_record(
            &soft_zone,
            &pending_read(),
            soft_record,
        )
        .expect("valid EL0 syscall owner continuation must materialize via Soft A64 path");
        let GuestCpuState::Aarch64V1(cpu) = restored else {
            panic!("AArch64 restore");
        };
        let expected_pc = high_pc - carrick_guest_arch::AARCH64_SVC_LEN;
        assert_eq!(cpu.pc, expected_pc);
        assert_eq!(cpu.trap_pc, expected_pc);
        assert_eq!(cpu.elr_el1, expected_pc);
        assert_eq!(cpu.pstate, el0_nzcv);
        assert_eq!(cpu.gprs[0], PLAIN_WAIT_GATE);

        // Negative cases: every invalid disposition, PC, pstate, or position word is refused
        // on both `materialize_zone_in` (HVF/shared) and `materialize_zone_guest_record` (Soft A64).
        let valid_after = carrick_guest_arch::SavedSyscallPcWord::new(AfterSyscall);
        let valid_at = carrick_guest_arch::SavedSyscallPcWord::new(AtSyscall);
        let corrupt_word = carrick_guest_arch::SavedSyscallPcWord::from_stored(0x00de_ad00);
        for (label, entry, pc, pstate, word, expected_msg) in [
            (
                "exception owner",
                OwnerEntry::Exception,
                high_pc,
                0,
                valid_after,
                "owned zone continuation cannot resume on host",
            ),
            (
                "zero pc at syscall",
                OwnerEntry::Syscall,
                0,
                0,
                valid_at,
                "owned zone continuation cannot resume on host",
            ),
            (
                "pc underflow to zero after rewind",
                OwnerEntry::Syscall,
                carrick_guest_arch::AARCH64_SVC_LEN,
                0,
                valid_after,
                "owned zone continuation cannot resume on host",
            ),
            (
                "misaligned pc",
                OwnerEntry::Syscall,
                high_pc + 2,
                0,
                valid_after,
                "owned zone continuation cannot resume on host",
            ),
            (
                "non-EL0 pstate",
                OwnerEntry::Syscall,
                high_pc,
                0x3c5,
                valid_after,
                "owned zone continuation cannot resume on host",
            ),
            (
                "corrupt saved_syscall_pc word",
                OwnerEntry::Syscall,
                high_pc,
                0,
                corrupt_word,
                "corrupt syscall position",
            ),
        ] {
            let (z, rec) = setup_owner_record(entry, pc, pstate, word);
            let hvf_err =
                materialize_zone_in(&z, &pending_read(), rec, ZoneResumeOrigin::GuestRecord)
                    .expect_err(&format!("{label}: materialize_zone_in must refuse"));
            assert!(
                hvf_err.to_string().contains(expected_msg),
                "{label}: unexpected hvf error: {hvf_err}"
            );
            let soft_err =
                crate::vcpu_loop::executor::materialize_zone_guest_record(&z, &pending_read(), rec)
                    .expect_err(&format!(
                        "{label}: materialize_zone_guest_record must refuse"
                    ));
            assert!(
                soft_err.to_string().contains(expected_msg),
                "{label}: unexpected soft error: {soft_err}"
            );
        }
    }

    #[test]
    fn recycled_owner_wait_record_restores_one_root_to_both_halves() {
        let (zone, retired) = exercise_zone_wakes(true);
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 102,
                serial: 102,
                mm: 1,
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            })
            .unwrap();
        let reference = zone.record_ref(record);
        assert_eq!(reference.id, retired.id, "exercise actual slot reuse");
        assert_ne!(reference, retired, "the allocation has a fresh incarnation");
        let mut saved = pending_read();
        let GuestCpuState::Aarch64V1(cpu) = &mut saved else {
            panic!("AArch64 fixture");
        };
        let cpu = std::sync::Arc::make_mut(cpu);
        cpu.ttbr0 = 0x4000;
        cpu.ttbr1 = 0x8000;
        let ctx = crate::vcpu_loop::zone::zone_ctx_from_state(
            &saved,
            crate::vcpu_loop::zone::ZoneExit::Syscall { completed: true },
        )
        .unwrap();
        // SAFETY: the freshly allocated record has not been published.
        unsafe {
            *zone.record(record).ctx_mut() = carrick_el1_abi::Aarch64ParkedContext::admitted(
                carrick_sched_core::Aarch64EntryContext::saved(&ctx),
                0x4000,
                1,
                1,
            )
        };
        let GuestCpuState::Aarch64V1(cpu) = &mut saved else {
            panic!("AArch64 fixture");
        };
        // zone_park retires the completed futex syscall before saving its CPU.
        std::sync::Arc::make_mut(cpu).syscall_continuation = None;
        let guard = zone
            .lock(
                ZoneTables::bucket_of_with_context(1, 0x6000),
                &BoundedSpin(0),
            )
            .unwrap();
        let seq = zone.next_seq(record);
        zone.enqueue(&guard, record, seq, 1, 0x6000, u32::MAX, 0)
            .unwrap();
        zone.publish_park(record, seq);
        let mut transfers = Vec::new();
        assert_eq!(
            zone.wake_host(
                guard,
                1,
                0x6000,
                u32::MAX,
                1,
                false,
                &mut |transfer| transfers.push(transfer),
                &mut |_| panic!("host wake must return this record"),
                &carrick_sched_core::OwedPasses::new()
            ),
            1
        );
        assert_eq!(transfers.len(), 1);
        assert_eq!(
            transfers.pop().unwrap().finish(&BoundedSpin(0), &|owned| {
                carrick_sched_core::LockWait::complete_object_wake(
                    &carrick_kernel::el1_zone::HostLockWait,
                    owned.zone(),
                    owned,
                )
            }),
            Some(reference)
        );
        let restored = materialize_zone_in(&zone, &saved, reference, ZoneResumeOrigin::GuestRecord)
            .expect("a completed futex must not inherit a previous owner's continuation");
        let GuestCpuState::Aarch64V1(cpu) = restored else {
            panic!("AArch64 fixture");
        };
        assert!(cpu.syscall_continuation.is_none());
        assert_eq!(
            (cpu.trap_pc, cpu.trap_pstate),
            (ctx.native.pc, ctx.native.pstate)
        );
        // The woken futex call returns its wake's result (0) in `x0`; every
        // other register is the saved caller's (#4099).
        let mut returned = ctx.native.x;
        returned[0] = 0;
        assert_eq!(cpu.gprs, returned);
        assert_eq!(
            cpu.ttbr0, 0x4000,
            "resume the parked caller's published root"
        );
        assert_eq!(
            cpu.ttbr1, 0x4000,
            "both halves use the parked caller's root"
        );
        assert!(!zone.record(record).has_object_operation());
        zone.free_record(record);
        assert!(zone.live(reference).is_none());
    }

    #[derive(Default)]
    struct SignalBoundaryTrap {
        completed: Vec<i64>,
        injected: Vec<(Option<i64>, Option<u64>, bool)>,
    }

    impl carrick_hal::SyscallTrap for SignalBoundaryTrap {
        fn next_syscall(&mut self) -> Result<Option<carrick_hal::RawSyscall>, TrapError> {
            Err(TrapError::UnsupportedPlatform)
        }
        fn current_pc(&self) -> Result<u64, TrapError> {
            Ok(0x8000)
        }
        fn last_syscall_nr(&self) -> Option<u64> {
            Some(63)
        }
        fn complete_syscall(&mut self, value: i64) -> Result<(), TrapError> {
            self.completed.push(value);
            Ok(())
        }
        fn execve_into(&mut self, _: &crate::memory::AddressSpace) -> Result<(), TrapError> {
            Err(TrapError::UnsupportedPlatform)
        }
        fn inject_signal(&mut self, signal: carrick_hal::SignalInjection) -> Result<(), TrapError> {
            assert_eq!(
                self.completed.len(),
                1,
                "complete the syscall before its handler"
            );
            self.injected.push((
                signal.pending_syscall_retval,
                signal.interrupted_pc,
                signal.restart_syscall,
            ));
            Ok(())
        }
        fn restore_from_sigframe(&mut self) -> Result<u64, TrapError> {
            Err(TrapError::UnsupportedPlatform)
        }
    }

    #[test]
    fn signal_during_owner_memory_wait_completes_before_handler_and_keeps_restart_policy() {
        use carrick_hal::SyscallTrap;
        use carrick_kernel::kernel::continuation::{
            BlockedContinuation, ContinuationCapture, ContinuationEvent, ReservedSignal,
            RestartClass, ZoneWait,
        };
        for restart in [false, true] {
            let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
            let context = dispatcher.capture_one_task_context().unwrap();
            let mm = context.shared().mm().id();
            let mut saved = pending_read();
            let GuestCpuState::Aarch64V1(cpu) = &mut saved else {
                panic!("AArch64 fixture");
            };
            std::sync::Arc::make_mut(cpu).mm_generation = mm.raw();
            let generation = context
                .thread()
                .publish_initial_task_state(carrick_kernel::kernel::objects::MigratableTaskState {
                    cpu: saved.clone(),
                    mm,
                    asid_generation: 1,
                })
                .unwrap();
            let zone = zone();
            let key = ObjectWaitKey::metadata_request(17).unwrap();
            let complete =
                |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
                    owned.deliver_handbacks(&mut |_| {});
                };
            zone.bind_object_wait_with_completion(key, &BoundedSpin(0), &complete)
                .unwrap();
            let source = zone
                .admit_object_notification(key, &BoundedSpin(0), &complete)
                .unwrap();
            let record = zone
                .alloc_record(ThreadIdentity {
                    tid: context.thread().key().tid.raw() as u64,
                    serial: context.thread().key().serial.raw(),
                    mm: mm.raw(),
                    file_table: 1,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                })
                .unwrap();
            let reference = zone.record_ref(record);
            let seq = zone.next_seq(record);
            {
                let guard = zone
                    .object_wait_with_completion(key, &BoundedSpin(0), &complete)
                    .unwrap();
                guard
                    .park_host_rechecked(
                        guard.snapshot(),
                        record,
                        OperationToken::metadata_request(17).unwrap(),
                        || true,
                    )
                    .unwrap();
            }
            let capture = ContinuationCapture::new(
                &context,
                generation,
                carrick_kernel::dispatch::SyscallRequest::new(
                    63,
                    crate::compat::SyscallArgs([7, 0x6000, 0x2000, 0, 0, 0]),
                ),
                RestartClass::Never,
            )
            .unwrap();
            let continuation =
                BlockedContinuation::from_zone_park(capture, ZoneWait::new(reference, seq), None);

            // SIGUSR1 arrives while the exact owner operation is parked.
            let authority = context.signal_authority();
            let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(10).unwrap();
            let mut action = carrick_abi::LinuxSigaction::empty();
            action.sa_handler = 0x5000;
            action.sa_flags = if restart {
                carrick_abi::LINUX_SA_RESTART
            } else {
                0
            };
            authority.install_action(signal, action);
            authority.enqueue_thread_standard(signal, None);
            let dequeued = authority
                .take_lowest_in(carrick_abi::SigSet::EMPTY.with(10))
                .unwrap();
            let (action_generation, action) = authority.action_with_generation(signal);
            let reserved = ReservedSignal::kernel(
                authority.clone(),
                dequeued,
                action_generation,
                action,
                carrick_abi::SigSet::EMPTY,
            );
            source.publish(Waker::Host, &complete);
            let restored =
                materialize_zone_in(&zone, &saved, reference, ZoneResumeOrigin::HostTrap).unwrap();
            assert_eq!(restored, saved);
            let mut result = continuation
                .resume(ContinuationEvent::ReservedSignal(reserved), &context)
                .unwrap();
            let outcome = crate::vcpu_loop::zone::owner_wait_interruption(&result.completion)
                .expect("a signal wake must complete the original call before handler delivery");
            let crate::vcpu_loop::zone::IpcCompletion::Errno(errno) = outcome else {
                panic!("interrupted owner wait must return EINTR");
            };
            assert_eq!(errno, carrick_abi::LINUX_EINTR);
            let reserved = result.take_reserved_signal().unwrap();
            let mut trap = SignalBoundaryTrap::default();
            trap.complete_syscall(errno.guest_retval()).unwrap();
            crate::vcpu_loop::signal::deliver_reserved_signal_with_restart(
                &mut trap,
                &dispatcher,
                &context,
                crate::vcpu_loop::signal::SignalRestartContext {
                    last_syscall_retval: Some(errno.guest_retval()),
                    interrupted_pc: None,
                    // The internal zone wait's Never policy cannot override
                    // the original read syscall's Linux restart policy.
                    continuation_restart: None,
                },
                carrick_hal::ThreadId::synthetic_for_tests(context.thread().key().tid.raw()),
                reserved,
            )
            .unwrap();
            assert_eq!(trap.injected, [(Some(-4), None, restart)]);
            assert_eq!(trap.completed, [-4]);
            // SAFETY: this test owns the exact host-handed-back record.
            assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
            zone.free_record(record);
        }
    }
}
