//! Conflicting edits retain their original syscall arguments in the existing
//! EL1 scheduler context. They have performed no effect before this park.

use carrick_core::wait::{
    EditWaitOutcome, EditWaitTarget, OperationResumePc, coordinate_anonymous_edit_wait,
    coordinate_prepared_edit_wait,
};
use carrick_core_abi::service::ServiceOrigin;
use carrick_el1::memory::reservations::SharedReservations;
use carrick_el1::substrate::sched::{Sched, Served, ThreadCpu, UserWord};
use carrick_el1_abi::{ReservationMm, ReservationRange, TrapFrame};
use carrick_personality_linux::dispatch::AnonymousCall;
use carrick_sched_core::spaces::notification::SpaceWaitCause;
use carrick_syscall_abi::CanonicalNr;
use core::num::NonZeroU64;
use core::sync::atomic::Ordering;

/// No result means the existing syscall venue continues. A result means its
/// original context is parked/queued, with execution capacity released.
pub fn park_prepared_edit<C: ThreadCpu, U: UserWord>(
    sched: &mut Sched<'_, C, U>,
    frame: &mut TrapFrame,
    table: &SharedReservations,
) -> Option<Served> {
    let nr = frame.x[8];
    let call = AnonymousCall::from_canonical(CanonicalNr::new(nr))?;
    let mm = ReservationMm::new(sched.task.mm.key.load(Ordering::Acquire))?;
    let index = sched.zone.spaces.find(mm.raw())?;
    if !table.admitted(index.index(), mm) {
        return None;
    }
    let resumed = sched.take_object_operation().ok().flatten();
    let resume =
        OperationResumePc::new(carrick_guest_arch::SyscallReturnFrame::syscall_pc(frame)?)?;
    let rounded = |start: u64, len: u64| {
        let end = start.checked_add(len)?.checked_add(4095)? & !4095;
        ReservationRange::new(start & !4095, end)
    };
    let slot = sched.slot;
    let space_acc = carrick_el1::substrate::sched::object_wait::space_access(sched.zone, slot);

    let check_conflict = |root: &mut carrick_el1::memory::reservations::Reservations<'_>| {
        let first = match call {
            AnonymousCall::Munmap
            | AnonymousCall::Mremap
            | AnonymousCall::Mprotect
            | AnonymousCall::Madvise => rounded(frame.x[0], frame.x[1]),
            AnonymousCall::Mmap if frame.x[3] & (0x10 | 0x100000) != 0 => {
                rounded(frame.x[0], frame.x[1])
            }
            AnonymousCall::Brk => {
                let old = root.brk_current().checked_add(4095)? & !4095;
                let new = frame.x[0].checked_add(4095)? & !4095;
                ReservationRange::new(old.min(new), old.max(new))
            }
            _ => None,
        };
        let second = (call == AnonymousCall::Mremap && frame.x[3] & 2 != 0)
            .then(|| rounded(frame.x[4], frame.x[2]))
            .flatten();
        Some(
            first.is_some_and(|range| root.prepared_overlaps(range))
                || second.is_some_and(|range| root.prepared_overlaps(range)),
        )
    };

    let zone = sched.zone;
    let observe = |key| {
        let completion = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
            '_,
            carrick_el1_abi::Aarch64ParkedContext,
        >| {
            carrick_el1::substrate::sched::object_wait::deliver_completion(zone, slot, effects);
        };
        carrick_core::wait::observe_object(zone, slot, key, &completion)
    };

    let target = EditWaitTarget::new(space_acc, index.index(), mm, slot);
    let outcome = coordinate_prepared_edit_wait(
        table,
        target,
        resumed,
        observe,
        check_conflict,
        |key, snapshot, token| sched.park_object(frame, key, snapshot, resume, token, None),
    );

    match outcome {
        EditWaitOutcome::StaleToken => {
            sched
                .task
                .linux
                .orig_arg0
                .store(frame.x[0], Ordering::Relaxed);
            carrick_guest_arch::SyscallReturnFrame::replace_return_pc(
                frame,
                resume.raw(),
                carrick_sched_core::SavedSyscallPc::AtSyscall,
            );
            Some(Served::Returned { switched: false })
        }
        EditWaitOutcome::Parked(parked) => {
            if sched.task.linux.has_pending_host_work() {
                sched.leave_after_object_park(parked)
            } else {
                sched.defer_after_object_park(parked)
            }
        }
        // This wait parks without a recheck, which never names a host
        // request (`classify_refused_recheck_park`).
        EditWaitOutcome::NoConflict | EditWaitOutcome::Refused | EditWaitOutcome::HostRequested => {
            None
        }
    }
}

/// A native anonymous refusal has made no effects. Recheck the exact MM
/// resource after observing every release source, then park or replay the
/// original SVC. The pre-dispatch prepared check above remains a fast probe.
pub fn park_anonymous_edit<C: ThreadCpu, U: UserWord>(
    sched: &mut Sched<'_, C, U>,
    frame: &mut TrapFrame,
    table: &SharedReservations,
    initial_cause: SpaceWaitCause,
    origin: ServiceOrigin,
) -> Option<Served> {
    park_anonymous_edit_with_allocator(
        sched,
        frame,
        table,
        initial_cause,
        origin,
        &carrick_el1::alloc::GLOBAL_ALLOCATOR,
        None,
    )
}

/// A ring-owned MM's call that only a settlement of its owed returns lets
/// proceed (#1369 slice 3): observe every release source, then ring the
/// settlement doorbell as this park's first probe. A settled MM reruns the
/// call; a refusal parks at the revision observed before the carrier
/// decided. Later reprobes are the ordinary anonymous-edit reprobe.
pub fn park_settling_anonymous_edit<C: ThreadCpu, U: UserWord>(
    sched: &mut Sched<'_, C, U>,
    frame: &mut TrapFrame,
    table: &SharedReservations,
    ring: &dyn Fn(&mut carrick_el1_abi::ReturnSettlementDoorbell),
) -> Option<Served> {
    park_anonymous_edit_with_allocator(
        sched,
        frame,
        table,
        SpaceWaitCause::Reservations,
        ServiceOrigin::Descendant,
        &carrick_el1::alloc::GLOBAL_ALLOCATOR,
        Some(ring),
    )
}

pub(super) fn park_anonymous_edit_with_allocator<C: ThreadCpu, U: UserWord>(
    sched: &mut Sched<'_, C, U>,
    frame: &mut TrapFrame,
    table: &SharedReservations,
    _initial_cause: SpaceWaitCause,
    origin: ServiceOrigin,
    metadata: &impl carrick_core::mm::reservation::ReservationMetadataAllocator,
    settle: Option<&dyn Fn(&mut carrick_el1_abi::ReturnSettlementDoorbell)>,
) -> Option<Served> {
    let mm = ReservationMm::new(sched.task.mm.key.load(Ordering::Acquire))?;
    let index = sched.zone.spaces.find(mm.raw())?;
    if !table.admitted(index.index(), mm) {
        return None;
    }
    let source = sched
        .zone
        .space_entry(NonZeroU64::new(mm.raw())?)?
        .live_notifications()
        .ok()?;
    let resume =
        OperationResumePc::new(carrick_guest_arch::SyscallReturnFrame::syscall_pc(frame)?)?;
    let resumed = sched.take_object_operation().ok().flatten();
    let slot = sched.slot;
    let access = carrick_el1::substrate::sched::object_wait::space_access(sched.zone, slot);
    let task = sched.task;
    AnonymousCall::from_canonical(CanonicalNr::new(frame.x[8]))?;
    let zone = sched.zone;
    let mut settle = settle;
    let mut holder = None;
    let outcome = coordinate_anonymous_edit_wait(
        &source,
        resumed,
        || {
            if let Some(ring) = settle.take() {
                return carrick_el1::memory::drive_return_settlement(
                    task,
                    access,
                    table,
                    slot.index() as u32,
                    ring,
                )
                .edit_probe(&mut holder);
            }
            carrick_el1::memory::probe_parked_anonymous_edit(
                frame,
                task,
                access,
                table,
                index,
                mm,
                slot.index() as u32,
                origin,
                metadata,
            )
        },
        |key, snapshot, token| {
            sched.park_object_rechecked(frame, key, snapshot, resume, token, || {
                source.still_at(key, snapshot.observed())
            })
        },
    );
    // A full owed-return table that no holder could drain: wait on the
    // refusing holder's release instead of rerunning (#1482 P0-1).
    let outcome = match (outcome, holder) {
        (EditWaitOutcome::NoConflict, Some(wait)) => {
            carrick_core::wait::coordinate_holder_release_wait(
                zone,
                wait,
                |key, snapshot, token, still_blocked| {
                    sched.park_object_rechecked(frame, key, snapshot, resume, token, still_blocked)
                },
            )
        }
        (outcome, _) => outcome,
    };
    match outcome {
        EditWaitOutcome::Parked(parked) => {
            if sched.task.linux.has_pending_host_work() {
                sched.leave_after_object_park(parked)
            } else {
                sched.defer_after_object_park(parked)
            }
        }
        EditWaitOutcome::NoConflict | EditWaitOutcome::StaleToken => {
            carrick_guest_arch::SyscallReturnFrame::replace_return_pc(
                frame,
                resume.raw(),
                carrick_sched_core::SavedSyscallPc::AtSyscall,
            );
            Some(Served::Returned { switched: false })
        }
        // A host request closed the park (#3694): nothing was enrolled and
        // the call is unchanged, so it leaves for the host as a refused park
        // does. That exit is the one that honours the request, and the host
        // reruns the call.
        EditWaitOutcome::Refused | EditWaitOutcome::HostRequested => None,
    }
}
