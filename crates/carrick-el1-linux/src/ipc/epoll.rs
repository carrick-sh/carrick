//! Linux epoll_pwait(2) on a zone epoll, served in EL1 (contract
//! `kernel.el1.epoll-zone`).
//!
//! The set's zone half lives in the shared record
//! (`carrick_el1_abi::ipc::epoll`); EL1 runs the same harvest routine the
//! host does. EL1 serves a wait only when the set has no host-half items;
//! the rest is forwarded unchanged, before any effect:
//!
//! - a non-NULL sigmask that EL1 cannot honour: unreadable, or the caller has
//!   no native signal owner (the host swaps the mask around its wait). A
//!   native caller's mask is swapped in by EL1 as the wait parks: the
//!   persistent mask is saved in the thread's control slot and restored by
//!   the signal checkpoint that ends the call (so a handler runs under the
//!   temporary mask, as for `rt_sigsuspend`), or by the re-entered call
//!   before it harvests again. A call that returns without parking never
//!   changes the mask;
//! - legacy host-half items (only the host harvests both halves). Native
//!   socket registrations share this list and wake the same Readable lane;
//! - a finite timeout with nothing ready while another thread's timed
//!   park holds the slot's timer (a slot's timer has one owner);
//! - a buffer the reports cannot be copied to, when no native owner retains
//!   the caller's memory (the harvested items are put back first, so the
//!   host's harvest reports them again).
//!
//! With a native owner, a refused copy-out never leaves the ring: the items
//! are put back, and the call harvests again while the owner holds the
//! buffer's pages (a first touch is supplied, or waited for, before that
//! hold); a buffer the owner faults is EFAULT, its reports still queued, as
//! on Linux. A pwait mask is armed before the delivery, so a suspended
//! delivery keeps it like a parked wait does. A full operation arena is "not now": the call parks on the
//! arena's slot release and reruns, keeping what it accepted at entry (its
//! armed mask, and its timeout's absolute expiry, retained by the native
//! owner); a signal the mask does not block ends that wait with EINTR.
//!
//! A blocking wait parks on the epoll's `Readable` lane with an
//! [`IpcOpKind::EpollWait`] operation that pins the epoll's description, so
//! the record and its wait key keep their incarnation while parked. A
//! finite timeout becomes an absolute deadline on the virtual counter, kept
//! in the operation and armed on the slot's timer; the park ends on a
//! notification or the deadline, whichever claims it first. The operation
//! owns no progress: on an in-guest wake the thread re-enters the SVC, the
//! adapter retires the operation and harvests afresh, re-parking with the
//! remaining time if nothing is ready; after the deadline it harvests once
//! more (a wake racing the deadline is reported) and otherwise returns 0. A
//! host continuation re-runs the original call; a host-kept deadline
//! returns 0; a signal ends it with EINTR whatever the handler's
//! `SA_RESTART` (`interrupted` on the host).
//!
//! The wait snapshot is taken before the harvest: a member's publication
//! queues its item on the epoll before it notifies the lane, so an item
//! queued after an empty harvest always moves the snapshot and the park
//! reports `Changed`.

use super::epoll_harvest::{Harvest, harvest};
use super::{
    EL1_WAIT, Finish, IpcExecution, IpcRegion, IpcServed, IpcVenue, Parked, UserCopy,
    argument_word, finish, leave, linux, mm_key, notify_operation_release, owned_token, park_key,
    park_result, release_pin, retain_native_operation, returned_token, set_result, snapshot,
    task_key,
};
use crate::dispatch::GuestDispatchFrame;
use carrick_core::mm::transaction::{CopyoutDelivery, CopyoutRequest, OwnedOperationYield};
use carrick_core_abi::wait::AcceptedWait;
use carrick_el1_abi::IpcLeave;
use carrick_el1_abi::ipc::epoll::{EpollItemRef, EpollReport};
use carrick_el1_abi::ipc::fd::{Error as FdError, Fd, TableId};
use carrick_el1_abi::ipc::pipe::WaitFor;
use carrick_el1_abi::ipc::{
    BackingToken, IpcBacking, IpcCounterDeadline, IpcHandback, IpcObjectHandle, IpcOpKind,
    IpcOpToken, IpcOperation, IpcUserVa, OfdPin, RawIpcObject, RawOfdPin, WriteProgress,
};
use carrick_guest_arch::{CounterTick, GuestLen, UserVa};
use carrick_sched_core::object_wait::{ObjectStateSnapshot, ObjectWaitKey};

/// `epoll_pwait` on AArch64 (`epoll_wait` is not in its table).
pub const SYS_EPOLL_PWAIT: usize = 22;
/// `epoll_pwait2`: a `struct timespec *` timeout, otherwise `epoll_pwait`.
pub const SYS_EPOLL_PWAIT2: usize = 441;

/// Reports one EL1 harvest takes (a stack buffer): fewer than `maxevents`
/// is a valid epoll_wait(2) result.
const BATCH: usize = 32;
/// `struct epoll_event` on AArch64: u32 events, 4 bytes padding, u64 data.
const EVENT_BYTES: usize = 16;
/// The kernel `sigset_t` `epoll_pwait` takes (`sigsetsize` must equal it).
const SIGSET_BYTES: usize = 8;

fn epoll_of(backing: BackingToken) -> Option<IpcObjectHandle> {
    match IpcBacking::decode(backing)? {
        IpcBacking::Epoll { object } => Some(object),
        _ => None,
    }
}

/// How long a wait may block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wait {
    /// Harvest once (a zero timeout, or a deadline already reached).
    Poll,
    /// A negative timeout.
    Forever,
    /// Until this `CNTVCT` value.
    Until(u64),
}

/// A woken, expired or re-entered wait: retire the operation (dropping its
/// pin), then serve the call from its original registers with what is left
/// of its wait. A call that kept its turn at the editor goes on in its
/// delivery first. Inlined in its one caller, whose frame both run beneath.
#[inline(always)]
pub(super) fn resume<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    token: IpcOpToken,
    op: IpcOperation,
    interrupt: &mut dyn FnMut() -> bool,
) -> IpcServed {
    let wait = if sched.object_wait_expired() {
        Wait::Poll
    } else {
        op.deadline.get().map_or(Wait::Forever, Wait::Until)
    };
    let record = sched.zone().slot(sched.slot()).current();
    let delivered = if user.retains_copy_turn() && carrick_sched_core::spaces::mutant() != 5 {
        resume_delivery(sched, frame, venue, user, token, op)
    } else {
        finish(sched, token, &venue.region);
        None
    };
    // A continuation keeps the accepted mask in the control slot, whether it
    // parked on readiness or on the owner's events-buffer supply. In
    // particular, lost readiness must re-park under that same snapshot.
    let served = match delivered {
        Some(served) => served,
        None => serve_with(sched, frame, venue, user, Some(wait), &mut false, interrupt),
    };
    let parked = record.is_some_and(|id| sched.zone().record(id).has_object_operation());
    if !parked || matches!(served, IpcServed::Forward | IpcServed::Handback) {
        user.disarm_wait_sigmask();
    }
    served
}

/// Go on with the delivery whose turn at the editor the call kept across its
/// park: the turn ends with the hold it is for. `None`: the delivery is over
/// and reported nothing, so the call harvests again as any woken wait does.
#[inline(never)]
fn resume_delivery<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    token: IpcOpToken,
    mut op: IpcOperation,
) -> Option<IpcServed> {
    let layout = EventLayout::of(frame);
    let object = IpcObjectHandle::from_raw(op.object);
    let buf = op.buf.0;
    let events = op.progress.remaining() as usize / layout.bytes();
    let region = &venue.region;
    let output = deliver(
        sched, frame, region, object, &mut op, user, token, buf, events, layout,
    );
    let served = match output {
        Output::Reported(Report::Events(events)) => Some(returned(frame, events as i64)),
        Output::Reported(_) | Output::Rerun => None,
        Output::Done(served) | Output::Retained(served) => return Some(served),
    };
    release_pin(sched, OfdPin::from_raw(op.pin), region);
    served
}

/// Serve a fresh `epoll_pwait` (see the module docs for what forwards), or
/// the rerun of one that accepted its mask and timeout and then waited for
/// an operation slot (`admit_wait`).
pub(super) fn serve<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    interrupt: &mut dyn FnMut() -> bool,
) -> IpcServed {
    let (wait, mut armed) = match user.take_accepted_epoll_wait() {
        None => (None, false),
        // The rerun keeps what the call accepted: its mask is still armed,
        // and its timeout ends at the expiry it accepted at entry.
        Some(accepted) => {
            if user.interrupt_pending_wait() || interrupt() {
                // A signal ended the slot wait: EINTR whatever SA_RESTART.
                // The signal checkpoint selects the handler under the
                // accepted mask, then restores the persistent one.
                return returned(frame, carrick_syscall_abi::LINUX_EINTR.guest_retval());
            }
            let wait = accepted
                .deadline
                .map_or(Wait::Forever, |deadline| Wait::Until(deadline.raw()));
            (Some(wait), true)
        }
    };
    let served = serve_with(sched, frame, venue, user, wait, &mut armed, interrupt);
    // A call that ends here restores the mask it armed. One that parked, or
    // whose delivery suspended, handed it to its continuation, which
    // resumes through `resume` (or reruns, after an operation-slot wait) and
    // never reads the mask argument again.
    if armed {
        user.disarm_wait_sigmask();
    }
    served
}

/// `wait`: what is left of a resumed or rerun call's wait (`None`: a fresh
/// call, whose timeout argument starts now). `armed`: set while this call
/// owns restoring the accepted temporary mask; cleared when a continuation
/// takes it over (a resumed call's mask is its continuation's).
fn serve_with<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    wait: Option<Wait>,
    armed: &mut bool,
    interrupt: &mut dyn FnMut() -> bool,
) -> IpcServed {
    // epoll_pwait(2) checks the mask argument before the set.
    let sigmask = if wait.is_some() || argument_word(frame, 4) == 0 {
        // Resumption uses the already-armed slot, never user memory again.
        None
    } else if argument_word(frame, 5) != SIGSET_BYTES as u64 {
        return returned(frame, linux::EINVAL);
    } else {
        let mut bytes = [0u8; SIGSET_BYTES];
        if !user.copy_in(&mut bytes, argument_word(frame, 4)) {
            // The host resolves a first touch, or reports EFAULT.
            return leave(sched, IpcLeave::EpollSigmask, IpcServed::Forward);
        }
        Some(u64::from_le_bytes(bytes))
    };
    let layout = EventLayout::of(frame);
    let maxevents = i64::from(argument_word(frame, 2) as i32);
    if maxevents <= 0 || maxevents > i32::MAX as i64 / layout.bytes() as i64 {
        return returned(frame, linux::EINVAL);
    }
    let wait = match wait {
        // A retained operation owns its original absolute deadline. Never
        // reread a timespec that another thread may have changed or unmapped.
        Some(wait) => wait,
        None if super::ordinal(frame) == SYS_EPOLL_PWAIT2 => {
            let address = argument_word(frame, 3);
            if address == 0 {
                Wait::Forever
            } else {
                let mut bytes = [0u8; 16];
                if !user.copy_in(&mut bytes, address) {
                    if user.has_copyin_refusal() {
                        // The host resolves a first touch, or reports EFAULT.
                        return leave(sched, IpcLeave::CopyInFault, IpcServed::Forward);
                    }
                    return returned(frame, carrick_syscall_abi::LINUX_EFAULT.guest_retval());
                }
                let seconds = i64::from_ne_bytes(bytes[..8].try_into().unwrap_or_default());
                let nanos = i64::from_ne_bytes(bytes[8..].try_into().unwrap_or_default());
                if seconds < 0 || !(0..1_000_000_000).contains(&nanos) {
                    return returned(frame, linux::EINVAL);
                }
                if seconds == 0 && nanos == 0 {
                    Wait::Poll
                } else {
                    let ns = (seconds as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(nanos as u64);
                    Wait::Until(
                        sched
                            .now()
                            .saturating_add(sched.ticks(ns))
                            .saturating_add(1),
                    )
                }
            }
        }
        None => match argument_word(frame, 3) as i32 {
            0 => Wait::Poll,
            ms if ms < 0 => Wait::Forever,
            // Round up by one tick: the wait lasts at least `ms` (epoll_wait(2)).
            ms => Wait::Until(
                sched
                    .now()
                    .saturating_add(sched.ticks(ms as u64 * 1_000_000))
                    .saturating_add(1),
            ),
        },
    };
    let region = &venue.region;
    let mut op = IpcOperation::EMPTY;
    let mut object = match pin_epoll(sched, frame, venue, wait, &mut op) {
        Ok(object) => object,
        Err(served) => return served,
    };
    let buf = argument_word(frame, 1);
    let limit = usize::try_from(maxevents).map_or(BATCH, |n| n.min(BATCH));
    loop {
        // Before the harvest: an item queued after it moves this snapshot.
        let wait = match wait {
            Wait::Until(deadline) if sched.now() >= deadline => Wait::Poll,
            wait => wait,
        };
        let snap = if wait == Wait::Poll {
            None
        } else {
            snapshot(sched, object, WaitFor::Readable)
        };
        let mut report = report(sched, region, object, &op, user, buf, limit, layout);
        if let Report::CopyRefused(events) = report {
            if user.take_copyout_refusal().is_none() {
                // No native owner retains this caller's memory: the
                // host-owned lane resolves the fault and reports them.
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                return leave(sched, IpcLeave::EpollCopyOut, IpcServed::Forward);
            }
            if wait == Wait::Poll {
                // A resumed operation keeps a reached deadline: it harvests once.
                op.deadline = IpcCounterDeadline::at(sched.now());
            }
            // The accepted mask covers the delivery and any wait for its
            // operation slot: a suspended delivery resumes through
            // `resume`, and a slot wait reruns, and neither reads the
            // mask argument again.
            if let Some(mask) = sigmask
                && !*armed
            {
                if !user.arm_wait_sigmask(mask) {
                    release_pin(sched, OfdPin::from_raw(op.pin), region);
                    return leave(sched, IpcLeave::EpollSigmask, IpcServed::Forward);
                }
                *armed = true;
            }
            // What the delivery owes, for one that resumes in it.
            op.progress = WriteProgress::new((events * layout.bytes()) as u64);
            let token = match admit_wait(sched, frame, venue, user, &op, armed, interrupt) {
                Admitted::Operation(token) => token,
                Admitted::Parked(served) => return served,
                Admitted::Rerun => {
                    object = match pin_epoll(sched, frame, venue, wait, &mut op) {
                        Ok(object) => object,
                        Err(served) => return served,
                    };
                    continue;
                }
            };
            match deliver(
                sched, frame, region, object, &mut op, user, token, buf, events, layout,
            ) {
                Output::Reported(delivered) => report = delivered,
                Output::Rerun => continue,
                Output::Done(served) => return served,
                Output::Retained(served) => {
                    *armed = false;
                    return served;
                }
            }
        }
        let lock_wait = match report {
            Report::Events(events) => {
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                return returned(frame, events as i64);
            }
            Report::Empty => None,
            Report::WaitForRelease(key, observed) => Some((key, observed)),
            Report::HostItems => {
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                return leave(sched, IpcLeave::EpollHostItems, IpcServed::Forward);
            }
            Report::Refused => {
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                return leave(sched, IpcLeave::ObjectBusy, IpcServed::Forward);
            }
            // The delivery above settled it.
            Report::CopyRefused(_) => invalid(),
        };
        let (key, observed, deadline) = if let Some((key, observed)) = lock_wait {
            // The lock is short-lived and precedes any readiness decision.
            // Its wake re-enters the call with the original absolute expiry.
            if wait == Wait::Poll {
                op.deadline = IpcCounterDeadline::at(sched.now());
            }
            (key, observed, None)
        } else {
            let deadline = match wait {
                Wait::Poll => {
                    release_pin(sched, OfdPin::from_raw(op.pin), region);
                    return returned(frame, 0);
                }
                Wait::Forever => None,
                Wait::Until(_) if !sched.may_time_park() => {
                    release_pin(sched, OfdPin::from_raw(op.pin), region);
                    return leave(sched, IpcLeave::EpollTimedWait, IpcServed::Forward);
                }
                Wait::Until(deadline) => Some(deadline),
            };
            let Some((key, observed)) = super::wait_key(object, WaitFor::Readable).zip(snap) else {
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                return leave(sched, IpcLeave::ParkRefused, IpcServed::Forward);
            };
            (key, observed, deadline)
        };
        // Armed before the park, whose post-enrollment probe must already see
        // the temporary mask.
        if let Some(mask) = sigmask
            && !*armed
        {
            if !user.arm_wait_sigmask(mask) {
                release_pin(sched, OfdPin::from_raw(op.pin), region);
                return leave(sched, IpcLeave::EpollSigmask, IpcServed::Forward);
            }
            *armed = true;
        }
        let token = if region.epoll_needs_host_release(object) {
            match admit_wait(sched, frame, venue, user, &op, armed, interrupt) {
                Admitted::Operation(token) => token,
                Admitted::Parked(served) => return served,
                Admitted::Rerun => {
                    object = match pin_epoll(sched, frame, venue, wait, &mut op) {
                        Ok(object) => object,
                        Err(served) => return served,
                    };
                    continue;
                }
            }
        } else {
            match region.begin_operation(op) {
                Ok(token) => token,
                Err(_) => {
                    disarm(user, armed);
                    release_pin(sched, OfdPin::from_raw(op.pin), region);
                    return leave(sched, IpcLeave::NoOperationRecord, IpcServed::Forward);
                }
            }
        };
        match park_key(
            sched,
            frame,
            region,
            token,
            &op,
            key,
            observed,
            deadline,
            Some(&mut || user.interrupt_pending_wait() || interrupt()),
        ) {
            Parked::Done(served) => {
                *armed = false;
                return served;
            }
            // Readiness moved before the park: retire the record (the pin
            // stays with `op`) and harvest again, still under the mask.
            Parked::Retry(token) => {
                if !retire(sched, region, token, &mut op) {
                    return leave(sched, IpcLeave::StaleOperation, IpcServed::Forward);
                }
            }
            Parked::Refused(token) => {
                disarm(user, armed);
                finish(sched, token, region);
                return leave(sched, IpcLeave::ParkRefused, IpcServed::Forward);
            }
        }
    }
}

/// Pin the call's epoll description for one pass (`Err`: how the call was
/// served instead). `op` becomes the call's operation: it carries the pin and
/// a finite deadline.
fn pin_epoll<E: IpcExecution>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    wait: Wait,
    op: &mut IpcOperation,
) -> Result<IpcObjectHandle, IpcServed> {
    let task = sched.task();
    let region = &venue.region;
    let Some(table) = venue.tables.table_of(task) else {
        return Err(leave(sched, IpcLeave::NoTable, IpcServed::Forward));
    };
    let table = TableId::from_raw(table);
    let fd = Fd(argument_word(frame, 0) as i32);
    let fda = region.fd(EL1_WAIT);
    match fda.get(table, fd) {
        Ok(snapshot) if epoll_of(snapshot.backing).is_some() => {}
        // Not a zone epoll (EINVAL, or a host-backed epoll): the host.
        Ok(_) => return Err(leave(sched, IpcLeave::EpollNotZone, IpcServed::Forward)),
        Err(FdError::BadFd) => return Err(returned(frame, linux::EBADF)),
        Err(FdError::Contended) => {
            return Err(leave(sched, IpcLeave::TableContended, IpcServed::Forward));
        }
        Err(_) => return Err(leave(sched, IpcLeave::TableRefused, IpcServed::Forward)),
    }
    let operation = |pin: RawOfdPin, object: RawIpcObject| IpcOperation {
        kind: IpcOpKind::EpollWait,
        pin,
        object,
        task: task_key(task),
        mm: mm_key(task),
        buf: IpcUserVa(argument_word(frame, 1)),
        orig_x0: argument_word(frame, 0),
        nr: frame.native_number().raw() as u32,
        ..IpcOperation::EMPTY
    };
    let (pin, desc) = match fda.pin(table, fd) {
        Ok(found) => found,
        Err(FdError::BadFd) => return Err(returned(frame, linux::EBADF)),
        Err(FdError::Contended) => {
            return Err(leave(sched, IpcLeave::PinContended, IpcServed::Forward));
        }
        // A pin on a reused record the fd did not name: the host drops it
        // (possibly a final release EL1 cannot perform) and runs the call.
        Err(FdError::PinRaced(raw)) => {
            return Err(restart(
                sched,
                frame,
                venue,
                operation(raw, RawIpcObject::default()),
            ));
        }
        Err(_) => return Err(leave(sched, IpcLeave::PinRefused, IpcServed::Forward)),
    };
    let Some(object) = epoll_of(desc.backing) else {
        // Replaced since the snapshot by a description EL1 does not serve.
        return Err(restart(
            sched,
            frame,
            venue,
            operation(pin.into_raw(), RawIpcObject::default()),
        ));
    };
    *op = operation(pin.into_raw(), object.to_raw());
    if let Wait::Until(deadline) = wait {
        op.deadline = IpcCounterDeadline::at(deadline);
    }
    Ok(object)
}

/// A temporary mask this call armed is restored when it leaves without a
/// continuation.
fn disarm<M: UserCopy>(user: &mut M, armed: &mut bool) {
    if core::mem::take(armed) {
        user.disarm_wait_sigmask();
    }
}

/// How an epoll wait was admitted to the operation arena.
enum Admitted {
    /// The `EpollWait` record the continuation retains (with the pin).
    Operation(IpcOpToken),
    /// Parked on the arena's slot release with the pin dropped: the thread
    /// replays the call when a slot returns.
    Parked(IpcServed),
    /// A slot returned before the park: pin and harvest again now.
    Rerun,
}

/// Admit the continuation as an `EpollWait` record. A full arena is
/// contention. No record holds the call yet, so the pin is dropped
/// and the thread parks on the arena's slot release (`admit_operation_wait`,
/// the source every retirement publishes to) with a replay receipt that
/// owns nothing; the scheduler re-runs the call once a slot returns.
///
/// The call stays accepted across that wait (epoll_pwait(2) reads its mask
/// once, and its timeout runs from the call's start). Its mask, armed by the
/// caller, stays armed, so a signal it blocks cannot end the wait; the
/// operation's absolute expiry is retained by the native owner for the
/// rerun ([`serve`]), which reads neither argument again. A signal the mask
/// does not block ends the wait, and the rerun returns EINTR.
fn admit_wait<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    op: &IpcOperation,
    armed: &mut bool,
    interrupt: &mut dyn FnMut() -> bool,
) -> Admitted {
    use carrick_sched_core::object_wait::{ObjectStateSnapshot, ObjectWaitError, OperationToken};
    use carrick_sched_core::refusal::Refusal;
    let region = &venue.region;
    let replay = OperationToken::metadata_request(region.operation_slot_generation().get())
        .unwrap_or_else(invalid);
    let (replay, key, observed) = {
        let zone = sched.zone();
        let slot = sched.slot();
        let completion =
            |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, E::Context>| {
                crate::sched::object_wait::deliver_completion(zone, slot, owned)
            };
        match super::admit_operation_wait(region, zone, *op, &completion).result {
            Ok(token) => return Admitted::Operation(token),
            // SAFETY: the enrollment's key and its observation (sampled
            // before the failed arena probe) go straight to this lane's
            // scheduler park below, which revalidates that exact epoch and
            // either retains the receipt on the slot queue or returns it for
            // an immediate rerun. No guard crosses the park.
            Err(Refusal::Contended(ticket)) => unsafe {
                ticket.park_and_rerun(replay, |replay, enrollment| {
                    (replay, enrollment.key(), enrollment.observed())
                })
            },
            Err(Refusal::Invariant(_) | Refusal::Guest(_)) => invalid(),
        }
    };
    release_pin(sched, OfdPin::from_raw(op.pin), region);
    // Retained before the park: once parked, the rerun may begin on another
    // vCPU. A refused copy-out was recorded only for a native owner.
    let accepted = AcceptedWait {
        deadline: op.deadline.get().map(CounterTick::new),
    };
    if !user.retain_accepted_epoll_wait(accepted) {
        invalid::<()>();
    }
    // SAFETY: observed before the arena probe that found no free slot.
    let snapshot = unsafe { ObjectStateSnapshot::before_object_probe(observed) };
    match sched.park(
        frame,
        key,
        snapshot,
        replay,
        None,
        Some(&mut || user.interrupt_pending_wait() || interrupt()),
    ) {
        // The rerun owns the armed mask now.
        Ok(served) => {
            *armed = false;
            Admitted::Parked(served)
        }
        // This pass keeps both: the call harvests again at once.
        Err((ObjectWaitError::Changed, _)) => {
            let _ = user.take_accepted_epoll_wait();
            Admitted::Rerun
        }
        Err(_) => invalid(),
    }
}

/// The caller's `struct epoll_event`: packed on x86-64, padded on AArch64.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EventLayout {
    Aarch64,
    X8664,
}

impl EventLayout {
    fn of(frame: &impl GuestDispatchFrame) -> Self {
        if frame.arm_scheduler() {
            Self::Aarch64
        } else {
            Self::X8664
        }
    }
    const fn bytes(self) -> usize {
        match self {
            Self::Aarch64 => EVENT_BYTES,
            Self::X8664 => 12,
        }
    }
    fn encode(self, event: carrick_abi::LinuxEpollEvent, out: &mut [u8]) {
        match self {
            Self::Aarch64 => out.copy_from_slice(&event.encode_aarch64()),
            Self::X8664 => {
                out.copy_from_slice(&carrick_abi::LinuxX8664EpollEvent::encode_event(event));
            }
        }
    }
}

/// What one harvest reported to the caller's buffer.
enum Report {
    /// This many events are in the buffer.
    Events(usize),
    /// Nothing was ready.
    Empty,
    /// The carrier holds a lock the harvest needs; this is its release.
    WaitForRelease(ObjectWaitKey, ObjectStateSnapshot),
    /// The set holds host items, which only the host harvests.
    HostItems,
    /// The harvest was refused ([`Harvest::Refused`]); only the host can run it.
    Refused,
    /// The buffer refused this many events. Each is queued again, so a later
    /// harvest reports it exactly once (Linux re-queues on a failed copy).
    CopyRefused(usize),
}

/// Harvest up to `limit` ready items and copy them to `buf`, or leave every
/// one of them queued.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn report<E: IpcExecution, U: UserCopy>(
    sched: &E,
    region: &IpcRegion<'_>,
    object: IpcObjectHandle,
    op: &IpcOperation,
    user: &mut U,
    buf: u64,
    limit: usize,
    layout: EventLayout,
) -> Report {
    let limit = limit.min(BATCH);
    let mut reports = [EpollReport::default(); BATCH];
    let mut taken = [EpollItemRef::default(); BATCH];
    let harvest = match harvest(
        sched,
        region,
        object,
        op,
        &mut reports[..limit],
        &mut taken[..limit],
    ) {
        Harvest::Ready(harvest) => harvest,
        Harvest::WaitForRelease(key, observed) => return Report::WaitForRelease(key, observed),
        Harvest::Refused => return Report::Refused,
    };
    let taken = &taken[..harvest.reported];
    if harvest.host_items != 0 {
        // Only the host harvests a mixed set: put the zone reports back.
        let _ = region.epoll_restore(object, taken, &Finish);
        return Report::HostItems;
    }
    if harvest.reported == 0 {
        return Report::Empty;
    }
    if copy_events(user, buf, &reports[..harvest.reported], layout) {
        return Report::Events(harvest.reported);
    }
    let _ = region.epoll_restore(object, taken, &Finish);
    Report::CopyRefused(harvest.reported)
}

/// Copy a harvest's events to the caller. Out of line: the encoded bytes are
/// never on the stack beneath the harvest itself.
#[inline(never)]
fn copy_events<U: UserCopy>(
    user: &mut U,
    buf: u64,
    reports: &[EpollReport],
    layout: EventLayout,
) -> bool {
    let mut bytes = [0u8; BATCH * EVENT_BYTES];
    for (event, report) in bytes.chunks_exact_mut(layout.bytes()).zip(reports) {
        layout.encode(
            carrick_abi::LinuxEpollEvent::new(report.events, report.data),
            event,
        );
    }
    bytes
        .get(..reports.len() * layout.bytes())
        .is_some_and(|bytes| user.copy_out(buf, bytes))
}

/// How an events buffer the ring's direct copy refused was settled.
enum Output {
    /// The harvest ran with the buffer held. The operation left the arena
    /// and keeps its pin.
    Reported(Report),
    /// Nothing ran and nothing is left to wait for: harvest again, with the
    /// operation as [`Output::Reported`] leaves it.
    Rerun,
    /// The call ended.
    Done(IpcServed),
    /// The call's operation is retained (parked on the owner, or suspended
    /// in the owner's service) and resumes through [`resume`].
    Retained(IpcServed),
}

/// Report through the native owner's held write, the one the ring pipe read
/// uses (`run`): the whole harvest runs while the buffer's pages are held
/// writable, so a sibling's fork cannot take them back before the events are
/// in them (#4374). A first touch is supplied or waited for, and only a
/// buffer the owner faults is EFAULT. The items the direct copy could not
/// deliver are queued again by then, and the call is retained as its
/// `EpollWait` operation, so a suspended call resumes through [`resume`].
/// Inlined in both its callers: the harvest runs beneath it.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn deliver<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    region: &IpcRegion<'_>,
    object: IpcObjectHandle,
    op: &mut IpcOperation,
    user: &mut M,
    mut token: IpcOpToken,
    buf: u64,
    events: usize,
    layout: EventLayout,
) -> Output {
    let window = CopyoutRequest {
        address: UserVa::new(buf),
        len: GuestLen::new((events * layout.bytes()) as u64),
    };
    loop {
        let mut reported = None;
        let delivery = user.deliver_copyout(window, owned_token(token), &mut |_, held| {
            reported = Some(report(
                &*sched, region, object, op, held, buf, events, layout,
            ));
        });
        let mut rerun = |sched: &mut E, token| {
            if !retire(sched, region, token, op) {
                invalid::<()>();
            }
        };
        return match delivery {
            CopyoutDelivery::Delivered(operation) => {
                let token = returned_token(operation);
                match reported.unwrap_or_else(invalid) {
                    // The owner lent these pages writable and the copy still
                    // refused them: no contention explains that.
                    Report::CopyRefused(_) => {
                        retain_native_operation(sched, token);
                        invalid()
                    }
                    report => {
                        rerun(sched, token);
                        Output::Reported(report)
                    }
                }
            }
            CopyoutDelivery::Fault(operation) => {
                finish(sched, returned_token(operation), region);
                Output::Done(returned(
                    frame,
                    carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                ))
            }
            CopyoutDelivery::Wait { operation, wait } => {
                if wait.handle().mm().raw() != mm_key(sched.task()).0 {
                    invalid::<()>();
                }
                match park_result(sched.park_owner(frame, wait, operation)) {
                    Parked::Done(served) => Output::Retained(served),
                    // Released before the park. The turn this write kept is this
                    // delivery's, so nothing else runs first.
                    Parked::Retry(again) => {
                        token = again;
                        continue;
                    }
                    Parked::Refused(_) => invalid(),
                }
            }
            // Contention is not now: yield the same operation through its
            // carrier-work owner; it resumes and harvests again.
            CopyoutDelivery::Busy(operation) => match user.yield_owned_operation(operation) {
                OwnedOperationYield::Ready(operation) => {
                    rerun(sched, returned_token(operation));
                    Output::Rerun
                }
                OwnedOperationYield::Suspended => Output::Retained(IpcServed::Idle),
                OwnedOperationYield::Complete(result) => Output::Done(returned(frame, result)),
                OwnedOperationYield::Unrouted(_) => invalid(),
            },
            CopyoutDelivery::Unrouted(operation) => {
                // Stale or quarantined execution keeps terminal custody.
                retain_native_operation(sched, returned_token(operation));
                invalid()
            }
            CopyoutDelivery::Suspended => Output::Retained(IpcServed::Idle),
        };
    }
}

/// Take a record out of the arena; its pin stays with `op`. Out of line: the
/// record travels by value through the arena, not through a wait's frame.
#[inline(never)]
fn retire<E: IpcExecution>(
    sched: &E,
    region: &IpcRegion<'_>,
    token: IpcOpToken,
    op: &mut IpcOperation,
) -> bool {
    region
        .finish_operation(token, || {
            notify_operation_release(region, sched.zone(), sched.slot())
        })
        .map(|back| *op = back)
        .is_ok()
}

/// A broken custody invariant: fail the run.
fn invalid<T>() -> T {
    crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
}

fn returned(frame: &mut impl GuestDispatchFrame, result: i64) -> IpcServed {
    set_result(frame, result as u64);
    IpcServed::Returned { switched: false }
}

/// No effect was taken but the pin is not one EL1 may drop: the host drops
/// it and runs the original call.
fn restart<E: IpcExecution>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    op: IpcOperation,
) -> IpcServed {
    match venue.region.begin_operation(op) {
        Ok(token) => {
            let served = super::handback(sched, frame, token, &op, IpcHandback::Restart, 0, venue);
            leave(sched, IpcLeave::Restart, served)
        }
        Err(_) => {
            release_pin(sched, OfdPin::from_raw(op.pin), &venue.region);
            leave(sched, IpcLeave::NoOperationRecord, IpcServed::Forward)
        }
    }
}
