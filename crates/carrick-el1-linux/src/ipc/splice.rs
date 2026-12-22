//! splice(2) and tee(2) between two ring pipes, served whole in ring
//! (#1790). The argument rules are the personality's
//! (`carrick_personality_linux::splice`); this adapter pins the two ends,
//! runs one step under both object locks (taken in handle order) and parks
//! on whichever pipe the step named.
//!
//! One call moves at most one pipe-load, so it owns no progress across a
//! wait: a parked call has moved nothing, and a signal interrupts it with
//! EINTR (restartable like the pipe read it waits as). Any pair that is not
//! two ring pipes is declined before any effect, exactly as before.

use super::*;
use carrick_el1::substrate::ipc::splice_pipes;
use carrick_personality_linux::splice::{
    SpliceCheck, SpliceEnd, check_splice_descriptors, check_splice_ends, check_splice_offsets,
    check_tee,
};

/// How resolving the two descriptors ended.
enum Ends {
    /// Both ends are pinned and recorded in the operation.
    Pinned,
    /// The call is decided without a transfer.
    Result(i64),
    /// Not two ring pipes: declined before any effect.
    Declined,
    /// The table is held by another party: not now. The caller keeps the
    /// owned operation and leaves through its venue's yield, never an errno.
    NotNow(IpcLeave),
    /// The table changed under the lookup: look again.
    Again,
}

/// One descriptor as the table shows it now.
enum Seen {
    Closed,
    Open(carrick_el1_abi::ipc::fd::Description),
    Held,
    Refused,
}

fn see(region: &IpcRegion<'_>, table: TableId, fd: Fd) -> Seen {
    match region.fd(EL1_WAIT).get(table, fd) {
        Ok(description) => Seen::Open(description),
        Err(FdError::BadFd) => Seen::Closed,
        Err(FdError::Contended) => Seen::Held,
        Err(_) => Seen::Refused,
    }
}

/// The ring pipe a description is an end of.
fn pipe_of(description: &carrick_el1_abi::ipc::fd::Description) -> Option<IpcObjectHandle> {
    match IpcBacking::decode(description.backing) {
        Some(IpcBacking::Pipe { object, .. }) => Some(object),
        _ => None,
    }
}

fn facts(seen: &Seen, reading: bool) -> SpliceEnd {
    let Seen::Open(description) = seen else {
        return SpliceEnd::CLOSED;
    };
    SpliceEnd {
        open: true,
        permitted: match description.access {
            AccessMode::ReadWrite => true,
            AccessMode::ReadOnly => reading,
            AccessMode::WriteOnly => !reading,
            AccessMode::Path => false,
        },
        pipe: pipe_of(description).is_some(),
        spliceable: true,
    }
}

/// Pin one end, only if the table still names the description `seen`.
fn pin_end<E: IpcExecution>(
    sched: &mut E,
    region: &IpcRegion<'_>,
    table: TableId,
    fd: Fd,
    seen: &carrick_el1_abi::ipc::fd::Description,
) -> Result<OfdPin, Ends> {
    match region.fd(EL1_WAIT).pin(table, fd) {
        Ok((pin, now)) if now.backing == seen.backing && now.access == seen.access => Ok(pin),
        Ok((pin, _)) => {
            release_pin(sched, pin, region);
            Err(Ends::Again)
        }
        Err(FdError::BadFd) => Err(Ends::Again),
        Err(FdError::Contended) => Err(Ends::NotNow(IpcLeave::PinContended)),
        // The pin landed on a reused record the descriptor did not name.
        Err(FdError::PinRaced(raw)) => {
            release_pin(sched, OfdPin::from_raw(raw), region);
            Err(Ends::Again)
        }
        Err(_) => {
            note(sched, IpcLeave::PinRefused);
            Err(Ends::Declined)
        }
    }
}

/// Resolve the call's two descriptors, decide every rule that needs no
/// byte, and pin both ends into `op`.
#[inline(never)]
fn pin_ends<E: IpcExecution>(sched: &mut E, venue: &IpcVenue<'_>, op: &mut IpcOperation) -> Ends {
    let region = &venue.region;
    let Some(table) = venue.tables.table_of(sched.task()) else {
        note(sched, IpcLeave::NoTable);
        return Ends::Declined;
    };
    let table = TableId::from_raw(table);
    let (fd_in, fd_out) = (Fd(op.orig_x0 as i32), Fd(op.buf.0 as i32));
    let (seen_in, seen_out) = (see(region, table, fd_in), see(region, table, fd_out));
    if matches!(seen_in, Seen::Held) || matches!(seen_out, Seen::Held) {
        return Ends::NotNow(IpcLeave::TableContended);
    }
    if matches!(seen_in, Seen::Refused) || matches!(seen_out, Seen::Refused) {
        note(sched, IpcLeave::TableRefused);
        return Ends::Declined;
    }
    let (source, destination) = (facts(&seen_in, true), facts(&seen_out, false));
    let pipes = match (&seen_in, &seen_out) {
        (Seen::Open(a), Seen::Open(b)) => pipe_of(a).zip(pipe_of(b)).map(|p| (p, *a, *b)),
        _ => None,
    };
    let same_pipe = pipes.is_some_and(|((a, b), ..)| a == b);
    let (flags, len) = (op.value.0, op.progress.len);
    let check = if op.kind == IpcOpKind::PipeTee {
        // Only a read end paired with a write end, both ring pipes, is
        // decided here; any other pair keeps its decline.
        let paired = pipes.is_some() && source.permitted && destination.permitted;
        if !paired {
            return Ends::Declined;
        }
        check_tee(flags, paired, same_pipe, len)
    } else {
        if let Err(errno) = check_splice_descriptors(flags, source, destination) {
            return Ends::Result(errno.guest_retval());
        }
        // Past the descriptor rules, every verdict needs to know what each
        // end is. A host-backed end may be a host FIFO or an inherited host
        // pipe the ring cannot see into: only two ring pipes are decided
        // here, and any other pair declines before any effect.
        if pipes.is_none() {
            return Ends::Declined;
        }
        check_splice_ends(flags, source, destination, len)
    };
    let (count, nonblock) = match check {
        SpliceCheck::Errno(errno) => return Ends::Result(errno.guest_retval()),
        // Zero bytes between two ring pipes; any other pair declines.
        SpliceCheck::Zero if pipes.is_some() => return Ends::Result(0),
        SpliceCheck::Zero => return Ends::Declined,
        SpliceCheck::Transfer { count, nonblock } => (count, nonblock),
    };
    let Some(((from, to), seen_in, seen_out)) = pipes else {
        return Ends::Declined;
    };
    if op.kind == IpcOpKind::PipeSplice
        && let Err(errno) = check_splice_offsets(
            source,
            op.park_seq & 1 != 0,
            destination,
            op.park_seq & 2 != 0,
            same_pipe,
        )
    {
        return Ends::Result(errno.guest_retval());
    }
    let pin_in = match pin_end(sched, region, table, fd_in, &seen_in) {
        Ok(pin) => pin,
        Err(ends) => return ends,
    };
    let pin_out = match pin_end(sched, region, table, fd_out, &seen_out) {
        Ok(pin) => pin,
        Err(ends) => {
            release_pin(sched, pin_in, region);
            return ends;
        }
    };
    op.pin = pin_in.into_raw();
    op.object = from.to_raw();
    op.peer_pin = pin_out.into_raw();
    op.peer_object = to.to_raw();
    op.progress = WriteProgress::new(count);
    if nonblock {
        op.call = IpcCallFlags::DONT_WAIT;
    }
    Ends::Pinned
}

/// Whether a pinned end's description is `O_NONBLOCK`.
fn end_nonblock(region: &IpcRegion<'_>, raw: &mut carrick_el1_abi::ipc::fd::RawOfdPin) -> bool {
    let pin = OfdPin::from_raw(*raw);
    let nonblock = region
        .fd(EL1_WAIT)
        .pinned(&pin)
        .is_ok_and(|d| d.flags.nonblock);
    *raw = pin.into_raw();
    nonblock
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn run<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    mut token: IpcOpToken,
    mut op: IpcOperation,
    resumed: bool,
    native_signals: bool,
    interrupt: &mut dyn FnMut() -> bool,
) -> (IpcServed, bool) {
    let region = &venue.region;
    // Not now: keep the owned operation and leave through the venue's own
    // boundary (a native owner yields and reruns; the host venue reruns the
    // call), never an errno.
    macro_rules! not_now {
        ($token:expr, $why:expr) => {
            match bail(
                sched,
                frame,
                $token,
                &op,
                resumed,
                venue,
                $why,
                user,
                native_signals,
            ) {
                Ok(served) => return (served, false),
                Err(retry) => {
                    token = retry;
                    continue;
                }
            }
        };
    }
    let returned = |sched: &mut E, frame: &mut E::Frame, token, result: i64, sigpipe| {
        finish(sched, token, region);
        set_result(frame, result as u64);
        (IpcServed::Returned { switched: false }, sigpipe)
    };
    loop {
        if op.pin.authority == 0 {
            match pin_ends(sched, venue, &mut op) {
                Ends::Pinned => {
                    // The record owns both pins from here: every finish
                    // releases them from it.
                    if region.update_operation(&token, op).is_err() {
                        crate::dispatch::invalid_completion(
                            crate::dispatch::NativeInvariant::EntryBinding,
                        );
                    }
                }
                Ends::Result(result) => return returned(sched, frame, token, result, false),
                Ends::Declined => {
                    finish(sched, token, region);
                    return (IpcServed::Forward, false);
                }
                Ends::NotNow(why) => {
                    note(sched, why);
                    not_now!(token, IpcLeave::ObjectBusyHost)
                }
                Ends::Again => continue,
            }
        }
        let source = IpcObjectHandle::from_raw(op.object);
        let destination = IpcObjectHandle::from_raw(op.peer_object);
        let nonblock = op.call.contains(IpcCallFlags::DONT_WAIT)
            | end_nonblock(region, &mut op.pin)
            | end_nonblock(region, &mut op.peer_pin);
        // Both locks, in handle order whichever way the bytes move.
        let source_first = op.object.index <= op.peer_object.index;
        let (first, second) = if source_first {
            (source, destination)
        } else {
            (destination, source)
        };
        // `ObjectLockWait` gives up only on a holder it may not outwait (a
        // host thread), so a refused lock is contention: not now, whoever
        // holds it by the time anyone looks. The exit never depends on a
        // second look at the holder, so a holder that moved on in between
        // can never turn the wait into an errno.
        let first_guard = match region.lock(
            first,
            &ObjectLockWait {
                region,
                object: first,
            },
        ) {
            Ok(guard) => guard,
            Err(IpcError::Contended) => not_now!(token, IpcLeave::ObjectBusyHost),
            Err(_) => not_now!(token, IpcLeave::TransferRefused),
        };
        let second_guard = match region.lock(
            second,
            &ObjectLockWait {
                region,
                object: second,
            },
        ) {
            Ok(guard) => guard,
            Err(IpcError::Contended) => {
                drop(first_guard);
                not_now!(token, IpcLeave::ObjectBusyHost)
            }
            Err(_) => {
                drop(first_guard);
                not_now!(token, IpcLeave::TransferRefused)
            }
        };
        let (mut from, mut to) = if source_first {
            (first_guard, second_guard)
        } else {
            (second_guard, first_guard)
        };
        let step = match splice_pipes(&mut from, &mut to, &mut op) {
            Ok(step) => step,
            Err(IpcError::Fd(FdError::NoMemory)) => {
                drop((from, to));
                let enomem = carrick_syscall_abi::LINUX_ENOMEM.guest_retval();
                return returned(sched, frame, token, enomem, false);
            }
            // A contended storage lock is not now, like a held object.
            Err(IpcError::Contended | IpcError::Fd(FdError::Contended)) => {
                drop((from, to));
                not_now!(token, IpcLeave::ObjectBusyHost)
            }
            Err(_) => {
                drop((from, to));
                not_now!(token, IpcLeave::TransferRefused)
            }
        };
        let published = [from.publish(step.source), to.publish(step.destination)];
        if published.iter().any(|wake| wake.host_owed) {
            sched.task().linux.mark_pending_host_work();
        }
        let effects = [
            notify(sched, source, step.source),
            notify(sched, destination, step.destination),
        ];
        let epoll_effects = [
            notify_epolls(sched, &published[0]),
            notify_epolls(sched, &published[1]),
        ];
        // Sample the wait epoch of the pipe the step named while its lock
        // is still held: the park enrols, then probes this once.
        let parking = match step.status {
            StepStatus::Blocked(lane) if !nonblock => {
                let object = if lane == WaitFor::Readable {
                    source
                } else {
                    destination
                };
                Some((object, lane, snapshot(sched, object, lane)))
            }
            _ => None,
        };
        drop((from, to));
        for e in effects.into_iter().flatten().flatten() {
            sched.finish_object_wake(e);
        }
        for e in epoll_effects.into_iter().flatten().flatten() {
            sched.finish_object_wake(e);
        }
        let moved = op.progress.written as i64;
        return match step.status {
            StepStatus::Complete | StepStatus::EndOfFile => {
                returned(sched, frame, token, moved, false)
            }
            StepStatus::Blocked(_) if nonblock => {
                returned(sched, frame, token, linux::EAGAIN, false)
            }
            StepStatus::Blocked(_) => {
                let Some((object, lane, Some(snap))) = parking else {
                    not_now!(token, IpcLeave::ParkRefused)
                };
                match park(
                    sched,
                    frame,
                    region,
                    token,
                    &op,
                    object,
                    lane,
                    snap,
                    None,
                    &mut || user.interrupt_pending_wait() || interrupt(),
                ) {
                    Parked::Done(served) => (served, false),
                    Parked::Retry(t) => {
                        token = t;
                        continue;
                    }
                    Parked::Refused(t) => not_now!(t, IpcLeave::ParkRefused),
                }
            }
            // No reader on the destination: EPIPE, and SIGPIPE from the
            // signal owner of this venue.
            StepStatus::Broken if native_signals => {
                returned(sched, frame, token, linux::EPIPE, true)
            }
            StepStatus::Broken if !resumed => {
                finish(sched, token, region);
                (
                    leave(sched, IpcLeave::BrokenFirst, IpcServed::Forward),
                    false,
                )
            }
            StepStatus::Broken => {
                let served = handback(
                    sched,
                    frame,
                    token,
                    &op,
                    IpcHandback::Sigpipe,
                    linux::EPIPE,
                    venue,
                );
                (leave(sched, IpcLeave::SigpipeHandback, served), false)
            }
            // No user copy and no counter: a pipe-to-pipe step has neither.
            StepStatus::Fault | StepStatus::Invalid => {
                not_now!(token, IpcLeave::TransferRefused)
            }
        };
    }
}
