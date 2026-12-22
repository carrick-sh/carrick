//! Neutral mechanics that bind the shared IPC objects (`carrick_el1_abi::ipc`)
//! to the EL1 scheduler's object waits: wait identities, the operation-token
//! conversion, prefix-exact user copies, and one staged transfer step under
//! an object lock. No syscall numbers, errno values or flag decoding live
//! here; the Linux adapter (`personality::ipc`) decides what a step means.

use crate::substrate::file::UserCopy;
use carrick_el1_abi::ipc::pipe::{self, WaitFor, WakeSet};
use carrick_el1_abi::ipc::{
    IpcCallFlags, IpcError, IpcObjectGuard, IpcObjectHandle, IpcOpKind, IpcOpToken, IpcOperation,
    RawIpcOpToken,
};
use carrick_sched_core::object_wait::{ObjectWaitKey, OperationKind, OperationToken};

/// Granule at which user copies are split, so a fault ends a copy at an
/// exact page-aligned prefix (the smallest guest page size).
pub const USER_COPY_GRANULE: u64 = 4096;

/// The object wait queue of one readiness lane of one object incarnation:
/// queue `1 + 2 * index + lane` (index 0 is reserved by the scheduler), and
/// generation `object generation + 1` (the scheduler requires nonzero,
/// strictly increasing generations; object generations start at 0).
pub fn wait_key(object: IpcObjectHandle, lane: WaitFor) -> Option<ObjectWaitKey> {
    carrick_el1_abi::ipc::object_wait_key(object, lane)
}

/// Move an owned IPC operation token into the scheduler's opaque form
/// (`index + 1`, `generation + 1`: the scheduler reserves zero). Ownership
/// comes back unchanged if the scheduler cannot represent it.
pub fn to_sched_token(token: IpcOpToken) -> Result<OperationToken, IpcOpToken> {
    let raw = token.into_raw();
    OperationToken::new(u64::from(raw.index) + 1, u64::from(raw.generation) + 1)
        .ok_or(IpcOpToken::from_raw(raw))
}

/// Move a scheduler token back into the IPC authority's form. `None` for a
/// token no IPC operation could have produced (it is not ours).
pub fn from_sched_token(token: OperationToken) -> Option<IpcOpToken> {
    ipc_form(&token)
}

/// Read the operation `token` names while its owner keeps the token: a held
/// delivery runs the operation's transfer before it hands custody back.
pub fn with_ipc_token<R>(token: &OperationToken, read: impl FnOnce(&IpcOpToken) -> R) -> Option<R> {
    ipc_form(token).map(|token| read(&token))
}

fn ipc_form(token: &OperationToken) -> Option<IpcOpToken> {
    if token.kind() != OperationKind::Adapter {
        return None;
    }
    let index = u32::try_from(token.index().checked_sub(1)?).ok()?;
    if index as usize >= carrick_el1_abi::ipc::IPC_OPERATIONS {
        return None;
    }
    let generation = u32::try_from(token.generation().checked_sub(1)?).ok()?;
    Some(IpcOpToken::from_raw(RawIpcOpToken { index, generation }))
}

/// A user copy that reports the exact delivered prefix: the range is split
/// at [`USER_COPY_GRANULE`] boundaries and stops at the first piece the
/// underlying guarded copy refuses.
pub struct PrefixCopy<'a, U: UserCopy> {
    pub user: &'a mut U,
    /// Bytes delivered through this copier (structural accounting).
    pub copied: usize,
}

impl<'a, U: UserCopy> PrefixCopy<'a, U> {
    pub fn new(user: &'a mut U) -> Self {
        Self { user, copied: 0 }
    }

    fn pieces(
        va: u64,
        len: usize,
        mut piece: impl FnMut(u64, core::ops::Range<usize>) -> bool,
    ) -> usize {
        let mut done = 0;
        while done < len {
            let Some(at) = va.checked_add(done as u64) else {
                break;
            };
            let room = (USER_COPY_GRANULE - at % USER_COPY_GRANULE) as usize;
            let n = room.min(len - done);
            if !piece(at, done..done + n) {
                break;
            }
            done += n;
        }
        done
    }

    /// Copy `src` to user `va`; returns the bytes delivered.
    pub fn copy_out(&mut self, va: u64, src: &[u8]) -> usize {
        let user = &mut *self.user;
        let n = Self::pieces(va, src.len(), |at, r| user.copy_out(at, &src[r]));
        self.copied += n;
        n
    }

    /// Fill `dst` from user `va`; returns the bytes filled.
    pub fn copy_in(&mut self, dst: &mut [u8], va: u64) -> usize {
        let user = &mut *self.user;
        let len = dst.len();
        let n = Self::pieces(va, len, |at, r| user.copy_in(&mut dst[r], at));
        self.copied += n;
        n
    }
}

/// How one transfer step under the object lock ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepStatus {
    /// The operation is complete (`op.progress.written` is its count).
    Complete,
    /// A read found no bytes and no writer.
    EndOfFile,
    /// The operation must wait for this lane (after any recorded progress).
    Blocked(WaitFor),
    /// No reader remains (after any recorded progress).
    Broken,
    /// A user copy delivered nothing in this step (after any progress).
    Fault,
    /// The object rejected the value (an all-ones counter write).
    Invalid,
}

/// Run `op` against its locked object as far as it can go without waiting:
/// staged copies commit only delivered bytes, and progress is recorded in
/// `op.progress`. Returns the status and every wake the step owes.
pub fn transfer<U: UserCopy>(
    guard: &mut IpcObjectGuard<'_>,
    op: &mut IpcOperation,
    copy: &mut PrefixCopy<'_, U>,
) -> Result<(StepStatus, WakeSet), IpcError> {
    let buf = op.buf.0;
    transfer_with_input(guard, op, copy, |copy, at, dst| {
        copy.copy_in(dst, buf.wrapping_add(at))
    })
}

/// The same pipe transaction with an imported input source. The aggregate
/// progress still controls atomic admission and every blocked continuation.
pub fn transfer_with_input<U: UserCopy>(
    guard: &mut IpcObjectGuard<'_>,
    op: &mut IpcOperation,
    copy: &mut PrefixCopy<'_, U>,
    input: impl FnMut(&mut PrefixCopy<'_, U>, u64, &mut [u8]) -> usize,
) -> Result<(StepStatus, WakeSet), IpcError> {
    let buf = op.buf.0;
    transfer_with_io(guard, op, copy, input, |copy, at, src| {
        copy.copy_out(buf.wrapping_add(at), src)
    })
}

/// One transaction with retained logical input and output ranges. Object
/// progress advances only by the delivered prefix in either direction.
pub fn transfer_with_io<U: UserCopy>(
    guard: &mut IpcObjectGuard<'_>,
    op: &mut IpcOperation,
    copy: &mut PrefixCopy<'_, U>,
    mut input: impl FnMut(&mut PrefixCopy<'_, U>, u64, &mut [u8]) -> usize,
    mut output: impl FnMut(&mut PrefixCopy<'_, U>, u64, &[u8]) -> usize,
) -> Result<(StepStatus, WakeSet), IpcError> {
    let mut wake = WakeSet::default();
    let mut owe = |w: WakeSet| {
        wake.readers |= w.readers;
        wake.writers |= w.writers;
    };
    let status = match op.kind {
        IpcOpKind::PipeRead => {
            let mut p = guard.pipe()?;
            let base = op.progress.written;
            let mut at = 0u64;
            let step = p.read_with(op.progress.remaining(), |chunk| {
                let n = output(copy, base.wrapping_add(at), chunk);
                at += n as u64;
                n
            });
            owe(step.wake);
            match step.result {
                Ok(0) => StepStatus::EndOfFile,
                Ok(n) => {
                    op.progress.written += n as u64;
                    StepStatus::Complete
                }
                Err(e) => blocked_or(e)?,
            }
        }
        IpcOpKind::PipeWrite => {
            // Lazy supply uses stock or the same shared extent allocator.
            // An empty cache cannot change the write into a host crossing.
            guard.ensure_pipe_storage()?;
            let mut p = guard.pipe()?;
            loop {
                let step =
                    p.write_progress(&mut op.progress, |at, dst| input(copy, at as u64, dst));
                owe(step.wake);
                match step.result {
                    Ok(_) if op.progress.is_complete() => break StepStatus::Complete,
                    Ok(_) => continue,
                    Err(e) => break blocked_or(e)?,
                }
            }
        }
        IpcOpKind::EventFdRead => {
            let e = guard.eventfd()?;
            let step = e.read_with(|value| {
                let bytes = value.to_ne_bytes();
                output(copy, 0, &bytes) == bytes.len()
            });
            owe(step.wake);
            match step.result {
                Ok(_) => {
                    op.progress.written = op.progress.len;
                    StepStatus::Complete
                }
                Err(e) => blocked_or(e)?,
            }
        }
        IpcOpKind::EventFdWrite => {
            // The value was copied from user memory at admission, before the
            // operation could block; a resumed write never re-reads it.
            let e = guard.eventfd()?;
            let step = e.try_write(op.value.0);
            owe(step.wake);
            match step.result {
                Ok(()) => {
                    op.progress.written = op.progress.len;
                    StepStatus::Complete
                }
                Err(e) => blocked_or(e)?,
            }
        }
        IpcOpKind::StreamFirstRead | IpcOpKind::StreamSecondRead => {
            let Some((end, _)) = op.kind.stream_end() else {
                return Err(IpcError::Corrupt);
            };
            let mut p = guard.stream_lane(end.peer())?;
            // This end shut its reads: what its peer sent before stays
            // readable, then reads end as at EOF (shutdown(2) SHUT_RD).
            let shut = p.references(pipe::End::Reader) == 0 && p.unread_bytes() == 0;
            let base = op.progress.written;
            let mut at = 0u64;
            let mut deliver = |chunk: &[u8]| {
                let n = output(copy, base.wrapping_add(at), chunk);
                at += n as u64;
                n
            };
            let result = if shut {
                Ok(0)
            } else if op.call.contains(IpcCallFlags::PEEK) {
                // MSG_PEEK copies without consuming: nothing changes, so a
                // peek that goes on after a refused page skips what it has.
                usize::try_from(base)
                    .map_err(|_| pipe::Error::Invalid)
                    .and_then(|copied| {
                        p.peek_with(copied, op.progress.remaining(), &mut deliver)
                    })
            } else {
                let step = p.read_with(op.progress.remaining(), &mut deliver);
                owe_stream(&mut owe, Some(step.wake));
                step.result
            };
            match result {
                Ok(0) => StepStatus::EndOfFile,
                Ok(n) => {
                    op.progress.written += n as u64;
                    // MSG_WAITALL waits for the rest (a peek never does),
                    // unless no more can come: the peer stopped writing, or
                    // this end shut its reads (the prefix is the result).
                    if op.call.contains(IpcCallFlags::WAIT_ALL)
                        && !op.call.contains(IpcCallFlags::PEEK)
                        && !op.progress.is_complete()
                        && p.references(pipe::End::Writer) != 0
                        && p.references(pipe::End::Reader) != 0
                    {
                        StepStatus::Blocked(WaitFor::Readable)
                    } else {
                        StepStatus::Complete
                    }
                }
                Err(e) => blocked_or(e)?,
            }
        }
        IpcOpKind::StreamFirstWrite | IpcOpKind::StreamSecondWrite => {
            let Some((end, _)) = op.kind.stream_end() else {
                return Err(IpcError::Corrupt);
            };
            // After this end's SHUT_WR, or once the peer closed or shut its
            // reads, a write is EPIPE (and SIGPIPE), a zero-length one too
            // (send(2)); otherwise a zero-length write is complete at once.
            let lane = guard.stream_lane(end)?;
            if lane.references(pipe::End::Writer) == 0 || lane.references(pipe::End::Reader) == 0 {
                StepStatus::Broken
            } else if op.progress.is_complete() {
                StepStatus::Complete
            } else {
                guard.ensure_stream_storage(end)?;
                let mut p = guard.stream_lane(end)?;
                loop {
                    let step =
                        p.write_progress(&mut op.progress, |at, dst| input(copy, at as u64, dst));
                    owe_stream(&mut owe, Some(step.wake));
                    match step.result {
                        Ok(_) if op.progress.is_complete() => break StepStatus::Complete,
                        Ok(_) => continue,
                        Err(e) => break blocked_or(e)?,
                    }
                }
            }
        }
        // A readiness or lock wait moves no bytes: it is never transferred.
        IpcOpKind::None
        | IpcOpKind::EpollWait
        | IpcOpKind::PollWait
        | IpcOpKind::SelectWait
        | IpcOpKind::FileLockWait
        // Two objects: `splice_pipes` runs it under both locks.
        | IpcOpKind::PipeSplice
        | IpcOpKind::PipeTee => {
            return Err(IpcError::Corrupt);
        }
    };
    Ok((status, wake))
}

/// What one splice or tee step did, and the wakes each pipe is owed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpliceStep {
    /// `Blocked(Readable)` waits on the source, `Blocked(Writable)` on the
    /// destination; `Complete` and `EndOfFile` carry `op.progress.written`.
    pub status: StepStatus,
    pub source: WakeSet,
    pub destination: WakeSet,
}

/// One splice(2) or tee(2) step between two ring pipes, under both object
/// locks: move at most one pipe-load of `op.progress.remaining()` bytes
/// from `source`'s ring into `destination`'s, in ring order. Each source
/// chunk is at most one page, so the destination takes it whole or not at
/// all; only what the destination took is consumed (a tee consumes
/// nothing). The step never waits: a call that moved bytes is complete.
///
/// The order of the cases is Linux's (pipe(7), splice(2); checked against
/// the native kernel): an empty source that still has a writer waits for
/// it first; then a destination with no reader is EPIPE (the caller raises
/// SIGPIPE), even when the source is at EOF; then a full destination waits
/// for room, even when the source is at EOF; only then is an empty source
/// EOF.
pub fn splice_pipes(
    source: &mut IpcObjectGuard<'_>,
    destination: &mut IpcObjectGuard<'_>,
    op: &mut IpcOperation,
) -> Result<SpliceStep, IpcError> {
    if !op.kind.splices() || source.handle() == destination.handle() {
        return Err(IpcError::Corrupt);
    }
    let quiet = |status| SpliceStep {
        status,
        source: WakeSet::default(),
        destination: WakeSet::default(),
    };
    let empty = {
        let from = source.pipe()?;
        let empty = from.unread_bytes() == 0;
        if empty && from.references(pipe::End::Writer) != 0 {
            return Ok(quiet(StepStatus::Blocked(WaitFor::Readable)));
        }
        empty
    };
    {
        let to = destination.pipe()?;
        if to.references(pipe::End::Reader) == 0 {
            return Ok(quiet(StepStatus::Broken));
        }
        if !to.readiness(pipe::End::Writer).writable {
            return Ok(quiet(StepStatus::Blocked(WaitFor::Writable)));
        }
    }
    if empty {
        return Ok(quiet(StepStatus::EndOfFile));
    }
    // Lazy supply, as a pipe write's: stock or the shared extent allocator.
    destination.ensure_pipe_storage()?;
    let mut from = source.pipe()?;
    let mut to = destination.pipe()?;
    let mut wake_destination = WakeSet::default();
    let mut refused = None;
    let moved = from.peek_with(0, op.progress.remaining(), |chunk| {
        let step = to.try_write(chunk);
        wake_destination.readers |= step.wake.readers;
        wake_destination.writers |= step.wake.writers;
        match step.result {
            Ok(n) => n,
            Err(e) => {
                refused = Some(e);
                0
            }
        }
    });
    let moved = match (moved, refused) {
        (Ok(n), _) => n,
        // Nothing fit: the destination's own refusal is the status.
        (Err(pipe::Error::Fault), Some(e)) => return Ok(quiet(blocked_or(e)?)),
        (Err(e), _) => return Err(IpcError::Object(e)),
    };
    let wake_source = if op.kind == IpcOpKind::PipeSplice {
        let step = from.consume(moved);
        match step.result {
            Ok(n) if n == moved => step.wake,
            _ => return Err(IpcError::Corrupt),
        }
    } else {
        WakeSet::default()
    };
    op.progress.written += moved as u64;
    Ok(SpliceStep {
        status: StepStatus::Complete,
        source: wake_source,
        destination: wake_destination,
    })
}

/// A stream pair's two ends share the object's two wait lanes, so a change
/// to either lane is owed to both: a waiter rechecks its own end's level.
fn owe_stream(owe: &mut impl FnMut(WakeSet), wake: Option<WakeSet>) {
    if wake.is_some_and(|w| w.readers || w.writers) {
        owe(WakeSet {
            readers: true,
            writers: true,
        });
    }
}

fn blocked_or(e: pipe::Error) -> Result<StepStatus, IpcError> {
    match e {
        pipe::Error::WouldBlock(lane) => Ok(StepStatus::Blocked(lane)),
        pipe::Error::BrokenPipe => Ok(StepStatus::Broken),
        pipe::Error::Fault => Ok(StepStatus::Fault),
        pipe::Error::Invalid => Ok(StepStatus::Invalid),
        other => Err(IpcError::Object(other)),
    }
}
