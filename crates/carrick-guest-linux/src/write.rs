//! write(2) and writev(2). What goes into a file is in `write_file.rs`.
//!
//! They find a program's mistakes in Linux's order: first the descriptor, then whether the file can be written to,
//! then whether the whole buffer is in the user half, then whether anybody reads, and only then the bytes.
use crate::{
    NotCopied, PieceList, ReadOrWriteBuffer,
    args::{Pieces, list_of_pieces},
    arguments,
    descriptors::{OpenFile, Reads, What},
    devices, eventfd,
    linux::{Early, LinuxThread},
    pieces_of, pipe,
    signal::{self, Cut, NotYet, waits},
    streams,
    write_file::{self, Where},
};
use carrick_arch::PAGE;
use carrick_kernel::{Cx, Kill, Stream, StreamEnd, WHOLE, pipe::Goes};
use carrick_linux_abi::{ByteCount, Errno, Fd};
use carrick_mem::{Ref, Sys, Transfer, UserRange};
use carrick_sync::{At, Until};
use carrick_wire::{HostError, Racy, check, must, wrong};
use core::iter;

/// Linux takes a buffer into an empty pipe in pieces of a page, counted from where the buffer begins, and each
/// piece whole or not at all. So 8 good bytes before a hole are EFAULT, and 5000 are 4096. Seen on Linux 6.12,
/// and `carrick-ladder/tests/linux.rs` asks again. If the pipe isn't empty, the first piece may be a shorter one,
/// but that depends on the reader. The stream takes a piece whole or not at all too.
///
/// `writev` counts from where its first buffer begins, and on through the others.
const PIECE: usize = PAGE;
const _: () = check(PIECE <= WHOLE, "the stream takes a piece whole");

arguments! {
    pub(crate) struct WriteArgs { fd: Fd | EBADF, data(from, len): ReadOrWriteBuffer }
}
/// write(2)
///
/// It's part of the door, so that the arguments are read out of registers and don't go over the stack first.
#[inline]
pub(crate) fn write<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: WriteArgs,
) -> Result<ByteCount, Early> {
    let (file, all) = if wrong!(AddressBeforeDescriptor) {
        let all = args.data.read()?;
        (to_write(cx, me, args.fd.read()?)?, all)
    } else {
        let file = to_write(cx, me, args.fd.read()?)?;
        if !wrong!(WriteChecksAddressBeforeNonWritable) && cannot_write(&file) {
            return Err(Errno::EINVAL.into());
        }
        (file, args.data.read()?)
    };
    if cannot_write(&file) {
        return Err(Errno::EINVAL.into());
    }
    if let What::Counter(counter) = file.what() {
        return eventfd::write(cx, me, (&file, counter), all);
    }
    let asked = all.len();
    let (all, _) = split(all, ByteCount::MAX);
    if let What::File(place, reads) = file.what() {
        return match reads {
            Reads::Text(_) => {
                let limit = place.write_limit().ok_or(Errno::EINVAL)?;
                write_made_up_one(cx, me, place, all, limit)
            }
            Reads::InPlace(next) => {
                let (to, lens) = ((&*file, place, next), (asked, all.len()));
                write_file::bytes(cx, me, to, Where::Next, lens, iter::once(all))
            }
        };
    }
    send_all(cx, me, &file, all.len(), iter::once(all))
}
arguments! {
    pub(crate) struct WritevArgs { fd: Fd | EBADF, list(at, count): PieceList }
}
/// Whether this file can never be written to (`EINVAL` before checking the buffer or `iovec` list).
fn cannot_write<S: Sys>(file: &OpenFile<S>) -> bool {
    match file.what() {
        // A timerfd is open for writing too, and has nothing that anybody could write *(record: `timerfd_create`)*.
        What::Signals(_) | What::Timer(_) | What::Somebody(_) | What::Set(_) => true,
        What::File(place, Reads::Text(_)) => place.write_limit().is_none(),
        What::Device(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Socket(_)
        | What::File(..)
        | What::Folder(..)
        | What::Place(_) => false,
    }
}
/// writev(2). The list can be 16 KiB, so only a few pieces go on the stack and longer lists use the heap.
///
/// Linux's order: the descriptor (EBADF), whether the file can be written to (EINVAL), how many pieces (EINVAL),
/// where the list is (EFAULT), and then what is in it.
#[inline(never)]
pub(crate) fn writev<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: WritevArgs,
) -> Result<ByteCount, Early> {
    let file = to_write(cx, me, args.fd.read()?)?;
    if !wrong!(WritevReadsListBeforeProcWriteCheck) && cannot_write(&file) {
        return Err(Errno::EINVAL.into());
    }
    let at = args.list.read()?;
    let all = list_of_pieces(cx, at)?;
    send_list(cx, me, &file, &all)
}
/// It has a frame of its own, because the list is a large part of its caller's.
#[inline(never)]
fn send_list<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    all: &Pieces<S>,
) -> Result<ByteCount, Early> {
    if let What::Counter(counter) = file.what() {
        return eventfd::writev(cx, me, (file, counter), pieces_of(all)?);
    }
    if let What::File(place, Reads::Text(_)) = file.what() {
        return writev_made_up(cx, me, place, all);
    }
    if wrong!(EachPieceIsAWrite) {
        let mut done = 0usize;
        for piece in pieces_of(all)? {
            match send_all(cx, me, file, piece.len(), iter::once(piece)) {
                Ok(n) => done = done.saturating_add(n.get()),
                Err(Early::Refused(_)) if done > 0 => break,
                Err(why) => return Err(why),
            }
        }
        return Ok(ByteCount::capped(done));
    }
    let len = pieces_of(all)?.map(UserRange::len).sum();
    // `/dev/full` has room for no pieces, and none for a `write` of nothing.
    if let (0, What::Device(..)) = (len, file.what()) {
        return Ok(ByteCount::capped(0));
    }
    if let What::File(place, Reads::InPlace(next)) = file.what() {
        let to = (file, place, next);
        return write_file::bytes(cx, me, to, Where::Next, (len, len), pieces_of(all)?);
    }
    send_all(cx, me, file, len, pieces_of(all)?)
}
/// Piece-by-piece `writev(2)` to a made-up `/proc` file.
#[inline(never)]
fn writev_made_up<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &crate::node::Place<S>,
    all: &crate::args::Pieces<S>,
) -> Result<ByteCount, Early> {
    let limit = place.write_limit().ok_or(Errno::EINVAL)?;
    let mut done = 0usize;
    for piece in pieces_of(all)? {
        if piece.is_empty() {
            continue;
        }
        match write_made_up_one(cx, me, place, piece, limit) {
            Ok(n) => done = done.saturating_add(n.get()),
            Err(Early::Refused(_)) if done > 0 => break,
            Err(why) => return Err(why),
        }
    }
    Ok(ByteCount::capped(done))
}
/// EBADF if it isn't open for writing.
fn to_write<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    fd: Fd,
) -> Result<Ref<OpenFile<S>>, Errno> {
    let file = me.process.files.open.get(&mut cx.at, fd)?;
    if file.access().writes() || wrong!(AnyFileIsWritten) {
        Ok(file)
    } else {
        Err(Errno::EBADF)
    }
}
/// Bare: a count of bytes.
fn put_into_a_pipe<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    end: pipe::Puts<'_, S>,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    #[cfg(carrick_planted)]
    if wrong!(AByteTakesFourMore) {
        cx.turns_for_nothing(4)
    }
    let until = |at: &mut At<'_, _>| file.waits(at);
    let writer = signal::Writer::new(cx, me);
    let nobody = |at: &mut At<'_, _>| writer.finds_nobody(at);
    // Once something has gone in, a signal doesn't end this without a result.
    waits(cx, me, Cut::Restarts, |cx| {
        let mut done = 0;
        loop {
            let rest = behind(buffers.clone(), done);
            let mut from = Transfer::of_pieces(&cx.space, rest, len.saturating_sub(done));
            let goes = if file.flags(&mut cx.at).direct && !wrong!(AWriteForgetsItsPackets) {
                Goes::AsPackets
            } else {
                Goes::AsBytes
            };
            let how = (&mut done, goes);
            match end.write(&mut cx.at, &cx.me, &mut from, how, until, nobody) {
                Ok(Some(sent)) => return Ok(ByteCount::capped(sent)),
                Ok(None) if wrong!(ALongWriteNeverBreathes) => {}
                Ok(None) => signal::breathe(cx, me)?,
                Err(why) => return Err(why.early(cx, me)),
            }
        }
    })
}
/// One buffer behind the other, and `len` bytes in all.
///
/// Bare: a count of bytes.
fn send_all<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    let to = match file.what() {
        What::Device(device, _) => return devices::write(cx, me, *device, len, buffers),
        What::Output(to) => to,
        What::Writing(end) => return put_into_a_pipe(cx, me, file, end.puts(), len, buffers),
        What::Named(named) => {
            let end = named.puts().ok_or(Errno::EBADF)?;
            return put_into_a_pipe(cx, me, file, end, len, buffers);
        }
        What::Socket(socket) => {
            let by = streams::bytes::By::ReadOrWrite;
            let call = streams::bytes::Moves { file, by };
            return socket.sends(cx, me, call, (len, buffers), None);
        }
        What::Somebody(_) | What::Set(_) | What::Signals(_) | What::Timer(_) => {
            return Err(Errno::EINVAL.into());
        }
        // Files are handled directly in `write` and `send_list`; none of the rest is open for writing.
        What::Input(_)
        | What::Reading(_)
        | What::File(..)
        | What::Folder(..)
        | What::Place(_)
        | What::Counter(_) => {
            return Err(Early::Unwritten);
        }
    };
    let mut until = file.waits(&mut cx.at);
    let (mut left, mut rest) = (len, (None, buffers));
    while left > 0 {
        // Once some bytes have gone in, ask again, so `O_NONBLOCK` set while waiting ends the write after the next piece.
        if left < len && !wrong!(AnOutputWriterAsksOnce) {
            until = file.waits(&mut cx.at);
        }
        let some = left.min(PIECE);
        let sent = waits(cx, me, Cut::Restarts, |cx| {
            // If nothing has come of it, the next try has the same buffers.
            let (mut buffer, mut buffers) = rest.clone();
            let mut wanted = some;
            // As many buffers, or parts of them, as there are in one piece.
            let piece = iter::from_fn(|| {
                let whole = buffer.take().or_else(|| buffers.next())?;
                let (now, later) = split(whole, wanted);
                wanted = wanted.saturating_sub(now.len());
                buffer = Some(later).filter(|later| !later.is_empty());
                Some(now)
            });
            let sent = send(cx, to, piece, some, until).map_err(|why| early(cx, me, why))?;
            rest = (buffer, buffers);
            Ok(sent)
        });
        let why = match sent {
            Ok(Some(n)) => {
                left = left.saturating_sub(n);
                // The stream takes a piece whole. If it ever didn't, the answer would still be what has gone.
                if n < some {
                    break;
                }
                continue;
            }
            Ok(None) => Errno::EAGAIN.into(),
            Err(why) => why,
        };
        // Whoever asks for the rest hears of it. If a signal has cut the call short, what went in is its answer: write(2). Made
        // again, it would write that twice.
        let is_answered = match why {
            Early::Refused(_) | Early::NoMemory(_) => !wrong!(WhatWentInIsForgotten),
            Early::Again => !wrong!(WhatWentInGoesInTwice),
            Early::Unwritten | Early::Dying | Early::Moved => false,
        };
        if left < len && is_answered {
            break;
        }
        return Err(why);
    }
    Ok(ByteCount::capped(len.saturating_sub(left)))
}
/// The stream takes a piece whole or not at all. Without an `until` it mustn't wait, and `None` says that it would have
/// to.
///
/// Bare: counts of bytes.
fn send<S: Sys>(
    cx: &mut Cx<'_, S>,
    to: &Stream<S>,
    piece: impl Iterator<Item = UserRange>,
    len: usize,
    until: Option<Until>,
) -> Result<Option<usize>, StreamEnd> {
    let mut piece = piece.peekable();
    if wrong!(APieceIsFetchedTwice)
        && let Some(first) = piece.peek()
    {
        let (some, _) = split(*first, 64);
        let mut buffer = [0; 64];
        let buffer = Racy::of(&mut buffer);
        let buffer = must(buffer.part(0, some.len()), "at most as long as the buffer");
        Transfer::new(&cx.space, some).get(&mut cx.at, &cx.me, &buffer)?;
    }
    let mut from = Transfer::of_pieces(&cx.space, piece, len);
    match until {
        Some(until) => {
            let sent = to.write(&mut cx.at, &cx.me, &mut from, until)?;
            Ok(Some(sent))
        }
        None => to.write_at_once(&mut cx.at, &cx.me, &mut from),
    }
}
/// These pieces without their first `n` bytes.
///
/// Bare: a count of bytes.
pub(crate) fn behind(
    pieces: impl Iterator<Item = UserRange>,
    mut n: usize,
) -> impl Iterator<Item = UserRange> {
    if wrong!(ABreathStartsOver) {
        n = 0
    }
    pieces.map(move |piece| {
        let (before, rest) = split(piece, n);
        n = n.saturating_sub(before.len());
        rest
    })
}
/// The first `n` bytes, or as many as there are, and the rest.
///
/// Bare: a count of bytes.
pub(crate) fn split(all: UserRange, n: usize) -> (UserRange, UserRange) {
    let parts = all.split_at(n.min(all.len()));
    must(parts, "a range is as long as it says")
}
impl From<NotCopied> for Early {
    fn from(why: NotCopied) -> Self {
        match why {
            NotCopied::Fault => Errno::EFAULT.into(),
            NotCopied::Dying => Early::Dying,
        }
    }
}
/// Writes one buffer to a writable made-up file (for example `/proc/<pid>/comm`), reading at
/// most `limit` bytes from the caller's buffer as declared by the row's `write_limit`.
///
/// Bare: byte count limit from the row.
#[inline(never)]
fn write_made_up_one<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    place: &crate::node::Place<S>,
    piece: UserRange,
    limit: usize,
) -> Result<ByteCount, Early> {
    let want = piece.len().min(limit);
    let mut stack = [0u8; 64];
    let dst = Racy::of(&mut stack);
    let dst = must(dst.part(0, want), "write_limit fits in stack buffer");
    if want > 0 {
        let (head, _) = split(piece, want);
        let end = Transfer::new(&cx.space, head).get(&mut cx.at, &cx.me, &dst);
        end.map_err(|why| crate::args::not_copied(cx, why))?;
    }
    let slice = must(stack.get(..want), "want fits in stack buffer");
    place
        .write(cx, me, slice)
        .map_err(|why| why.into_early(Errno::EINVAL))?;
    Ok(ByteCount::capped(piece.len()))
}

/// What a call answers whose read or write has ended before its time.
pub(crate) fn early<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: StreamEnd) -> NotYet {
    match why {
        StreamEnd::Ended(why) => why.into(),
        StreamEnd::Fault => Errno::EFAULT.into(),
        StreamEnd::NoMemory if wrong!(NoMemoryIsABadPlace) => Errno::EFAULT.into(),
        // A page of the program itself has no memory, so it ends.
        StreamEnd::NoMemory => {
            cx.process().end(&mut cx.at, Kill::OutOfMemory);
            Early::Dying.into()
        }
        StreamEnd::Host(HostError::Closed) => {
            let writer = signal::Writer::new(cx, me);
            writer.finds_nobody(&mut cx.at);
            Errno::EPIPE.into()
        }
        StreamEnd::Host(
            HostError::Denied | HostError::Unsupported | HostError::Unanswered | HostError::Failed,
        ) => Errno::EIO.into(),
    }
}

/// Whoever copies with a [`Transfer`] of its own has to say what a page without memory means: `not_copied` ends the program,
/// and a new space for `execve` only fails. So `?` alone must not build. If it did, both of these would fit, and the
/// compiler couldn't tell which one is meant.
#[cfg(test)]
mod a_bare_copy_is_no_answer {
    use super::{Early, NotCopied};
    use carrick_mem::AccessError;

    trait IsNoAnswer<Why> {
        const YES: () = ();
    }
    impl<T> IsNoAnswer<()> for T {}
    struct FromACopy;
    impl<T: From<AccessError>> IsNoAnswer<FromACopy> for T {}
    const _: () = <Early as IsNoAnswer<_>>::YES;
    const _: () = <NotCopied as IsNoAnswer<_>>::YES; // or it would get there in two steps
}
