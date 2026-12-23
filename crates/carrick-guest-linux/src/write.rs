//! write(2), into a pipe or into nothing.
//!
//! It finds a program's mistakes in Linux's order: first the descriptor, then whether the whole buffer is in the
//! user half, then whether anybody reads, and only then the bytes.
use crate::{
    ReadOrWriteBuffer, arguments,
    linux::{Early, LinuxThread},
};
use carrick_arch::PAGE;
use carrick_kernel::{Cx, Kill, Stream, StreamEnd};
use carrick_linux_abi::{ByteCount, Errno, Fd};
use carrick_mem::{AccessError, Sys, Transfer, UserRange};
use carrick_sync::{Ended, Until};
use carrick_wire::{HostError, Racy, must, stop, wrong};

/// Linux takes a buffer into an empty pipe in pieces of a page, counted from where the buffer begins, and each
/// piece whole or not at all. So 8 good bytes before a hole are EFAULT, and 5000 are 4096. Seen on Linux 6.12,
/// and `carrick-ladder/tests/linux.rs` asks again. If the pipe isn't empty, the first piece may be a shorter one,
/// but that depends on the reader.
const PIECE: usize = PAGE;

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
    let [out, err] = &me.process.out;
    let place = |fd| match fd {
        Fd::STDOUT => Ok(out),
        Fd::STDERR => Ok(err),
        _ => Err(Errno::EBADF),
    };
    let (to, all) = if wrong!(AddressBeforeDescriptor) {
        let all = args.data.read()?;
        (place(args.fd.read()?)?, all)
    } else {
        (place(args.fd.read()?)?, args.data.read()?)
    };
    let most = ByteCount::capped(all.len());
    match to {
        Some(to) => send_all(cx, to, split(all, most.get()).0),
        // As into `/dev/null`, which takes everything and looks at nothing.
        None => Ok(most),
    }
}
fn send_all<S: Sys>(
    cx: &mut Cx<'_, S>,
    to: &Stream<S>,
    mut rest: UserRange,
) -> Result<ByteCount, Early> {
    let mut done = 0usize;
    while !rest.is_empty() {
        let (piece, later) = split(rest, PIECE);
        let (n, sent) = send(cx, to, piece);
        done = done.saturating_add(n);
        rest = later;
        match sent.map_err(|why| early(cx, why)) {
            Ok(()) => {}
            // Whoever asks for the rest hears of it.
            Err(Early::Refused(_)) if done > 0 => break,
            Err(why) => return Err(why),
        }
    }
    Ok(ByteCount::capped(done))
}
/// Returns how much of a piece the stream has taken, and why that isn't all of it.
///
/// Bare: a count of bytes.
fn send<S: Sys>(
    cx: &mut Cx<'_, S>,
    to: &Stream<S>,
    piece: UserRange,
) -> (usize, Result<(), StreamEnd>) {
    // It lies on two pages at most, and without the first nothing goes at all. So the last byte says it.
    let (_, last) = split(piece, piece.len().saturating_sub(1));
    let last = Transfer::new(&cx.space, last).get(&mut cx.at, &cx.me, &Racy::of(&mut [0]));
    if let Err(why) = last
        && !wrong!(HalfAPieceGoes)
    {
        // If nobody reads, that comes first.
        let mut nothing = Transfer::new(&cx.space, split(piece, 0).0);
        let reads = to.write(&mut cx.at, &cx.me, &mut nothing, Until::default());
        return (0, reads.and(Err(why.into())));
    }
    if wrong!(APieceIsFetchedTwice) {
        let (some, _) = split(piece, 64);
        let mut buffer = [0; 64];
        let buffer = Racy::of(&mut buffer);
        let buffer = must(buffer.part(0, some.len()), "at most as long as the buffer");
        let copied = Transfer::new(&cx.space, some).get(&mut cx.at, &cx.me, &buffer);
        if let Err(why) = copied {
            return (0, Err(why.into()));
        }
    }
    let mut from = Transfer::new(&cx.space, piece);
    let mut sent = Ok(0);
    while from.left() > 0 && sent.is_ok() {
        sent = to.write(&mut cx.at, &cx.me, &mut from, Until::default());
    }
    (piece.len().saturating_sub(from.left()), sent.map(drop))
}
/// The first `n` bytes, or as many as there are, and the rest.
///
/// Bare: a count of bytes.
fn split(all: UserRange, n: usize) -> (UserRange, UserRange) {
    let parts = all.split_at(n.min(all.len()));
    must(parts, "a range is as long as it says")
}
/// For a record that the program's memory should have, or take. If there is no memory for the page, its
/// [`Place`](crate::Place) has ended the process already.
impl From<AccessError> for Early {
    fn from(why: AccessError) -> Self {
        match why {
            AccessError::Fault { .. } => Errno::EFAULT.into(),
            AccessError::Killed(_) | AccessError::NoMemory => Early::Dying,
        }
    }
}
fn early<S: Sys>(cx: &mut Cx<'_, S>, why: StreamEnd) -> Early {
    match why {
        StreamEnd::Ended(Ended::Killed(_)) => Early::Dying,
        StreamEnd::Ended(Ended::Attention(_) | Ended::TimedOut) => {
            stop("a write ends early only with its thread")
        }
        StreamEnd::Fault => Errno::EFAULT.into(),
        // A page of the program itself has no memory, so it ends.
        StreamEnd::NoMemory => {
            cx.process().end(&mut cx.at, Kill::OutOfMemory);
            Early::Dying
        }
        // Linux sends SIGPIPE too. Slice 5 brings signals.
        StreamEnd::Host(HostError::Closed) => Errno::EPIPE.into(),
        StreamEnd::Host(
            HostError::Denied | HostError::Unsupported | HostError::Unanswered | HostError::Failed,
        ) => Errno::EIO.into(),
    }
}
