//! write(2), into a pipe or into nothing.
//!
//! It finds a program's mistakes in Linux's order: first the descriptor, then whether the whole buffer is in the
//! user half, then whether anybody reads, and only then the bytes.
use crate::{
    Arg,
    linux::{Early, LinuxProcess},
};
use carrick_arch::PAGE;
use carrick_kernel::{Cx, Stream, StreamEnd};
use carrick_linux_abi::{Errno, Fd, WriteCount};
use carrick_mem::{AccessError, Sys, Transfer, UserRange};
use carrick_sync::{Ended, Until};
use carrick_wire::{HostError, Racy, must, stop, wrong};

/// Linux takes a buffer into an empty pipe in pieces of a page, counted from where the buffer begins, and each
/// piece whole or not at all. So 8 good bytes before a hole are EFAULT, and 5000 are 4096. Seen on Linux 6.12,
/// and `carrick-ladder/tests/linux.rs` asks again. If the pipe isn't empty, the first piece may be a shorter one,
/// but that depends on the reader.
const PIECE: usize = PAGE;

pub(crate) fn write<S: Sys>(
    cx: &mut Cx<'_, S>,
    process: &LinuxProcess<S>,
    fd: Arg,
    from: Arg,
    len: Arg,
) -> Result<WriteCount, Early> {
    if wrong!(AddressBeforeDescriptor) {
        from.buffer(len)?;
    }
    let to = match fd.fd()? {
        Fd::STDOUT => &process.out[0],
        Fd::STDERR => &process.out[1],
        _ => return Err(Errno::EBADF.into()),
    };
    let all = from.buffer(len)?;
    let most = WriteCount::capped(all.len());
    let Some(to) = to else {
        // As into `/dev/null`, which takes everything and looks at nothing.
        return Ok(most);
    };
    let (mut rest, _) = split(all, most.get());
    let mut done = 0usize;
    while !rest.is_empty() {
        let (piece, later) = split(rest, PIECE);
        let (n, sent) = send(cx, to, piece);
        done = done.saturating_add(n);
        rest = later;
        match sent.map_err(Early::from) {
            Ok(()) => {}
            // Whoever asks for the rest hears of it.
            Err(Early::Refused(_)) if done > 0 => break,
            Err(why) => return Err(why),
        }
    }
    Ok(WriteCount::capped(done))
}
/// Returns how much of a piece the stream has taken, and why that isn't all of it.
fn send<S: Sys>(
    cx: &mut Cx<'_, S>,
    to: &Stream<S>,
    piece: UserRange,
) -> (usize, Result<(), StreamEnd>) {
    if let Err(why) = look(cx, piece)
        && !wrong!(HalfAPieceGoes)
    {
        // If nobody reads, that comes first.
        let mut nothing = Transfer::new(&cx.space, split(piece, 0).0);
        let reads = to.write(&mut cx.at, &cx.me, &mut nothing, Until::default());
        return (0, reads.and(Err(why.into())));
    }
    let mut from = Transfer::new(&cx.space, piece);
    let mut sent = Ok(0);
    while from.left() > 0 && sent.is_ok() {
        sent = to.write(&mut cx.at, &cx.me, &mut from, Until::default());
    }
    (piece.len().saturating_sub(from.left()), sent.map(drop))
}
/// Whether the program can read all of a piece. It lies on two pages at most, the first byte's and the last one's.
fn look<S: Sys>(cx: &mut Cx<'_, S>, piece: UserRange) -> Result<(), AccessError> {
    for n in [0, piece.len().saturating_sub(1)] {
        let (byte, _) = split(split(piece, n).1, 1);
        Transfer::new(&cx.space, byte).get(&mut cx.at, &cx.me, &Racy::of(&mut [0]))?;
    }
    Ok(())
}
/// The first `n` bytes, or as many as there are, and the rest.
fn split(all: UserRange, n: usize) -> (UserRange, UserRange) {
    let parts = all.split_at(n.min(all.len()));
    must(parts, "a range is as long as it says")
}
impl From<StreamEnd> for Early {
    fn from(why: StreamEnd) -> Self {
        match why {
            StreamEnd::Ended(Ended::Killed(_)) => Early::Dying,
            StreamEnd::Ended(Ended::Attention(_) | Ended::TimedOut) => {
                stop("a write ends early only with its thread")
            }
            StreamEnd::Fault => Errno::EFAULT.into(),
            // Linux sends SIGPIPE too. Slice 5 brings signals.
            StreamEnd::Host(HostError::Closed) => Errno::EPIPE.into(),
            StreamEnd::Host(
                HostError::Denied
                | HostError::Unsupported
                | HostError::Unanswered
                | HostError::Failed,
            ) => Errno::EIO.into(),
        }
    }
}
