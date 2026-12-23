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
use carrick_linux_abi::{ByteCount, Errno, Fd};
use carrick_mem::{Sys, Transfer, UserRange};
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
) -> Result<ByteCount, Early> {
    if wrong!(AddressBeforeDescriptor) {
        from.buffer_of_read_or_write(len)?;
    }
    let to = match fd.fd()? {
        Fd::STDOUT => &process.out[0],
        Fd::STDERR => &process.out[1],
        _ => return Err(Errno::EBADF.into()),
    };
    let all = from.buffer_of_read_or_write(len)?;
    let most = ByteCount::capped(all.len());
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
    Ok(ByteCount::capped(done))
}
/// Returns how much of a piece the stream has taken, and why that isn't all of it.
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
    let mut from = Transfer::new(&cx.space, piece);
    let mut sent = Ok(0);
    while from.left() > 0 && sent.is_ok() {
        sent = to.write(&mut cx.at, &cx.me, &mut from, Until::default());
    }
    (piece.len().saturating_sub(from.left()), sent.map(drop))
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
            #[expect(clippy::todo, reason = "slice 2: a page that comes when it's touched")]
            StreamEnd::NoMemory => todo!("slice 2, F2: the program ends"),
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
