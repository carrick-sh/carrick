#![no_std]
#![no_main]

//! What Linux says about an end of a pair of Unix sockets that is itself on its way through a pair (`SCM_RIGHTS`, unix(7)). With two of them somebody can
//! make a ring, in which each end keeps the other one open. Linux lets all of this in, and clears a ring away once no program has its ends. carrick lets
//! none of it in: `docs/design/NETWORK.md`, section 13 (#5840, N5b).

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_tcp::{IN, PPOLL};

const SOCKETPAIR: u64 = number(53, 199);
const SENDMSG: u64 = number(46, 211);
const RECVMSG: u64 = number(47, 212);
const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;

#[repr(C)]
struct Polled(i32, i16, i16);
/// A control message with two descriptors: cmsg(3).
#[repr(C)]
struct Rights {
    len: usize,
    level: i32,
    kind: i32,
    fds: [i32; 2],
}
const FOR_ONE: usize = 20;

#[track_caller]
fn pair() -> [u64; 2] {
    let mut f = [0u32; 2];
    let to = f.as_mut_ptr() as u64;
    must(call(SOCKETPAIR, [AF_UNIX, SOCK_STREAM, 0, to]));
    f.map(u64::from)
}
#[track_caller]
fn pipe() -> [u64; 2] {
    let mut f = [0u32; 2];
    must(call(PIPE2, [f.as_mut_ptr() as u64]));
    f.map(u64::from)
}
#[track_caller]
fn close_all(fds: &[u64]) {
    for &fd in fds {
        must(call(CLOSE, [fd]));
    }
}
/// One byte and these two.
fn sends(through: u64, fds: [u64; 2]) -> i64 {
    let mut rights = Rights {
        len: size_of::<Rights>(),
        level: SOL_SOCKET,
        kind: SCM_RIGHTS,
        fds: fds.map(|fd| fd as i32),
    };
    let data = [b"a".as_ptr() as u64, 1];
    let room = size_of::<Rights>() as u64;
    let control = &raw mut rights as u64;
    let message = [0, 0, data.as_ptr() as u64, 1, control, room, 0u64];
    call(SENDMSG, [through, message.as_ptr() as u64, 0])
}
/// The one descriptor that there is room for. The other one of the message closes.
#[track_caller]
fn takes(from: u64) -> u64 {
    let mut rights = Rights {
        len: 0,
        level: 0,
        kind: 0,
        fds: [-1; 2],
    };
    let mut byte = [0u8; 1];
    let data = [byte.as_mut_ptr() as u64, 1];
    let control = &raw mut rights as u64;
    let mut message = [0, 0, data.as_ptr() as u64, 1, control, FOR_ONE as u64, 0u64];
    must(call(RECVMSG, [from, message.as_mut_ptr() as u64, 0]));
    say(b"  one came ", (rights.len == FOR_ONE).into());
    rights.fds[0] as u64
}
/// Waits until the last writer of this pipe has gone.
#[track_caller]
fn hears_the_end(pipe: u64) {
    let mut polled = Polled(pipe as i32, IN, 0);
    must(call(PPOLL, [&raw mut polled as u64, 1, 0, 0]));
    say(b"  the pipe says ", polled.2.into());
    close_all(&[pipe])
}

/// What comes to the first end of a pair was sent through the second one.
fn rings() {
    title(b"an end goes through its own pair, and both close:");
    let [here, there] = pair();
    let [reads, writes] = pipe();
    say(b"  sendmsg ", sends(there, [here, writes]));
    close_all(&[writes, here, there]);
    hears_the_end(reads);

    title(b"two ends go through the pairs of each other, and all close:");
    let ([a, to_a], [b, to_b]) = (pair(), pair());
    let ([reads, writes], [reads_too, writes_too]) = (pipe(), pipe());
    say(b"  sendmsg ", sends(to_a, [b, writes]));
    say(b"  sendmsg ", sends(to_b, [a, writes_too]));
    close_all(&[writes, writes_too, a, to_a, b, to_b]);
    hears_the_end(reads);
    hears_the_end(reads_too)
}
/// Two messages go out. If both are let in, the first thing to come is an end, and the second one comes out of that.
fn no_rings() {
    title(b"an end with another one on its way to it is sent:");
    let ([a, to_a], [b, to_b], [c, to_c]) = (pair(), pair(), pair());
    let first = sends(to_a, [b, b]);
    say(b"  sendmsg ", first);
    let second = sends(to_c, [a, a]);
    say(b"  sendmsg ", second);
    close_all(&[a, b]);
    takes_both(c, first == 1 && second == 1);
    close_all(&[to_a, to_b, c, to_c]);

    title(b"an end goes to one that is on its way:");
    let ([a, to_a], [b, to_b], [c, to_c]) = (pair(), pair(), pair());
    let first = sends(to_c, [a, a]);
    say(b"  sendmsg ", first);
    let second = sends(to_a, [b, b]);
    say(b"  sendmsg ", second);
    close_all(&[a, b]);
    takes_both(c, first == 1 && second == 1);
    close_all(&[to_a, to_b, c, to_c])
}
fn takes_both(from: u64, are_let_in: bool) {
    if are_let_in {
        let first = takes(from);
        let second = takes(first);
        close_all(&[first, second])
    }
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    rings();
    no_rings()
}
