#![no_std]
#![no_main]

//! When an end of a pair of Unix sockets sends SIGIO to its owner, after `FIOASYNC` and `F_SETOWN`:
//! signal(7), fcntl(2) (#5840, N5b).

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_signals::*;
use shared_tcp::{SHUT_WR, SHUTDOWN};

const SOCKETPAIR: u64 = number(53, 199);
const IOCTL: u64 = number(16, 29);

const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const FIONBIO: u64 = 0x5421;
const FIOASYNC: u64 = 0x5452;
const F_SETOWN: u64 = 8;
const SIGPIPE: u64 = 13;
const SIGIO: u64 = 29;

#[track_caller]
fn pair() -> [u64; 2] {
    let mut fds = [0i32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM, 0, fds.as_mut_ptr() as u64],
    ));
    [fds[0] as u64, fds[1] as u64]
}

#[track_caller]
fn close(fd: u64) {
    must(call(CLOSE, [fd]));
}

fn write_bytes(fd: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [fd, bytes.as_ptr() as u64, bytes.len() as u64])
}

fn read_bytes(fd: u64, buf: &mut [u8]) -> i64 {
    call(READ, [fd, buf.as_mut_ptr() as u64, buf.len() as u64])
}

fn async_sigio() {
    title(b"FIOASYNC and F_SETOWN SIGIO");
    Action::heard(0).set(SIGIO);
    let [a, b] = pair();
    let one: i32 = 1;
    let nonblock = call(IOCTL, [a, FIONBIO, &raw const one as u64]);
    say(b"  FIONBIO ", nonblock);
    let pid = must(call(GETPID, []));
    say(b"  F_SETOWN ", call(FCNTL, [a, F_SETOWN, pid]));
    say(
        b"  FIOASYNC ",
        call(IOCTL, [a, FIOASYNC, &raw const one as u64]),
    );
    say_heard(b"  before anything ");

    let mut buf = [0u8; 8];
    must(write_bytes(b, b"1"));
    say_heard(b"  other writes ");

    must(read_bytes(a, &mut buf));
    say_heard(b"  mine reads ");

    must(write_bytes(a, b"2"));
    say_heard(b"  mine writes ");

    must(read_bytes(b, &mut buf));
    say_heard(b"  other reads ");

    let chunk = [b'f'; 4096];
    let mut filled = 0usize;
    while nonblock == 0 {
        let rc = write_bytes(a, &chunk);
        if rc > 0 {
            filled += rc as usize;
        } else {
            say(b"  fill hit ", rc);
            break;
        }
    }
    say_heard(b"  after fill ");

    let mut drain = [0u8; 4096];
    let mut left = filled;
    while left > 0 {
        let take = left.min(drain.len());
        let rc = read_bytes(b, &mut drain[..take]);
        if rc <= 0 {
            break;
        }
        left -= rc as usize;
    }
    say_heard(b"  other drains full ");

    close(b);
    say_heard(b"  other closes ");
    close(a);

    let [c, d] = pair();
    must(call(IOCTL, [c, FIONBIO, &raw const one as u64]));
    must(call(FCNTL, [c, F_SETOWN, pid]));
    must(call(IOCTL, [c, FIOASYNC, &raw const one as u64]));
    must(call(SHUTDOWN, [d, SHUT_WR]));
    say_heard(b"  other shutdown SHUT_WR ");
    close(d);
    close(c);
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    Action::plain(IGNORE).set(SIGPIPE);
    async_sigio();
}
