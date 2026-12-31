#![no_std]
#![no_main]

//! Descriptors that have no places as a file has them, and calls that are made for files: lseek(2), `pread64`, `readv` and `writev`,
//! ioctl(2) with `FIONREAD`, and posix_fadvise(2). The pages of timerfd_create(2), pidfd_open(2) and epoll(7) don't say what comes then.
//! An eventfd and a signalfd are asked beside them.
//!
//! None of them has anything to read here but the timer that has expired. Nobody waits, and no signal is sent.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
const EVENTFD2: u64 = number(290, 19);
const SIGNALFD4: u64 = number(289, 74);
const PIDFD_OPEN: u64 = 434;
const LSEEK: u64 = number(8, 62);
const PREAD64: u64 = number(17, 67);
const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const IOCTL: u64 = number(16, 29);
const FADVISE64: u64 = number(221, 223);
const FIONREAD: u64 = 0x541b;
/// More pieces than a list may have.
const TOO_MANY: u64 = 1025;

/// A timer that doesn't wait. It never expires, or has expired once.
fn timer(expired: bool) -> u64 {
    let one = must(call(TIMERFD_CREATE, [MONOTONIC, O_NONBLOCK]));
    if expired {
        let soon = [0i64, 0, 0, 1];
        must(call(TIMERFD_SETTIME, [one, 0, soon.as_ptr() as u64]));
        until(|| poll(one) != 0);
    }
    one
}
fn seeks(one: u64) {
    title(b"  lseek");
    for (words, by, whence) in [
        (&b"    to its begin "[..], 0, 0),
        (b"    to 5 ", 5, 0),
        (b"    to -1 ", u64::MAX, 0),
        (b"    from where it is, by 5 ", 5, 1),
        (b"    from its end ", 0, 2),
        (b"    to its next bytes ", 0, 3),
        (b"    in a way that there isn't ", 0, 77),
    ] {
        say(words, call(LSEEK, [one, by, whence]));
    }
}
fn preads(one: u64) {
    title(b"  pread64");
    let mut some = [0u64; 2];
    let place = some.as_mut_ptr() as u64;
    for (words, to, len, from) in [
        (&b"    8 bytes at 0 "[..], place, 8, 0),
        (b"    at 5 ", place, 8, 5),
        (b"    at -1 ", place, 8, u64::MAX),
        (b"    no bytes ", place, 0, 0),
        (b"    7 bytes ", place, 7, 0),
        (b"    to nowhere ", NOWHERE, 8, 0),
        (b"    to the kernel ", KERNELS, 8, 0),
    ] {
        say(words, call(PREAD64, [one, to, len, from]));
    }
}
fn advice(one: u64) {
    title(b"  fadvise64");
    for (words, len, advice) in [
        (&b"    the usual "[..], 0, 0),
        (b"    a length below 0 ", u64::MAX, 0),
        (b"    an advice that there isn't ", 0, 77),
    ] {
        say(words, call(FADVISE64, [one, 0, len, advice]));
    }
}
fn ready(one: u64) {
    title(b"  FIONREAD");
    let mut count = -7i32;
    say(b"    ", call(IOCTL, [one, FIONREAD, &raw mut count as u64]));
    say(b"    it gives ", count.into());
    say(b"    to nowhere ", call(IOCTL, [one, FIONREAD, NOWHERE]));
}
/// Lists that are wrong, or have nothing in them.
fn lists(one: u64) {
    let mut some = [0u64; 2];
    let nothing = [some.as_mut_ptr() as u64, 0];
    let below = [some.as_mut_ptr() as u64, u64::MAX];
    let nowhere = [NOWHERE, 8];
    for (words, number) in [(&b"  readv"[..], READV), (b"  writev", WRITEV)] {
        title(words);
        for (words, list, count) in [
            (&b"    no pieces "[..], nothing.as_ptr() as u64, 0),
            (b"    one without bytes ", nothing.as_ptr() as u64, 1),
            (b"    one with a length below 0 ", below.as_ptr() as u64, 1),
            (b"    one that is nowhere ", nowhere.as_ptr() as u64, 1),
            (b"    a list that is nowhere ", NOWHERE, 1),
            (
                b"    a list of too many ",
                nothing.as_ptr() as u64,
                TOO_MANY,
            ),
        ] {
            say(words, call(number, [one, list, count]));
        }
    }
}
/// The timer's count, in two pieces.
fn in_pieces(words: &[u8], lens: [u64; 2]) {
    let one = timer(true);
    let mut some = [0u64, 0];
    let first = some.as_mut_ptr() as u64;
    let list = [first, lens[0], first + lens[0], lens[1]];
    say(words, call(READV, [one, list.as_ptr() as u64, 2]));
    say(b"    it gives ", some[0] as i64);
    say(b"    and behind that ", some[1] as i64);
    say(b"    poll says that there is more ", poll(one));
}

fn main(_: Start) {
    let itself = must(call(GETPID, []));
    let nobody = [0u64];
    for (words, one) in [
        (&b"a timer that isn't set"[..], timer(false)),
        (b"a timer that has expired", timer(true)),
        (
            b"a process, by pidfd_open",
            must(call(PIDFD_OPEN, [itself, O_NONBLOCK])),
        ),
        (b"an epoll set", must(call(EPOLL_CREATE1, [0]))),
        (b"an eventfd", must(call(EVENTFD2, [0, O_NONBLOCK]))),
        (
            b"a signalfd",
            must(call(
                SIGNALFD4,
                [-1i64 as u64, nobody.as_ptr() as u64, 8, O_NONBLOCK],
            )),
        ),
    ] {
        title(words);
        seeks(one);
        preads(one);
        advice(one);
        ready(one);
        lists(one);
    }
    title(b"a timer's count, with readv");
    in_pieces(b"  3 bytes and 5 ", [3, 5]);
    in_pieces(b"  8 and 8 ", [8, 8]);
    in_pieces(b"  0 and 8 ", [0, 8]);
    in_pieces(b"  3 and 4 ", [3, 4]);
}
