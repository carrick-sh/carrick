#![no_std]
#![no_main]

//! An alarm that comes again and again, and whoever reads its SIGALRM from a signalfd: signalfd(2), setitimer(2). Such a timer stands still once it has
//! rung. Does a `read` set it going, as a handler does and `rt_sigtimedwait`?
//!
//! - The signal has a handler and is held back, and then it's ignored and held back.
//! - `poll` only sees that the signal is there.
//! - Somebody else has sent the SIGALRM that is read: to this thread, and to the process.
//!
//! The next alarm would come after an hour. So whether something of that is left says whether the timer goes on.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETITIMER: u64 = number(36, 102);
const SETITIMER: u64 = number(38, 103);
const REAL: u64 = 0;
const SIGNALFD4: u64 = number(289, 74);
const PPOLL: u64 = number(271, 73);
const POLLIN: u32 = 1;
const SIGALRM: u64 = 14;
/// `struct signalfd_siginfo`.
const RECORD: usize = 128;

/// `struct itimerval`: seconds and microseconds, first until the next one that follows, and then until this one.
#[repr(C)]
struct Timer {
    every: [i64; 2],
    left: [i64; 2],
}
impl Timer {
    fn set(every: [i64; 2], left: [i64; 2]) {
        let new = Timer { every, left };
        must(call(SETITIMER, [REAL, &raw const new as u64, 0]));
    }
    fn soon_and_in_an_hour() {
        Timer::set([3600, 0], [0, 1000])
    }
    fn is_left() -> bool {
        let mut timer = Timer {
            every: [0, 0],
            left: [0, 0],
        };
        must(call(GETITIMER, [REAL, &raw mut timer as u64]));
        timer.left != [0, 0]
    }
}
fn say_whether_it_goes_on() {
    say(b"    the timer goes on ", Timer::is_left().into())
}
/// Which signal it reads. It sleeps until one is there.
fn reads(one: u64) -> i64 {
    let mut record = [0u32; RECORD / 4];
    let answer = call(READ, [one, record.as_mut_ptr() as u64, RECORD as u64]);
    if answer != RECORD as i64 {
        stop(b"a read gives another length: ", answer)
    }
    record[0].into()
}
fn main(_: Start) {
    block_only(only(SIGALRM));
    let set = only(SIGALRM);
    let new = -1i64 as u64;
    let one = must(call(SIGNALFD4, [new, &raw const set as u64, SET_LEN, 0]));
    for (words, action) in [
        (&b"SIGALRM has a handler"[..], Action::heard(0)),
        (b"SIGALRM is ignored", Action::plain(IGNORE)),
    ] {
        title(words);
        action.set(SIGALRM);
        Timer::soon_and_in_an_hour();
        say(b"  it reads ", reads(one));
        say_whether_it_goes_on();
        title(b"  three in a row, a millisecond apart");
        Timer::set([0, 1000], [0, 1000]);
        for _ in 0..3 {
            say(b"    it reads ", reads(one))
        }
        // One more may have come before it's off. `sigaction` throws it away.
        Timer::set([0, 0], [0, 0]);
        Action::plain(IGNORE).set(SIGALRM);
        action.set(SIGALRM);
    }
    title(b"poll sees that it's there");
    Timer::soon_and_in_an_hour();
    let mut watched = [one as u32, POLLIN];
    say(
        b"  so many are ready ",
        call(PPOLL, [watched.as_mut_ptr() as u64, 1, 0, 0, 0]),
    );
    say_whether_it_goes_on();
    title(b"  now somebody reads it");
    say(b"    it reads ", reads(one));
    say_whether_it_goes_on();

    title(b"SIGALRM is ignored as it comes, and nobody holds it back");
    block_only(NONE_AT_ALL);
    Timer::soon_and_in_an_hour();
    until(|| !Timer::is_left());
    // Nothing is left a moment before the signal comes, if another CPU sends it.
    let late = time_by(MONOTONIC) + 100_000_000;
    until(|| time_by(MONOTONIC) > late);
    say_whether_it_goes_on();
    block_only(only(SIGALRM));
    title(b"  one comes for this thread alone, and somebody reads it");
    must(call(TKILL, [must(call(GETTID, [])), SIGALRM]));
    say(b"    it reads ", reads(one));
    say_whether_it_goes_on();
    title(b"  one comes for the process, and somebody reads it");
    send(SIGALRM);
    say(b"    it reads ", reads(one));
    say_whether_it_goes_on()
}
