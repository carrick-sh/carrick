#![no_std]
#![no_main]

//! A timer that comes again and again: setitimer(2). It rings, and then something else than a handler becomes of its SIGALRM. Does it come again?
//!
//! - The signal waits, and `sigaction` throws it away.
//! - The signal was ignored, and then somebody else sends one that is heard: to one thread, and to the process.
//! - The process stands still as it comes.
//!
//! The timer comes every millisecond, and each answer has a hundred of them. Nobody asks how often it has come, only whether it has.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETITIMER: u64 = number(36, 102);
const SETITIMER: u64 = number(38, 103);
const REAL: u64 = 0;
const SIGALRM: u64 = 14;
const SA_RESTART: u64 = 0x1000_0000;
const P_PID: u64 = 1;
const WSTOPPED: u64 = 2;

/// `struct itimerval`: seconds and microseconds, first until the next one that follows, and then until this one.
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Timer {
    every: [i64; 2],
    left: [i64; 2],
}
impl Timer {
    const NONE: Timer = Timer {
        every: [0, 0],
        left: [0, 0],
    };
    const EVERY_MILLISECOND: Timer = Timer {
        every: [0, 1000],
        left: [0, 1000],
    };
    /// It has rung, and stands still. As long as it runs, something is left.
    const HAS_RUNG: Timer = Timer {
        every: [0, 1000],
        left: [0, 0],
    };
    #[track_caller]
    fn set(self) {
        must(call(SETITIMER, [REAL, &raw const self as u64, 0]));
    }
    #[track_caller]
    fn now() -> Timer {
        let mut timer = Timer::NONE;
        must(call(GETITIMER, [REAL, &raw mut timer as u64]));
        timer
    }
}
/// A tenth of a second, also if signals come meanwhile.
fn a_hundred_times() {
    let late = time_by(MONOTONIC) + 100_000_000;
    until(|| time_by(MONOTONIC) > late)
}
/// Whether the handler runs within a hundred times from now, and what the timer says then.
///
/// A timer that runs may ring just as it's asked, and then nothing is left either. It can't do that a hundred times in a row, because its handler runs
/// after each call.
fn say_whether_it_comes(handled: Counts) {
    let before = handled.so_far();
    a_hundred_times();
    say(
        b"  the handler runs within a hundred times ",
        (handled.so_far() > before).into(),
    );
    say(
        b"    the timer stands still ",
        (0..100).all(|_| Timer::now() == Timer::HAS_RUNG).into(),
    );
}

fn main(_: Start) {
    let handled = Counts::new();
    // Under `refuses calls` each call waits for whoever listens there, and the handler would end it.
    let handler = handled.action(SA_RESTART);
    let ignored = Action::plain(IGNORE);

    title(b"SIGALRM waits, and then it's ignored, so it's gone");
    handler.set(SIGALRM);
    block_only(only(SIGALRM));
    Timer::EVERY_MILLISECOND.set();
    until(|| waiting() == only(SIGALRM));
    ignored.set(SIGALRM);
    say_set(b"  waiting are ", waiting());
    title(b"  from now on it has a handler, and nothing is blocked");
    handler.set(SIGALRM);
    block_only(NONE_AT_ALL);
    say_whether_it_comes(handled);
    title(b"  the timer is set once more");
    Timer::EVERY_MILLISECOND.set();
    say_whether_it_comes(handled);
    Timer::NONE.set();

    title(b"SIGALRM is ignored as it comes, and has a handler after that");
    ignored.set(SIGALRM);
    Timer::EVERY_MILLISECOND.set();
    until(|| Timer::now() == Timer::HAS_RUNG);
    // Nothing is left a moment before the signal comes, if another CPU sends it. A handler that is there by then would hear it. So it stays ignored
    // for long after that.
    a_hundred_times();
    handler.set(SIGALRM);
    say_whether_it_comes(handled);
    title(b"  now one comes for this thread alone");
    let before = handled.so_far();
    must(call(TKILL, [must(call(GETTID, [])) as u64, SIGALRM]));
    until(|| handled.so_far() > before);
    say_whether_it_comes(handled);
    title(b"  now one comes for the process");
    let before = handled.so_far();
    send(SIGALRM);
    until(|| handled.so_far() > before);
    say_whether_it_comes(handled);
    Timer::NONE.set();

    // Whenever it's stopped, the timer comes many times while it stands.
    title(b"a process stands still for a hundred times");
    let before = handled.so_far();
    let child = fork();
    if child == 0 {
        Timer::EVERY_MILLISECOND.set();
        loop {
            a_hundred_times()
        }
    }
    until(|| handled.so_far() > before);
    must(call(KILL, [child, SIGSTOP]));
    must(call(WAITID, [P_PID, child, 0, WSTOPPED]));
    let stood = handled.so_far();
    a_hundred_times();
    say(
        b"  so many handlers run meanwhile ",
        (handled.so_far() - stood) as i64,
    );
    must(call(KILL, [child, SIGCONT]));
    // One may have been on its way as it stood, and this is more than that.
    handled.wait_for_more(3);
    say(b"  it goes on, and the timer comes again and again ", 1);
    must(call(KILL, [child, SIGKILL]));
    say(b"  it ends with ", end_of(child).into())
}
