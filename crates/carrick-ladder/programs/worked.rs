#![no_std]
#![no_main]

//! How long a process and its threads have worked: clock_gettime(2), CLOCK_PROCESS_CPUTIME_ID and CLOCK_THREAD_CPUTIME_ID. The page says that
//! the first one is for all threads of the process. It leaves open whether that is so for one that has gone, and what an execve(2) does to
//! either. `clocks cpu-time` asks about the clocks of other processes, and what a child begins with.
//!
//! No time is printed, only what has to be true of it. A machine that takes the CPU away may count that as work, so nothing here may take at
//! most so long, but for one of ten tries.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const CLOCK_GETTIME: u64 = number(228, 113);
const CLOCK_GETRES: u64 = number(229, 114);
const NANOSLEEP: u64 = number(35, 101);
const EXECVE: u64 = number(59, 221);
/// clock_gettime(2) has the names.
const MONOTONIC: u64 = 1;
const OF_THE_PROCESS: u64 = 2;
const OF_THE_THREAD: u64 = 3;
const SECOND: u64 = 1_000_000_000;
const MILLISECOND: u64 = 1_000_000;

/// In nanoseconds.
#[track_caller]
fn asks(which: u64, clock: u64) -> u64 {
    let mut time = [u64::MAX; 2];
    must(call(which, [clock, &raw mut time as u64]));
    time[0] * SECOND + time[1]
}
#[track_caller]
fn now(clock: u64) -> u64 {
    asks(CLOCK_GETTIME, clock)
}
/// Works until this clock has gone on by so much. If it stands still, this gives up, because a program always ends.
fn work(clock: u64, nanoseconds: u64) {
    // We take it that no look is quicker than this.
    const A_LOOK: u64 = 20;
    let start = now(clock);
    for _ in 0..nanoseconds / A_LOOK {
        if now(clock) - start >= nanoseconds {
            break;
        }
    }
}
/// Whoever does this once in ten times without much work doesn't work meanwhile. Something else may take the CPU's time sometimes.
fn is_no_work(clock: u64, does: impl Fn(), less_than: u64) -> i64 {
    let less = || {
        let start = now(clock);
        does();
        now(clock) - start < less_than
    };
    (0..10).any(|_| less()).into()
}

/// What each of them has worked, by its own clock, as the last thing that it does. And what that clock showed at its first look.
static WORKED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static BEGAN: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Their numbers, and later a 0.
static NUMBERS: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
/// Sleeps until the kernel has put a 0 there.
#[track_caller]
fn gone(number: &AtomicU32) {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    loop {
        let now = number.load(Ordering::Acquire);
        if now == 0 {
            return;
        }
        let answer = call(FUTEX, [&raw const *number as u64, WAIT, now.into()]);
        if answer != 0 && answer != EAGAIN {
            stop(b"  it can't sleep there: ", answer)
        }
    }
}
extern "C" fn works(which: u64) {
    let which = which as usize;
    BEGAN[which].store(now(OF_THE_THREAD), Ordering::SeqCst);
    work(OF_THE_THREAD, 20 * MILLISECOND);
    WORKED[which].store(now(OF_THE_THREAD), Ordering::SeqCst);
    leave(0)
}
fn thread(which: usize) {
    let number = &raw const NUMBERS[which] as u64;
    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    must(clone_does(flags, [number, number, 0], works, which as u64));
}
fn both_clocks() {
    title(b"how fine a clock with CPU time is, in nanoseconds");
    say(
        b"  the process's ",
        asks(CLOCK_GETRES, OF_THE_PROCESS) as i64,
    );
    say(b"  the thread's ", asks(CLOCK_GETRES, OF_THE_THREAD) as i64);
    title(b"a process with one thread");
    let behind = (0..1000)
        .filter(|_| {
            let thread = now(OF_THE_THREAD);
            now(OF_THE_PROCESS) < thread
        })
        .count();
    say(b"  its clock was behind the thread's ", behind as i64);
    let [process, thread] = [OF_THE_PROCESS, OF_THE_THREAD].map(now);
    work(OF_THE_THREAD, 20 * MILLISECOND);
    let [process, thread] = [now(OF_THE_PROCESS) - process, now(OF_THE_THREAD) - thread];
    say(
        b"  20 ms of work are in both ",
        (process >= 20 * MILLISECOND && thread >= 20 * MILLISECOND).into(),
    );
}
fn sleeps() {
    title(b"it sleeps for 50 ms, and has worked for less than 25");
    let sleep = || {
        let time = [0, 50 * MILLISECOND];
        must(call(NANOSLEEP, [&raw const time as u64, 0]));
    };
    for (words, clock) in [
        (&b"  the process "[..], OF_THE_PROCESS),
        (b"  the thread ", OF_THE_THREAD),
    ] {
        say(words, is_no_work(clock, sleep, 25 * MILLISECOND))
    }
}
fn several() {
    title(b"three more threads work for 20 ms each, and are gone");
    let before = now(OF_THE_PROCESS);
    let start = now(MONOTONIC);
    (0..3).for_each(thread);
    NUMBERS[..3].iter().for_each(gone);
    let all = now(OF_THE_PROCESS) - before;
    let gone_by = now(MONOTONIC) - start;
    let load = |of: &[AtomicU64; 4], n: usize| of[n].load(Ordering::SeqCst);
    let theirs: u64 = (0..3).map(|n| load(&WORKED, n)).sum();
    say(
        b"  each has worked for 20 ms, by its own clock ",
        (0..3).all(|n| load(&WORKED, n) >= 20 * MILLISECOND).into(),
    );
    // Whoever corrects the machine's clock may make the monotonic one a tenth slower: adjtimex(2). The eighth has room for that.
    let most = gone_by + gone_by / 8 + MILLISECOND;
    say(
        b"  each clock began with its thread ",
        (0..3).all(|n| load(&BEGAN, n) <= most).into(),
    );
    say(
        b"  the process has worked for all three together ",
        (all >= theirs).into(),
    );
    let another = || {
        thread(3);
        gone(&NUMBERS[3])
    };
    say(
        b"  whoever waits for one works for less than 10 ms ",
        is_no_work(OF_THE_THREAD, another, 10 * MILLISECOND),
    );
}
const BECAME: &CStr = c"became";
/// The same process goes on as another program, and its first thread too.
fn becomes(path: &CStr) -> ! {
    title(b"it has worked for 20 ms, and becomes another program");
    work(OF_THE_THREAD, 20 * MILLISECOND);
    let args = [path.as_ptr() as u64, BECAME.as_ptr() as u64, 0];
    let answer = call(EXECVE, [path.as_ptr() as u64, args.as_ptr() as u64, 0]);
    stop(b"  it can't: ", answer)
}
fn became() {
    for (words, clock) in [
        (
            &b"  the process still has worked for so long "[..],
            OF_THE_PROCESS,
        ),
        (b"  the thread too ", OF_THE_THREAD),
    ] {
        say(words, (now(clock) >= 20 * MILLISECOND).into())
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            both_clocks();
            sleeps();
            several()
        }
        b"becomes" => becomes(start.path),
        b"became" => became(),
        _ => no_such_part(),
    }
}
