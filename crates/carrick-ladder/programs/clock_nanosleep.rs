#![no_std]
#![no_main]

//! clock_nanosleep(2): a sleep that a clock ends. Real Linux says what the page leaves open: which mistake wins, and what it makes of
//! other flags than TIMER_ABSTIME.
//!
//! - `clock_nanosleep` asks about sleeps that nobody disturbs.
//! - `clock_nanosleep threads` asks about the clocks of processes and threads, which only go on while somebody works.
//! - `clock_nanosleep signals` asks what a handler makes of a sleep, and what the time that is left is.
//!
//! How long a sleep has been is only asked against the least: nobody knows how much longer it takes. The clocks that wake a machine
//! up are for those who may do that, so nobody asks for them.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod signals;
use shared::*;
use signals::*;

const CLOCK_NANOSLEEP: u64 = if cfg!(target_arch = "x86_64") {
    230
} else {
    115
};
const CLOCK_GETTIME: u64 = if cfg!(target_arch = "x86_64") {
    228
} else {
    113
};
const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
const PROCESS: u64 = 2;
const THREAD: u64 = 3;
const BOOTTIME: u64 = 7;
const TAI: u64 = 11;
const ABSOLUTE: u64 = 1;
/// The clock of a process, as clock_getcpuclockid(3) gives it. The pages don't say what is in the number. Real Linux with glibc does.
const fn of_process(process: u64) -> u64 {
    !process << 3 | 2
}
/// The clock of a thread, as pthread_getcpuclockid(3) gives it.
const fn of_thread(thread: u64) -> u64 {
    !thread << 3 | 6
}
const EACH: [(&[u8], u64); 4] = [
    (b"  CLOCK_REALTIME ", REALTIME),
    (b"  CLOCK_MONOTONIC ", MONOTONIC),
    (b"  CLOCK_BOOTTIME ", BOOTTIME),
    (b"  CLOCK_TAI ", TAI),
];

/// `struct timespec`: seconds, and nanoseconds.
type Time = [i64; 2];
const UNKNOWN: Time = [-7, -7];
const SECOND: i64 = 1_000_000_000;
const MILLISECOND: i64 = 1_000_000;

fn sleep(clock: u64, flags: u64, time: &Time, left: u64) -> i64 {
    call(
        CLOCK_NANOSLEEP,
        [clock, flags, &raw const *time as u64, left],
    )
}
/// In nanoseconds.
#[track_caller]
fn now(clock: u64) -> i64 {
    let mut now = UNKNOWN;
    must(call(CLOCK_GETTIME, [clock, &raw mut now as u64]));
    now[0] * SECOND + now[1]
}
fn time(nanoseconds: i64) -> Time {
    [nanoseconds / SECOND, nanoseconds % SECOND]
}

fn each_clock() {
    title(b"2 milliseconds");
    for (words, clock) in EACH {
        let begin = now(clock);
        let mut left = UNKNOWN;
        say(
            words,
            sleep(clock, 0, &time(2 * MILLISECOND), &raw mut left as u64),
        );
        say(
            b"    so much has passed ",
            (now(clock) - begin >= 2 * MILLISECOND).into(),
        );
        say(b"    it says what is left ", (left != UNKNOWN).into());
    }
    title(b"TIMER_ABSTIME, in 2 milliseconds");
    for (words, clock) in EACH {
        let end = now(clock) + 2 * MILLISECOND;
        let mut left = UNKNOWN;
        say(
            words,
            sleep(clock, ABSOLUTE, &time(end), &raw mut left as u64),
        );
        say(b"    it's so late ", (now(clock) >= end).into());
        say(b"    it says what is left ", (left != UNKNOWN).into());
    }
    title(b"TIMER_ABSTIME, and it's over");
    for (words, clock) in EACH {
        say(words, sleep(clock, ABSOLUTE, &time(now(clock) - 1), 0));
        say(
            b"    the beginning of this clock ",
            sleep(clock, ABSOLUTE, &[0, 0], 0),
        );
    }
    say(
        b"  the clock of this process ",
        sleep(PROCESS, ABSOLUTE, &[0, 0], 0),
    );
    title(b"no time at all");
    for (words, clock) in EACH {
        say(words, sleep(clock, 0, &[0, 0], 0));
    }
}
fn clocks() {
    title(b"other clocks, and no time");
    for (words, clock) in [
        (&b"  CLOCK_PROCESS_CPUTIME_ID "[..], PROCESS),
        (b"  CLOCK_THREAD_CPUTIME_ID ", THREAD),
        (b"  CLOCK_MONOTONIC_RAW ", 4),
        (b"  CLOCK_REALTIME_COARSE ", 5),
        (b"  CLOCK_MONOTONIC_COARSE ", 6),
        (b"  10 ", 10),
        (b"  1000 ", 1000),
        (b"  2^31 - 1 ", i32::MAX as u64),
        // It's an int.
        (b"  2^32 + 1 ", HIGH | MONOTONIC),
    ] {
        say(words, sleep(clock, ABSOLUTE, &[0, 0], 0));
        say(
            b"    a time that there isn't ",
            sleep(clock, ABSOLUTE, &[-1, 0], 0),
        );
        say(
            b"    a time nowhere ",
            call(CLOCK_NANOSLEEP, [clock, ABSOLUTE, NOWHERE]),
        );
    }
}
fn clocks_of_processes() {
    title(b"clocks of processes and threads, and no time");
    let (process, thread) = (must(call(GETPID, [])), must(call(GETTID, [])));
    let child = fork();
    if child == 0 {
        exit(0)
    }
    ended(child, 0);
    for (words, clock) in [
        (&b"  this process "[..], of_process(process)),
        (b"  process 0, which is this one ", of_process(0)),
        (b"  a process that has gone ", of_process(child)),
        (b"  this thread ", of_thread(thread)),
        (b"  thread 0, which is this one ", of_thread(0)),
        (b"  a thread that has gone ", of_thread(child)),
    ] {
        say(words, sleep(clock, ABSOLUTE, &[0, 0], 0));
        say(
            b"    a time that there isn't ",
            sleep(clock, ABSOLUTE, &[-1, 0], 0),
        );
    }
}
fn flags() {
    title(b"each other flag, for a time that is over by the clock, and not from now on");
    // Whoever takes it for a time from now on sleeps for a millisecond, and says so.
    for bit in 1..33 {
        let begin = now(MONOTONIC);
        say(b"  bit ", bit);
        say(b"    ", sleep(MONOTONIC, 1 << bit, &time(MILLISECOND), 0));
        say(
            b"    it's from now on ",
            (now(MONOTONIC) - begin >= MILLISECOND).into(),
        );
    }
    say(
        b"TIMER_ABSTIME and another one ",
        sleep(MONOTONIC, ABSOLUTE | 2, &time(MILLISECOND), 0),
    );
}
fn mistakes() {
    title(b"times that there aren't");
    for (words, time) in [
        (&b"  -1 second "[..], [-1, 0]),
        (b"  the smallest number of seconds ", [i64::MIN, 0]),
        (b"  -1 nanosecond ", [0, -1]),
        (b"  10^9 nanoseconds ", [0, SECOND]),
        (b"  the largest number of nanoseconds ", [0, i64::MAX]),
        (b"  -1 second, and 10^9 nanoseconds ", [-1, SECOND]),
    ] {
        let mut left = UNKNOWN;
        let place = &raw mut left as u64;
        say(words, sleep(MONOTONIC, 0, &time, place));
        say(
            b"    TIMER_ABSTIME ",
            sleep(MONOTONIC, ABSOLUTE, &time, place),
        );
        say(b"    it says what is left ", (left != UNKNOWN).into());
    }
    title(b"wrong addresses");
    for (words, at) in [
        (&b"  a time nowhere "[..], NOWHERE),
        (b"  no time ", 0),
        (b"  in the kernel ", KERNELS),
    ] {
        say(words, call(CLOCK_NANOSLEEP, [MONOTONIC, 0, at]));
    }
    say(
        b"  what is left goes nowhere, and nobody disturbs it ",
        sleep(MONOTONIC, 0, &time(MILLISECOND), NOWHERE),
    );
}

/// This thread sleeps for 5 milliseconds of this clock, and then until it's so late by it.
fn sleeps_by(clock: u64) {
    let begin = now(clock);
    say(b"  ", sleep(clock, 0, &time(5 * MILLISECOND), 0));
    say(
        b"    so much has passed ",
        (now(clock) - begin >= 5 * MILLISECOND).into(),
    );
    let end = now(clock) + 5 * MILLISECOND;
    say(b"  TIMER_ABSTIME ", sleep(clock, ABSOLUTE, &time(end), 0));
    say(b"    it's so late ", (now(clock) >= end).into());
}
/// One thread sleeps, and another one works. Then it's a child that works.
fn threads() {
    static WORKS: AtomicU32 = AtomicU32::new(1);
    extern "C" fn works(_: u64) {
        while WORKS.load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
    title(b"another thread works, and this one sleeps for 5 milliseconds of its process's time");
    let thread = Thread::new(works, 0);
    sleeps_by(PROCESS);
    title(b"by the clock of that thread");
    sleeps_by(of_thread(thread.id));
    WORKS.store(0, Ordering::Relaxed);
    thread.join();
    title(b"a child works, and this one sleeps by its clock");
    let enough = Together::new();
    let child = fork();
    if child == 0 {
        while enough.get() == 0 {
            core::hint::spin_loop();
        }
        exit(0)
    }
    sleeps_by(of_process(child));
    enough.add();
    ended(child, 0);
}

/// So long that a signal comes before for sure.
const LONG: Time = [1000, 5];
fn signals() {
    const SA_RESTART: u64 = 0x1000_0000;
    block_only(NONE_AT_ALL);
    for (words, flags) in [
        (&b"a handler hears a signal, again and again"[..], 0),
        (b"with SA_RESTART", SA_RESTART),
    ] {
        title(words);
        Action {
            handler: nothing as *const () as u64,
            ..Action::heard(flags)
        }
        .set(SIGUSR1);
        // Nobody works, so the clock of this process stands still.
        for (words, clock) in EACH
            .into_iter()
            .chain([(&b"  CLOCK_PROCESS_CPUTIME_ID "[..], PROCESS)])
        {
            title(words);
            let disturbed = |flags: u64, time: Time, left: u64| {
                let caller = Caller::new(SIGUSR1);
                let answer = sleep(clock, flags, &time, left);
                caller.enough();
                answer
            };
            let mut left = UNKNOWN;
            say(
                b"    1000 seconds ",
                disturbed(0, LONG, &raw mut left as u64),
            );
            // Linux gives each sleep some slack. So a moment after its beginning, a bit more may be left than anybody has asked for.
            let whole = |left: Time| {
                ((900..=1000).contains(&left[0]) && (0..SECOND).contains(&left[1])).into()
            };
            say(b"      nearly all of it is left ", whole(left));
            say(
                b"    nobody wants to know what is left ",
                disturbed(0, LONG, 0),
            );
            say(
                b"    what is left goes nowhere ",
                disturbed(0, LONG, NOWHERE),
            );
            let mut both = LONG;
            let place = &raw mut both as u64;
            let caller = Caller::new(SIGUSR1);
            let answer = call(CLOCK_NANOSLEEP, [clock, 0, place, place]);
            caller.enough();
            say(b"    both times have one place ", answer);
            say(b"      nearly all of it is left ", whole(both));
            let mut left = UNKNOWN;
            let end = time(now(clock) + 1000 * SECOND);
            say(
                b"    TIMER_ABSTIME ",
                disturbed(ABSOLUTE, end, &raw mut left as u64),
            );
            say(b"      it says what is left ", (left != UNKNOWN).into());
        }
    }
    title(b"signals that nobody has a handler for");
    Action::plain(DEFAULT).set(SIGURG);
    let caller = Caller::new(SIGURG);
    let begin = now(MONOTONIC);
    let mut left = UNKNOWN;
    let answer = sleep(MONOTONIC, 0, &time(20 * MILLISECOND), &raw mut left as u64);
    let end = now(MONOTONIC);
    caller.enough();
    say(b"  SIGURG, 20 milliseconds ", answer);
    say(
        b"    so much has passed ",
        (end - begin >= 20 * MILLISECOND).into(),
    );
    say(b"    it says what is left ", (left != UNKNOWN).into());
    stopped();
}
/// A sleep goes on after a stop, and it isn't longer for that.
fn stopped() {
    const WUNTRACED: u64 = 2;
    title(b"a child is stopped while it sleeps, and goes on");
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        let writer = pipe.writer();
        let begin = now(MONOTONIC);
        writer.give(1);
        // Linux tells what is left at each stop too, so that is luck, and nobody asks for it.
        let answer = sleep(MONOTONIC, 0, &time(50 * MILLISECOND), 0);
        let end = now(MONOTONIC);
        say(b"  50 milliseconds ", answer);
        say(
            b"    so much has passed ",
            (end - begin >= 50 * MILLISECOND).into(),
        );
        exit(0)
    }
    pipe.reader().take();
    let mut status = 0u32;
    for _ in 0..3 {
        // On a busy machine, the child may have ended before the last ones. It says the same then.
        must(call(KILL, [child, SIGSTOP]));
        must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
        if status & 0xff != 0x7f {
            break;
        }
        must(call(KILL, [child, SIGCONT]));
    }
    if status & 0xff == 0x7f {
        status = end_of(child);
    }
    say(b"  its end ", status.into());
}

fn main(start: Start) {
    match start.part {
        b"" => {
            each_clock();
            clocks();
            clocks_of_processes();
            flags();
            mistakes();
        }
        b"threads" => threads(),
        b"signals" => signals(),
        _ => no_such_part(),
    }
}
