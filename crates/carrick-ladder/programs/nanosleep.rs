#![no_std]
#![no_main]

//! nanosleep(2): a thread sleeps for some time. Real Linux says what the page leaves open: which mistake wins, and what is left of a
//! sleep if nobody can be told.
//!
//! - `nanosleep` asks about sleeps that nobody disturbs.
//! - `nanosleep signals` asks what a handler makes of a sleep.
//! - `nanosleep stopped` asks what a stop makes of it.
//!
//! How long a sleep has been is only asked against the least: nobody knows how much longer it takes. `clock_nanosleep` is another
//! program's.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// `struct timespec`: seconds, and nanoseconds.
type Time = [i64; 2];
const UNKNOWN: Time = [-7, -7];
const SECOND: i64 = 1_000_000_000;
const MILLISECOND: i64 = 1_000_000;

fn sleep(time: &Time, left: u64) -> i64 {
    call(NANOSLEEP, [&raw const *time as u64, left])
}

fn undisturbed() {
    let begin = time_by(MONOTONIC);
    let mut left = UNKNOWN;
    say(
        b"2 milliseconds ",
        sleep(&[0, 2 * MILLISECOND], &raw mut left as u64),
    );
    say(
        b"  so much has passed ",
        (time_by(MONOTONIC) - begin >= 2 * MILLISECOND).into(),
    );
    say(b"  it says what is left ", (left != UNKNOWN).into());
    say(b"  nobody wants to know what is left ", sleep(&[0, 1], 0));
    say(b"  what is left goes nowhere ", sleep(&[0, 1], NOWHERE));
    say(b"no time at all ", sleep(&[0, 0], 0));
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
        say(words, sleep(&time, &raw mut left as u64));
        say(b"    it says what is left ", (left != UNKNOWN).into());
        say(b"    and what is left goes nowhere ", sleep(&time, NOWHERE));
    }
    title(b"wrong addresses for the time");
    for (words, at) in [
        (&b"  where nothing is "[..], NOWHERE),
        (b"  no address ", 0),
        (b"  in the kernel's memory ", KERNELS),
    ] {
        say(words, call(NANOSLEEP, [at]));
    }
}

/// So long that a signal comes before for sure.
const LONG: Time = [1000, 5];
/// Linux gives each sleep some slack. So a moment after its beginning, a bit more may be left than anybody has asked for.
fn nearly_all(left: Time) -> i64 {
    ((900..=1000).contains(&left[0]) && (0..SECOND).contains(&left[1])).into()
}
fn disturbed(time: &Time, left: u64) -> i64 {
    let caller = Caller::new(SIGUSR1);
    let answer = sleep(time, left);
    caller.enough();
    answer
}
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
        let mut left = UNKNOWN;
        say(b"  1000 seconds ", disturbed(&LONG, &raw mut left as u64));
        say(b"    nearly all of it is left ", nearly_all(left));
        say(b"  nobody wants to know what is left ", disturbed(&LONG, 0));
        say(b"  what is left goes nowhere ", disturbed(&LONG, NOWHERE));
        let mut both = LONG;
        let place = &raw mut both as u64;
        let caller = Caller::new(SIGUSR1);
        let answer = call(NANOSLEEP, [place, place]);
        caller.enough();
        say(b"  both times have one place ", answer);
        say(b"    nearly all of it is left ", nearly_all(both));
    }
    title(b"a signal that nobody has a handler for, again and again");
    Action::plain(DEFAULT).set(SIGURG);
    let caller = Caller::new(SIGURG);
    let begin = time_by(MONOTONIC);
    let mut left = UNKNOWN;
    let answer = sleep(&[0, 20 * MILLISECOND], &raw mut left as u64);
    let end = time_by(MONOTONIC);
    caller.enough();
    say(b"  20 milliseconds ", answer);
    say(
        b"    so much has passed ",
        (end - begin >= 20 * MILLISECOND).into(),
    );
    say(b"    it says what is left ", (left != UNKNOWN).into());
}
/// signal(7) names calls that end when somebody has stopped their thread and it goes on again. This was one of them until Linux 2.4.
fn stopped() {
    const WNOHANG: u64 = 1;
    title(b"somebody stops it again and again, and it goes on each time");
    block_only(NONE_AT_ALL);
    Action {
        handler: nothing as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    // Whether its parent has begun to send the signal that ends its sleep.
    let last = Together::new();
    let child = fork();
    if child == 0 {
        let mut left = UNKNOWN;
        let answer = sleep(&LONG, &raw mut left as u64);
        let too_early = last.get() == 0;
        say(b"  1000 seconds, until a handler hears a signal ", answer);
        say(b"    it has ended before that ", too_early.into());
        say(b"    nearly all of it is left ", nearly_all(left));
        exit(0)
    }
    for _ in 0..10 {
        stop_and_go(child)
    }
    last.add();
    // It may not be asleep yet, so one signal isn't enough.
    let status = until_some(|| {
        let mut status = 0u32;
        must(call(KILL, [child, SIGUSR1]));
        must(sleep(&[0, MILLISECOND], 0));
        let ended = must(call(WAIT4, [child, &raw mut status as u64, WNOHANG]));
        (ended == child).then_some(status)
    });
    say(b"  the child's end ", status.into());
}

fn main(start: Start) {
    match start.part {
        b"" => undisturbed(),
        b"signals" => signals(),
        b"stopped" => stopped(),
        _ => no_such_part(),
    }
}
