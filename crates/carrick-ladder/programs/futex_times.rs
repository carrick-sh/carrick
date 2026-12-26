#![no_std]
#![no_main]

//! futex(2) and time. The page says that FUTEX_WAIT has "an interval", and FUTEX_WAIT_BITSET "an absolute timeout". It doesn't say what a
//! sleeper hears whose number is another one when its time has passed too, nor how long the longest time is.
//!
//! - `futex_times` asks each question once.
//! - `futex_times race` wakes a sleeper just when its time is over. Which of the two comes first is open. Both sides have to say the same.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_futex;
mod shared_signals;
use shared::*;
use shared_futex::*;
use shared_signals::*;

const WAIT: u64 = 0;
const WAIT_BITSET: u64 = 9;
const CLOCK_REALTIME: u64 = 256;
const EVERY_BIT: u64 = u32::MAX as u64;
const TIMED_OUT: i64 = -110;

/// `struct timespec`: seconds, and nanoseconds.
type Time = [i64; 2];
const SECOND: i64 = 1_000_000_000;
const fn time(nanoseconds: i64) -> Time {
    [nanoseconds / SECOND, nanoseconds % SECOND]
}

static WORD: AtomicU32 = AtomicU32::new(5);
/// This number is there, or another one is.
fn wait(does: u64, number: u64, time: &Time) -> i64 {
    let at = [WORD.as_ptr() as u64, &raw const *time as u64];
    call(FUTEX, [at[0], does | PRIVATE, number, at[1], 0, EVERY_BIT])
}
/// Each way to say a time, and what its clock says at first.
const WAYS: [(&[u8], u64); 3] = [
    (b"FUTEX_WAIT", WAIT),
    (b"FUTEX_WAIT_BITSET, by CLOCK_MONOTONIC", WAIT_BITSET),
    (
        b"FUTEX_WAIT_BITSET, by CLOCK_REALTIME",
        WAIT_BITSET | CLOCK_REALTIME,
    ),
];

fn passed() {
    title(b"the time has passed already");
    for (words, does) in WAYS {
        title(words);
        for (words, time) in [(&b"  0 "[..], [0, 0]), (b"  a nanosecond ", [0, 1])] {
            say(words, wait(does, 5, &time));
            say(b"    and the number is another one ", wait(does, 4, &time));
        }
    }
}
/// The largest times that `struct timespec` can hold. Nobody lives to see their end, so they have to be as good as none.
fn far_away() {
    title(b"a time that never comes");
    for (words, does) in WAYS {
        title(words);
        for (words, time) in [
            (
                &b"  2^63 - 1 seconds, and 999,999,999 nanoseconds "[..],
                [i64::MAX, SECOND - 1],
            ),
            (
                b"  2^63 nanoseconds and a second more ",
                [i64::MAX / SECOND + 1, 0],
            ),
            (b"  2^32 seconds ", [1 << 32, 0]),
        ] {
            let before = time;
            let at = [WORD.as_ptr() as u64, &raw const time as u64];
            let one = Asleep::thread([at[0], does | PRIVATE, 5, at[1], 0, EVERY_BIT]);
            must(wake(at[0], PRIVATE, ALL));
            say(words, one.answer());
            if time != before {
                say(b"    the time has changed ", time[0]);
            }
        }
    }
}
/// Nobody comes back before its own time, whoever sleeps beside it.
fn each_in_its_time() {
    title(b"three sleep 6, 2 and 4 milliseconds");
    static TIMES: [Sleeper; 3] = [const { Sleeper::new() }; 3];
    extern "C" fn sleeps(which: u64) {
        let of = &TIMES[which as usize];
        let begin = time_by(MONOTONIC);
        let long = i64::from(of.long.load(Ordering::SeqCst));
        of.answer
            .store(wait(WAIT, 5, &time(long)) as u32, Ordering::SeqCst);
        let late = time_by(MONOTONIC) - begin >= long;
        of.late.store(late.into(), Ordering::SeqCst);
    }
    struct Sleeper {
        long: AtomicU32,
        answer: AtomicU32,
        late: AtomicU32,
    }
    impl Sleeper {
        const fn new() -> Sleeper {
            Sleeper {
                long: AtomicU32::new(0),
                answer: AtomicU32::new(0),
                late: AtomicU32::new(0),
            }
        }
    }
    let threads = [6, 2, 4].into_iter().zip(&TIMES).enumerate();
    let mut all = [const { None }; 3];
    for (which, (long, of)) in threads {
        of.long.store(long * 1_000_000, Ordering::SeqCst);
        all[which] = Some(Thread::new(sleeps, which as u64));
    }
    all.into_iter().flatten().for_each(Thread::join);
    for of in &TIMES {
        say(
            b"  its call says ",
            (of.answer.load(Ordering::SeqCst) as i32).into(),
        );
        say(
            b"    its time was over ",
            of.late.load(Ordering::SeqCst).into(),
        );
    }
    say(
        b"  so many sleep still ",
        sleep_at(WORD.as_ptr() as u64, PRIVATE),
    );
}

/// A sleeper has very little time, and is woken or moved around its end. If the waker says that it has woken one, the sleeper says 0. If
/// not, its time was over.
fn race() {
    const ROUNDS: u32 = 500;
    static OTHER: AtomicU32 = AtomicU32::new(5);
    static ROUND: AtomicU32 = AtomicU32::new(0);
    static DONE: AtomicU32 = AtomicU32::new(0);
    static ANSWER: AtomicU32 = AtomicU32::new(0);
    extern "C" fn sleeps(_: u64) {
        for round in 1..=ROUNDS {
            until(|| ROUND.load(Ordering::SeqCst) == round);
            // From 1 to 64 microseconds.
            let long = time(i64::from(round % 64 + 1) * 1000);
            ANSWER.store(wait(WAIT, 5, &long) as u32, Ordering::SeqCst);
            DONE.store(round, Ordering::SeqCst);
        }
    }
    for (words, moves) in [
        (&b"woken when its time is over"[..], false),
        (b"moved then, and woken there", true),
    ] {
        title(words);
        ROUND.store(0, Ordering::SeqCst);
        DONE.store(0, Ordering::SeqCst);
        let thread = Thread::new(sleeps, 0);
        let (mut wrong, mut neither) = (0, 0);
        for round in 1..=ROUNDS {
            ROUND.store(round, Ordering::SeqCst);
            let mut woken = 0;
            let [at, other] = [&WORD, &OTHER].map(|word| word.as_ptr() as u64);
            while DONE.load(Ordering::SeqCst) != round {
                // With one CPU, the sleeper needs a turn too.
                must(call(SCHED_YIELD, []));
                if moves {
                    const REQUEUE: u64 = 3;
                    must(call(FUTEX, [at, REQUEUE | PRIVATE, 0, 1, other]));
                    woken += must(wake(other, PRIVATE, 1));
                } else {
                    woken += must(wake(at, PRIVATE, 1));
                }
            }
            match (woken, (ANSWER.load(Ordering::SeqCst) as i32).into()) {
                (1, 0) | (0, TIMED_OUT) => {}
                (0 | 1, 0 | TIMED_OUT) => wrong += 1,
                _ => neither += 1,
            }
        }
        thread.join();
        say(b"  the two don't say the same, so many times ", wrong);
        say(b"  other answers ", neither);
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            passed();
            far_away();
            each_in_its_time();
        }
        b"race" => race(),
        _ => no_such_part(),
    }
}
