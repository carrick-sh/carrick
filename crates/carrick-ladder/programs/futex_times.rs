#![no_std]
#![no_main]

//! futex(2) and time. The page says that FUTEX_WAIT has "an interval", and FUTEX_WAIT_BITSET "an absolute timeout". It doesn't say what a
//! sleeper hears whose number is another one when its time has passed too, nor how long the longest time is.
//!
//! - `futex_times` asks each question once.
//! - `futex_times race` wakes a sleeper just when its time is over. Which of the two comes first is open, so it goes on until each has come
//!   first many times. Both sides have to say the same.

use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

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
    title(b"three sleep at the same time, for 6, 2 and 4 milliseconds");
    static BEGIN: AtomicU32 = AtomicU32::new(0);
    static HAVE_ENDED: AtomicU32 = AtomicU32::new(0);
    static TIMES: [Sleeper; 3] = [const { Sleeper::new() }; 3];
    extern "C" fn sleeps(which: u64) {
        let of = &TIMES[which as usize];
        let long = of.long.load(Ordering::SeqCst);
        until(|| BEGIN.load(Ordering::SeqCst) == 1);
        let begin = time_by(MONOTONIC);
        let answer = wait(WAIT, 5, &time(long));
        let late = time_by(MONOTONIC) - begin >= long;
        of.answer.store(answer, Ordering::SeqCst);
        of.late.store(late.into(), Ordering::SeqCst);
        HAVE_ENDED.fetch_add(1, Ordering::SeqCst);
    }
    struct Sleeper {
        long: AtomicI64,
        answer: AtomicI64,
        late: AtomicI64,
    }
    impl Sleeper {
        const fn new() -> Sleeper {
            let [long, answer, late] = [const { AtomicI64::new(0) }; 3];
            Sleeper { long, answer, late }
        }
    }
    let at = WORD.as_ptr() as u64;
    let mut unit = 1_000_000;
    // Linux says when all three sleep. If the first one's time is over before the last one has begun, they need more of it.
    loop {
        BEGIN.store(0, Ordering::SeqCst);
        HAVE_ENDED.store(0, Ordering::SeqCst);
        let threads = [(6, 0), (2, 1), (4, 2)].map(|(long, which)| {
            TIMES[which as usize]
                .long
                .store(long * unit, Ordering::SeqCst);
            Thread::new(sleeps, which)
        });
        BEGIN.store(1, Ordering::SeqCst);
        let together = until_some(|| match must(sleep_at(at, PRIVATE)) {
            3 => Some(true),
            _ => (HAVE_ENDED.load(Ordering::SeqCst) == 3).then_some(false),
        });
        threads.into_iter().for_each(Thread::join);
        if together {
            break;
        }
        unit *= 2;
        if unit > SECOND / 4 {
            stop(b"  they never sleep at the same time ", 0)
        }
    }
    for of in &TIMES {
        say(b"  its call says ", of.answer.load(Ordering::SeqCst));
        say(b"    its time was over ", of.late.load(Ordering::SeqCst));
    }
    say(b"  so many sleep still ", sleep_at(at, PRIVATE));
}

/// A sleeper has very little time, and is woken around its end. If the waker says that it has woken one, the sleeper says 0. If not, its
/// time was over.
fn race() {
    static OTHER: AtomicU32 = AtomicU32::new(5);
    let [at, other] = [&WORD, &OTHER].map(|word| word.as_ptr() as u64);
    title(b"woken when its time is over");
    meet(at, |_| true);
    title(b"moved, and woken there when its time is over");
    meet(other, |has_ended| {
        const REQUEUE: u64 = 3;
        until_some(|| {
            let moved = must(call(FUTEX, [at, REQUEUE | PRIVATE, 0, 1, other]));
            (moved == 1 || has_ended()).then_some(moved == 1)
        })
    });
}
/// Rounds with one sleeper each, whom somebody wakes at this address. `is_there` comes back when the sleeper is there, or says that its
/// time was over before that. Then the round doesn't count.
///
/// Nobody hopes that the two meet. If the sleeper was woken, the waker comes later the next time. If its time was over, the waker comes
/// earlier. So each of them comes first again and again, however slow the machine is.
fn meet(at: u64, is_there: impl Fn(&dyn Fn() -> bool) -> bool) {
    /// So many times each.
    const ENOUGH: u32 = 20;
    /// The sleeper has so many nanoseconds. 0 is for no more rounds.
    static LONG: AtomicI64 = AtomicI64::new(0);
    static ROUND: AtomicU32 = AtomicU32::new(0);
    static DONE: AtomicU32 = AtomicU32::new(0);
    static ANSWER: AtomicI64 = AtomicI64::new(0);
    extern "C" fn sleeps(_: u64) {
        for round in 1.. {
            until(|| ROUND.load(Ordering::SeqCst) == round);
            let long = LONG.load(Ordering::SeqCst);
            if long == 0 {
                break;
            }
            ANSWER.store(wait(WAIT, 5, &time(long)), Ordering::SeqCst);
            DONE.store(round, Ordering::SeqCst);
        }
    }
    /// So many nanoseconds. It gets twice as long each time that the same one comes first again.
    const SMALL_STEP: i64 = 1000;
    let (mut long, mut waker_waits, mut step) = (20_000, 20_000, SMALL_STEP);
    let mut last_was_woken = false;
    let (mut woken, mut over, mut wrong, mut neither) = (0, 0, 0, 0);
    ROUND.store(0, Ordering::SeqCst);
    DONE.store(0, Ordering::SeqCst);
    let thread = Thread::new(sleeps, 0);
    let mut round = 0;
    let mut next = |long| {
        round += 1;
        LONG.store(long, Ordering::SeqCst);
        ROUND.store(round, Ordering::SeqCst);
        round
    };
    while woken < ENOUGH || over < ENOUGH {
        let begin = time_by(MONOTONIC);
        let round = next(long);
        let has_ended = || DONE.load(Ordering::SeqCst) == round;
        let counts = is_there(&has_ended);
        until(|| has_ended() || time_by(MONOTONIC) - begin >= waker_waits);
        let mut reached = 0;
        while !has_ended() {
            reached += must(wake(at, PRIVATE, 1));
            // With one CPU, the sleeper needs a turn too.
            must(call(SCHED_YIELD, []));
        }
        match (reached, ANSWER.load(Ordering::SeqCst)) {
            (1, 0) => woken += 1,
            (0, TIMED_OUT) => over += u32::from(counts),
            (0 | 1, 0 | TIMED_OUT) => wrong += 1,
            _ => neither += 1,
        }
        // Such a round counts for nobody, so without this it might never end.
        if wrong + neither >= i64::from(ENOUGH) {
            stop(b"  so many rounds went wrong ", wrong + neither)
        }
        let was_woken = reached > 0;
        step = if was_woken == last_was_woken {
            step * 2
        } else {
            SMALL_STEP
        };
        last_was_woken = was_woken;
        if was_woken {
            waker_waits += step
        } else if counts && waker_waits >= step {
            waker_waits -= step
        } else {
            long += step
        }
        if long.max(waker_waits) > 2 * SECOND {
            stop(b"  one of the two never comes first. Woken: ", woken.into())
        }
    }
    next(0);
    thread.join();
    say(b"  each came first, at least so many times ", ENOUGH.into());
    say(b"  the two don't say the same, so many times ", wrong);
    say(b"  other answers ", neither);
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
