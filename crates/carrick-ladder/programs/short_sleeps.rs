#![no_std]
#![no_main]

//! `short_sleeps COUNT`: four threads sleep so often in all, each time for less than 65 microseconds, and look at the clock before and
//! after. nanosleep(2) and clock_nanosleep(2): a sleep lasts at least as long as somebody has asked for, and one with TIMER_ABSTIME ends
//! no earlier than that time.
//!
//! If one ends too early, the program also says which one was the first: how often its thread had slept before, how long it should have
//! been and how long it was. A sleep for a time has an even number, and one until a time an odd one.
//!
//! How much longer it takes is no part of the answer: nobody knows.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const CLOCK_NANOSLEEP: u64 = number(230, 115);
const TIMER_ABSTIME: u64 = 1;
const SECOND: i64 = 1_000_000_000;
const THREADS: u64 = 4;

static SLEPT: AtomicU64 = AtomicU64::new(0);
static TOO_EARLY: AtomicU64 = AtomicU64::new(0);
/// The first of those: its number, how long it should have been, and how long it was.
static FIRST: [AtomicI64; 3] = [const { AtomicI64::new(0) }; 3];

extern "C" fn sleeps(times: u64) {
    for n in 0..times as i64 {
        // 1 to 64,999 nanoseconds, in no order.
        let long = 1 + n * 7_919 % 64_999;
        let begin = time_by(MONOTONIC);
        let (end, relative) = (begin + long, [0, long]);
        let absolute = [end / SECOND, end % SECOND];
        let answer = if n % 2 == 0 {
            call(NANOSLEEP, [&raw const relative as u64])
        } else {
            call(
                CLOCK_NANOSLEEP,
                [MONOTONIC, TIMER_ABSTIME, &raw const absolute as u64],
            )
        };
        must(answer);
        let was = time_by(MONOTONIC) - begin;
        if was < long && TOO_EARLY.fetch_add(1, Ordering::SeqCst) == 0 {
            for (place, what) in FIRST.iter().zip([n, long, was]) {
                place.store(what, Ordering::SeqCst)
            }
        }
    }
    SLEPT.fetch_add(times, Ordering::SeqCst);
}

fn main(start: Start) {
    let digits = start.part.iter();
    let count = digits.fold(0, |sum, digit| sum * 10 + u64::from(digit - b'0'));
    if count == 0 || count % THREADS != 0 {
        no_such_part()
    }
    let threads = [(); THREADS as usize].map(|()| Thread::new(sleeps, count / THREADS));
    for thread in threads {
        thread.join()
    }
    say(b"so many sleeps ", SLEPT.load(Ordering::SeqCst) as i64);
    let too_early = TOO_EARLY.load(Ordering::SeqCst) as i64;
    say(b"  ended too early ", too_early);
    if too_early > 0 {
        let [n, long, was] = FIRST.each_ref().map(|what| what.load(Ordering::SeqCst));
        say(b"  the first one's number ", n);
        say(b"  nanoseconds that it should have been ", long);
        say(b"  nanoseconds that it was ", was)
    }
}
