#![no_std]
#![no_main]

//! Two threads that work in phases, as a program does that hands out half of its work. `against-docker` times it: does the half that was
//! given away begin at once, although the other thread works on? In each round one wakes the other, and then both compute equally long. The
//! first waits until the second has said that it's done: futex(2).
//!
//! Its argument is one text, such as `1000 100`:
//! - so many rounds;
//! - so many steps of work in each, in thousands. A step is one multiplication that needs the one before it, so 1,000 take about a
//!   microsecond;
//! - `after-two-short`: before each round there are two in which nobody computes. Whoever goes by the last rounds is wrong each time.

mod shared;
mod shared_signals;

use core::{
    hint::black_box,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};
use shared::*;
use shared_signals::*;

#[derive(Clone, Copy)]
struct Work {
    rounds: u64,
    thousands: u64,
    two_short: bool,
}
impl Work {
    fn of(part: &[u8]) -> Option<Work> {
        let mut words = part.split(|&byte| byte == b' ');
        let mut number = || {
            let mut digits = words.next()?.iter();
            digits.try_fold(0u64, |all, &digit| {
                let digit = u64::from(digit.wrapping_sub(b'0'));
                (digit < 10).then_some(all * 10 + digit)
            })
        };
        let (rounds, thousands) = (number()?, number()?);
        let two_short = match words.next() {
            None => false,
            Some(b"after-two-short") => true,
            Some(_) => return None,
        };
        (rounds > 0 && words.next().is_none()).then_some(Work {
            rounds,
            thousands,
            two_short,
        })
    }
    /// What each of them does, one round after the other.
    fn each(self, mut round: impl FnMut(u64)) {
        for _ in 0..self.rounds {
            if self.two_short {
                round(0);
                round(0)
            }
            round(self.thousands)
        }
    }
}

/// Whose turn it is: the first one's, or the second one's.
#[repr(align(256))]
struct Turn(AtomicU32);
static TURN: Turn = Turn(AtomicU32::new(FIRST));
const FIRST: u32 = 0;
const SECOND: u32 = 1;
static ROUNDS: AtomicU64 = AtomicU64::new(0);
static THOUSANDS: AtomicU64 = AtomicU64::new(0);
static TWO_SHORT: AtomicU32 = AtomicU32::new(0);
/// How much work the second one has done.
static DONE: AtomicU64 = AtomicU64::new(0);

/// Only threads of this process sleep and wake there: FUTEX_PRIVATE_FLAG.
const PRIVATE: u64 = 128;
fn at() -> u64 {
    &raw const TURN.0 as u64
}
#[track_caller]
fn waits_for(me: u32) {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    while TURN.0.load(Ordering::Acquire) != me {
        let answer = call(FUTEX, [at(), WAIT | PRIVATE, u64::from(1 - me)]);
        if answer != 0 && answer != EAGAIN {
            stop(b"  nobody can wait for a turn: ", answer)
        }
    }
}
fn gives_it_to(whom: u32) {
    const WAKE: u64 = 1;
    TURN.0.store(whom, Ordering::Release);
    must(call(FUTEX, [at(), WAKE | PRIVATE, 1]));
}
/// So many thousands of steps. Says how many it has done.
fn computes(thousands: u64) -> u64 {
    let mut value = black_box(3u64);
    for _ in 0..thousands * 125 {
        // Eight to a turn of the loop. None can begin before the last one is done.
        value = value.wrapping_mul(5).wrapping_mul(value | 1);
        value = value.wrapping_mul(7).wrapping_mul(value | 1);
        value = value.wrapping_mul(9).wrapping_mul(value | 1);
        value = value.wrapping_mul(11).wrapping_mul(value | 1);
    }
    black_box(value);
    thousands
}

extern "C" fn second(_: u64) {
    let work = Work {
        rounds: ROUNDS.load(Ordering::Relaxed),
        thousands: THOUSANDS.load(Ordering::Relaxed),
        two_short: TWO_SHORT.load(Ordering::Relaxed) != 0,
    };
    let mut done = 0;
    work.each(|thousands| {
        waits_for(SECOND);
        done += computes(thousands);
        gives_it_to(FIRST)
    });
    DONE.store(done, Ordering::Relaxed)
}

fn main(start: Start) {
    let Some(work) = Work::of(start.part) else {
        no_such_part()
    };
    ROUNDS.store(work.rounds, Ordering::Relaxed);
    THOUSANDS.store(work.thousands, Ordering::Relaxed);
    TWO_SHORT.store(work.two_short.into(), Ordering::Relaxed);
    let thread = Thread::new(second, 0);
    let mut done = 0;
    work.each(|thousands| {
        gives_it_to(SECOND);
        done += computes(thousands);
        waits_for(FIRST)
    });
    thread.join();
    say(b"rounds with work: ", work.rounds as i64);
    say(b"thousands of steps, by the first: ", done as i64);
    say(b"and by the second: ", DONE.load(Ordering::Relaxed) as i64);
}
