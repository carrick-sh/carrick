#![no_std]
#![no_main]

//! Pairs of threads that wake each other in turn. `against-docker` times it: what does a wake cost, and do pairs that have nothing to do
//! with each other wait for each other? The two of a pair have one number, which says whose turn it is. Whoever has had their turn gives
//! it to the other one, wakes them, and sleeps until it comes back: futex(2).
//!
//! Its argument is one text, such as `1000 4`:
//! - so often each thread gives the turn to the other one;
//! - so many pairs there are.
//!
//! One of each pair sleeps before anybody has a turn. So somebody has to sleep and to be woken on every machine, however many CPUs it has.

mod shared;
mod shared_signals;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use shared::*;
use shared_signals::*;

/// More than that is no question that anybody has.
const MOST: usize = 32;

#[derive(Clone, Copy)]
struct Work {
    times: u64,
    pairs: usize,
}
impl Work {
    fn of(part: &[u8]) -> Option<Work> {
        let mut words = part.split(|&byte| byte == b' ');
        let mut number = || {
            let mut digits = words.next()?.iter();
            digits.try_fold(0usize, |all, &digit| {
                let digit = usize::from(digit.wrapping_sub(b'0'));
                (digit < 10).then_some(all * 10 + digit)
            })
        };
        let (times, pairs) = (number()? as u64, number()?);
        let fits = (1..=MOST).contains(&pairs) && times > 0;
        (fits && words.next().is_none()).then_some(Work { times, pairs })
    }
}

/// Nobody has had a turn yet.
const NOBODYS: u32 = 2;
/// What the two of a pair have. No other pair has anything in the same line of a CPU's cache, or in the next one, which some CPUs bring along.
#[repr(align(256))]
struct Pair {
    turn: AtomicU32,
    times: AtomicU64,
    /// Only whoever has the turn adds here, and not in one step. So it shows if both have it at once.
    sum: AtomicU64,
}
static PAIRS: [Pair; MOST] = [const {
    Pair {
        turn: AtomicU32::new(NOBODYS),
        times: AtomicU64::new(0),
        sum: AtomicU64::new(0),
    }
}; MOST];
/// Only threads of this process sleep and wake there: FUTEX_PRIVATE_FLAG.
const PRIVATE: u64 = 128;
impl Pair {
    fn at(&self) -> u64 {
        &raw const self.turn as u64
    }
    #[track_caller]
    fn waits_for(&self, me: u32) {
        const WAIT: u64 = 0;
        const EAGAIN: i64 = -11;
        loop {
            let whose = self.turn.load(Ordering::Acquire);
            if whose == me {
                return;
            }
            let answer = call(FUTEX, [self.at(), WAIT | PRIVATE, whose.into()]);
            if answer != 0 && answer != EAGAIN {
                stop(b"  nobody can wait for a turn: ", answer)
            }
        }
    }
    /// How many it has woken.
    #[track_caller]
    fn wakes(&self) -> u64 {
        const WAKE: u64 = 1;
        must(call(FUTEX, [self.at(), WAKE | PRIVATE, 1]))
    }
    fn plays(&self, me: u32) {
        for _ in 0..self.times.load(Ordering::Relaxed) {
            self.waits_for(me);
            let sum = self.sum.load(Ordering::Relaxed);
            self.sum.store(sum + 1, Ordering::Relaxed);
            self.turn.store(1 - me, Ordering::Release);
            self.wakes();
        }
    }
}
extern "C" fn first(which: u64) {
    PAIRS[which as usize].plays(0)
}
extern "C" fn second(which: u64) {
    PAIRS[which as usize].plays(1)
}

fn main(start: Start) {
    let Some(work) = Work::of(start.part) else {
        no_such_part()
    };
    let pairs = &PAIRS[..work.pairs];
    let start = |does| {
        core::array::from_fn::<_, MOST, _>(|which| {
            (which < work.pairs).then(|| Thread::new(does, which as u64))
        })
    };
    for pair in pairs {
        pair.times.store(work.times, Ordering::Relaxed)
    }
    let seconds = start(second);
    for pair in pairs {
        // Whoever is woken here sleeps again at once.
        until(|| pair.wakes() == 1);
        pair.turn.store(0, Ordering::Release)
    }
    let firsts = start(first);
    let threads = firsts.into_iter().chain(seconds);
    threads.flatten().for_each(Thread::join);
    let right = |pair: &&Pair| pair.sum.load(Ordering::Relaxed) == 2 * work.times;
    say(
        b"so often each has given it to the other one: ",
        work.times as i64,
    );
    say(b"so many pairs: ", work.pairs as i64);
    say(
        b"  and in so many of them the sum is right: ",
        pairs.iter().filter(right).count() as i64,
    );
}
