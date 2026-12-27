#![no_std]
#![no_main]

//! A lock that several threads want all the time. `against-docker` times it: what does it cost that one has to wait for another, with
//! little to do under the lock and with much? The lock is the one that futex(7) and every C library have: whoever finds it free takes it
//! without a call, and whoever has to wait sleeps at its number.
//!
//! Its argument is one text, such as `100000 4 short`:
//! - so often each thread takes the lock;
//! - so many threads there are;
//! - `short` or `long`: how much each has to do under the lock, 50 steps or 2,000. It then does as much without the lock. Otherwise
//!   whoever gives the lock back would take it again before anybody else is awake, and hardly anybody would have to wait.
//!
//! All threads sleep at the lock before the first one gets it, so somebody has to wait and to be woken on every machine, however many
//! CPUs it has.

mod shared;
mod shared_futex;
mod shared_signals;

use core::{
    hint::black_box,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};
use shared::*;
use shared_futex::*;
use shared_signals::*;

/// More than that is no question that anybody has.
const MOST: usize = 64;

#[derive(Clone, Copy)]
struct Work {
    times: u64,
    threads: usize,
    /// So many under the lock, and as many without it.
    steps: u32,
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
        let (times, threads) = (number()? as u64, number()?);
        let steps = match words.next()? {
            b"short" => 50,
            b"long" => 2000,
            _ => return None,
        };
        let fits = (1..=MOST).contains(&threads) && times > 0;
        (fits && words.next().is_none()).then_some(Work {
            times,
            threads,
            steps,
        })
    }
    fn does(&self) {
        for step in 0..self.steps {
            black_box(step);
        }
    }
}

/// 0 is free, 1 is taken, and 2 is taken and somebody may sleep.
static LOCK: AtomicU32 = AtomicU32::new(0);
fn at() -> u64 {
    &raw const LOCK as u64
}
#[track_caller]
fn takes() {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    if (LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)).is_ok() {
        return;
    }
    // Whoever has waited can't know whether it was the last one. So it leaves a 2.
    while LOCK.swap(2, Ordering::Acquire) != 0 {
        let answer = call(FUTEX, [at(), WAIT | PRIVATE, 2]);
        if answer != 0 && answer != EAGAIN {
            stop(b"  nobody can wait for the lock: ", answer)
        }
    }
}
#[track_caller]
fn gives() {
    if LOCK.swap(0, Ordering::Release) == 2 {
        must(wake(at(), PRIVATE, 1));
    }
}

/// Only whoever has the lock changes these, and nobody adds in one step. So it shows if two have it at once.
static SUM: AtomicU64 = AtomicU64::new(0);
static INSIDE: AtomicU64 = AtomicU64::new(0);
static WRONG: AtomicU64 = AtomicU64::new(0);
/// How often each thread actually held the lock.
static HAD: [AtomicU64; MOST] = [const { AtomicU64::new(0) }; MOST];
fn adds(to: &AtomicU64, more: i64) {
    let is = to.load(Ordering::Relaxed);
    to.store(is.wrapping_add_signed(more), Ordering::Relaxed)
}

#[derive(Clone, Copy)]
struct Turn {
    work: Work,
    which: usize,
}
extern "C" fn works(this: u64) {
    // SAFETY: `main` has it on its stack, and waits for this thread.
    let Turn { work, which } = unsafe { *(this as *const Turn) };
    for _ in 0..work.times {
        takes();
        adds(&INSIDE, 1);
        work.does();
        if INSIDE.load(Ordering::Relaxed) != 1 {
            adds(&WRONG, 1)
        }
        adds(&SUM, 1);
        adds(&HAD[which], 1);
        adds(&INSIDE, -1);
        gives();
        work.does()
    }
}
fn main(start: Start) {
    let Some(work) = Work::of(start.part) else {
        no_such_part()
    };
    takes();
    let turns = core::array::from_fn::<_, MOST, _>(|which| Turn { work, which });
    let threads = core::array::from_fn::<_, MOST, _>(|which| {
        (which < work.threads).then(|| Thread::new(works, &raw const turns[which] as u64))
    });
    until(|| must(sleep_at(at(), PRIVATE)) == work.threads as u64);
    gives();
    threads.into_iter().flatten().for_each(Thread::join);
    let all = work.times * work.threads as u64;
    let first = HAD[0].load(Ordering::Relaxed);
    let same = HAD[..work.threads]
        .iter()
        .all(|one| one.load(Ordering::Relaxed) == first);
    say(
        b"so often each has had the lock: ",
        if same { first as i64 } else { -1 },
    );
    say(
        b"the sum is right: ",
        (SUM.load(Ordering::Relaxed) == all).into(),
    );
    say(
        b"so often two had it at once: ",
        WRONG.load(Ordering::Relaxed) as i64,
    );
}
