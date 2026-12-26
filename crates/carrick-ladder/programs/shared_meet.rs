//! For threads that do something at the same moment. A file of its own, so that no other program's lines move.
#![allow(dead_code)]

use crate::shared::*;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// A line where so many threads wait for each other, again and again.
pub struct Meet {
    all: usize,
    have_come: AtomicUsize,
}
impl Meet {
    pub const fn new(all: usize) -> Meet {
        Meet {
            all,
            have_come: AtomicUsize::new(0),
        }
    }
    /// Comes back when everybody has come so often. The rounds begin with 0, and nobody leaves one out.
    ///
    /// Whoever waits looks again at once, so all of them go on together. In between it gives up its turn, because there may be fewer CPUs
    /// than threads. It does so once in any case, so that this call isn't luck.
    #[track_caller]
    pub fn at(&self, round: usize) {
        must(call(SCHED_YIELD, []));
        self.have_come.fetch_add(1, Ordering::SeqCst);
        while self.have_come.load(Ordering::SeqCst) < self.all * (round + 1) {
            for _ in 0..200 {
                if self.have_come.load(Ordering::SeqCst) >= self.all * (round + 1) {
                    return;
                }
                core::hint::spin_loop()
            }
            must(call(SCHED_YIELD, []));
        }
    }
}

/// What several threads do, each with its own CPU at the same moment. It counts how often they really did.
pub struct Beside {
    are_at_it: AtomicU64,
    met: AtomicU64,
}
impl Beside {
    pub const fn new() -> Beside {
        Beside {
            are_at_it: AtomicU64::new(0),
            met: AtomicU64::new(0),
        }
    }
    pub fn does<T>(&self, what: impl FnOnce() -> T) -> T {
        if self.are_at_it.fetch_add(1, Ordering::SeqCst) != 0 {
            self.met.fetch_add(1, Ordering::SeqCst);
        }
        let answer = what();
        self.are_at_it.fetch_sub(1, Ordering::SeqCst);
        answer
    }
    /// So often somebody has begun while somebody else was at it. The next answer begins with 0 again.
    pub fn met(&self) -> u64 {
        self.met.swap(0, Ordering::SeqCst)
    }
}

/// Asks again and again, until things have met so often. The answer of `ask` is how often they have, this time. On a busy machine that
/// can take many rounds. Where this process has only one CPU, nothing ever meets, and `alone` rounds are enough.
#[track_caller]
pub fn until_met(often: u64, alone: u64, mut ask: impl FnMut(u64) -> u64) {
    const MOST: u64 = 20_000;
    let one_cpu = cpus() == 1;
    let mut met = 0;
    for round in 0..MOST {
        met += ask(round);
        if met >= often || (one_cpu && round + 1 >= alone) {
            return;
        }
    }
    stop(b"  they have met too seldom ", met as i64)
}
/// sched_getaffinity(2): this process may use so many CPUs.
#[track_caller]
fn cpus() -> u32 {
    const GETAFFINITY: u64 = number(204, 123);
    let mut set = [0u64; 128];
    let len = size_of_val(&set) as u64;
    must(call(GETAFFINITY, [0, len, set.as_mut_ptr() as u64]));
    set.iter().map(|some| some.count_ones()).sum()
}
