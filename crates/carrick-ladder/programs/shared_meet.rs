//! For threads that do something at the same moment. A file of its own, so that no other program's lines move.
#![allow(dead_code)]

use crate::{shared::*, shared_signals::*};
use core::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};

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

/// What several threads do at the same moment. It counts how often one of them has begun while another one had begun and wasn't done. Most
/// of the time both have a CPU then. But one that has just lost its CPU counts too, so this shows that they were near each other, and no
/// more.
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

/// The same for two sides: only a meeting of one with the other counts. In shared memory, a child can be a side.
pub struct Sides {
    one: AtomicU64,
    other: AtomicU64,
    met: AtomicU64,
}
impl Sides {
    pub const fn new() -> Sides {
        Sides {
            one: AtomicU64::new(0),
            other: AtomicU64::new(0),
            met: AtomicU64::new(0),
        }
    }
    pub fn one_does(&self, what: impl FnOnce()) {
        self.does(&self.one, &self.other, what)
    }
    pub fn other_does(&self, what: impl FnOnce()) {
        self.does(&self.other, &self.one, what)
    }
    fn does(&self, mine: &AtomicU64, theirs: &AtomicU64, what: impl FnOnce()) {
        mine.fetch_add(1, Ordering::SeqCst);
        if theirs.load(Ordering::SeqCst) != 0 {
            self.met.fetch_add(1, Ordering::SeqCst);
        }
        what();
        mine.fetch_sub(1, Ordering::SeqCst);
    }
    /// So often somebody has begun while the other side was at it.
    pub fn met(&self) -> u64 {
        self.met.load(Ordering::SeqCst)
    }
}

/// So long a program may ask until things have met, all its questions together. The ladder ends a run after two minutes, and then nobody
/// would hear what is wrong.
const LONGEST: i64 = 60_000_000_000;
/// When this program has begun to ask.
static BEGAN: AtomicI64 = AtomicI64::new(0);

/// Asks again and again, until things have met so often. The answer of `ask` is how often they have, this time. On a busy machine that
/// can take many rounds. Where this process has only one CPU, nothing ever meets, and `alone` rounds are enough. If it has two that are
/// really one, it asks for a minute and then says so.
#[track_caller]
pub fn until_met(often: u64, alone: u64, mut ask: impl FnMut(u64) -> u64) {
    let one_cpu = cpus() == 1;
    if BEGAN.load(Ordering::SeqCst) == 0 {
        BEGAN.store(time_by(MONOTONIC), Ordering::SeqCst)
    }
    let mut met = 0;
    for round in 0.. {
        met += ask(round);
        if met >= often || (one_cpu && round + 1 >= alone) {
            return;
        }
        if time_by(MONOTONIC) - BEGAN.load(Ordering::SeqCst) > LONGEST {
            stop(
                b"  after a minute, too few have met. Has it really two CPUs? ",
                met as i64,
            )
        }
    }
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
impl Beside {
    /// Whether somebody has begun so often while somebody else was at it. Unlike [`met`](Self::met), it goes on counting.
    pub fn has_met(&self, often: u64) -> bool {
        self.met.load(Ordering::SeqCst) >= often
    }
}
