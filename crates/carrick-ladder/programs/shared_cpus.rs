//! For things that have to happen at the same moment: each thread gets a CPU of its own. Otherwise the scheduler may leave two of them on
//! one CPU for a long time, while the others are busy. A file of its own, so that no other program's lines move.
#![allow(dead_code)]

use crate::shared::*;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// sched_setaffinity(2): one bit for each CPU.
type Cpus = [u64; 128];
const LEN: u64 = size_of::<Cpus>() as u64;
/// The CPUs that this process may use, and at which place among them its first thread was. All of that is from before any thread had one of
/// its own.
static ALL: [AtomicU64; 128] = [const { AtomicU64::new(0) }; 128];
static FIRST: AtomicUsize = AtomicUsize::new(NOBODY_KNOWS);
const NOBODY_KNOWS: usize = usize::MAX;
static ARE_KNOWN: AtomicU64 = AtomicU64::new(0);

/// Whoever looks first may still use them all. Several may look at once, each on another CPU. Then the first to say where it is counts for
/// all of them. If each went by its own, two threads could take the same CPU, and things that have to meet there never would.
#[track_caller]
fn all() -> impl Iterator<Item = usize> {
    const GETAFFINITY: u64 = number(204, 123);
    const GETCPU: u64 = number(309, 168);
    let all = || {
        let is_there = |cpu: &usize| ALL[cpu / 64].load(Ordering::SeqCst) >> (cpu % 64) & 1 != 0;
        (0..ALL.len() * 64).filter(is_there)
    };
    if ARE_KNOWN.load(Ordering::SeqCst) == 0 {
        let mut cpus: Cpus = [0; 128];
        must(call(GETAFFINITY, [0, LEN, cpus.as_mut_ptr() as u64]));
        for (all, some) in ALL.iter().zip(cpus) {
            all.store(some, Ordering::SeqCst)
        }
        let mut here = 0u32;
        must(call(GETCPU, [&raw mut here as u64, 0]));
        let before = all().take_while(|cpu| *cpu != here as usize).count();
        // An error is no loss: somebody has said it before, and that counts.
        let _ = FIRST.compare_exchange(NOBODY_KNOWS, before, Ordering::SeqCst, Ordering::SeqCst);
        ARE_KNOWN.store(1, Ordering::SeqCst);
    }
    all()
}
#[track_caller]
fn may_use(cpus: &Cpus) {
    const SETAFFINITY: u64 = number(203, 122);
    must(call(SETAFFINITY, [0, LEN, cpus.as_ptr() as u64]));
}
/// From now on this thread uses only one CPU. Another number is another CPU, if there are enough. Number 0 is where the first thread was at
/// first: another program beside this one is probably elsewhere.
#[track_caller]
pub fn takes_cpu(which: usize) {
    let count = all().count();
    let place = (FIRST.load(Ordering::SeqCst) + which) % count;
    let mut cpus: Cpus = [0; 128];
    for cpu in all().skip(place).take(1) {
        cpus[cpu / 64] = 1 << (cpu % 64)
    }
    may_use(&cpus)
}
/// The first thread uses only its CPU while it does this, and then it may use them all again: `until_met` asks how many there are.
#[track_caller]
pub fn on_its_cpu<T>(does: impl FnOnce() -> T) -> T {
    takes_cpu(0);
    let answer = does();
    may_use(&ALL.each_ref().map(|some| some.load(Ordering::SeqCst)));
    answer
}
