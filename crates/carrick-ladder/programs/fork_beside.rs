#![no_std]
#![no_main]

//! A `fork` while other threads of the process write. fork(2): "Memory writes performed by one of the processes do not affect the other."
//! So what the child has must stand still, though the parent's threads go on writing to the same pages at that very moment, and the parent
//! must keep all that they write.
//!
//! A fork counts if the threads have gone on between the moment just before it and the moment just after it. Most of the time that is
//! while it runs. No program can know it any better.
//!
//! The child's pages aren't all of one moment: Linux copies one after the other, and the threads go on meanwhile. So nobody asks whether
//! two pages fit together.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_cpus;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_meet::*;
use shared_signals::*;

const THREADS: usize = 3;
/// Each thread goes round these pages of its own.
const PAGES: usize = 16;
/// So many forks have to happen while the threads write.
const FORKS: u64 = 20;
const LEN: usize = THREADS * PAGES * PAGE;

/// The number in the last bytes of a page. What is before that stays as it is.
type Number = &'static AtomicU64;
static ALL: AtomicU64 = AtomicU64::new(0);
fn number(thread: usize, page: usize) -> Number {
    let at = ALL.load(Ordering::SeqCst) + ((thread * PAGES + page + 1) * PAGE - 8) as u64;
    // SAFETY: the page is there as long as this program, and everybody uses the place as this.
    unsafe { &*(at as *const AtomicU64) }
}
static ROUNDS: [AtomicU64; THREADS] = [const { AtomicU64::new(0) }; THREADS];
static STOP: AtomicU64 = AtomicU64::new(0);
/// Adds one to each of its numbers, again and again. It knows itself how often it has done that.
extern "C" fn adds(thread: u64) {
    let thread = thread as usize;
    takes_cpu(1 + thread);
    let mut rounds = 0;
    while STOP.load(Ordering::SeqCst) == 0 {
        for page in 0..PAGES {
            let one = number(thread, page);
            // Two steps, and nobody else writes there. So if the page is copied in between, the new one has to have the old number.
            let before = one.load(Ordering::Relaxed);
            one.store(before + 1, Ordering::Relaxed);
        }
        rounds += 1;
        ROUNDS[thread].store(rounds, Ordering::SeqCst);
    }
}
fn all() -> impl Iterator<Item = Number> {
    (0..THREADS).flat_map(|thread| (0..PAGES).map(move |page| number(thread, page)))
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, LEN as u64, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    ALL.store(must(call(MMAP, args)), Ordering::SeqCst);
    let threads = core::array::from_fn::<_, THREADS, _>(|which| Thread::new(adds, which as u64));
    title(b"three threads add to numbers in 48 pages, and the first one forks again and again");
    let (mut moves, mut back) = (0, 0);
    let mut before = [0; THREADS * PAGES];
    let rounds = || ROUNDS.each_ref().map(|one| one.load(Ordering::SeqCst));
    let mut forks = || {
        // Everybody has gone round since the last fork, so each page is written to, and has to be copied again.
        let so_far = rounds();
        until(|| {
            rounds()
                .iter()
                .zip(so_far)
                .all(|(now, so_far)| *now > so_far + 1)
        });
        for (before, one) in before.iter_mut().zip(all()) {
            *before = one.load(Ordering::SeqCst)
        }
        let at_first = rounds();
        let child = fork();
        if child == 0 {
            let mut seen = [0; THREADS * PAGES];
            for (seen, one) in seen.iter_mut().zip(all()) {
                *seen = one.load(Ordering::SeqCst)
            }
            // The parent's threads write on. This child has none of them.
            for _ in 0..20 {
                must(call(SCHED_YIELD, []));
            }
            let moved = all()
                .zip(seen)
                .any(|(one, seen)| one.load(Ordering::SeqCst) != seen);
            let older = seen.iter().zip(before).any(|(seen, before)| *seen < before);
            exit(10 + u64::from(moved) + 2 * u64::from(older))
        }
        let has_met = rounds() != at_first;
        let end = end_of(child);
        let says = (end >> 8).wrapping_sub(10);
        if says > 3 || end & 0xff != 0 {
            stop(b"  a child has ended with the status ", end.into())
        }
        moves += i64::from(says & 1 != 0);
        back += i64::from(says & 2 != 0);
        has_met.into()
    };
    // Whoever forks has a CPU of its own, as each of the threads has.
    until_met(FORKS, 5, |_| on_its_cpu(&mut forks));
    STOP.store(1, Ordering::SeqCst);
    threads.into_iter().for_each(Thread::join);
    say(b"  so many children saw a number change ", moves);
    say(b"  so many had lost one of before the fork ", back);
    let lost = (0..THREADS)
        .flat_map(|thread| (0..PAGES).map(move |page| (thread, page)))
        .filter(|(thread, page)| {
            number(*thread, *page).load(Ordering::SeqCst) != ROUNDS[*thread].load(Ordering::SeqCst)
        })
        .count();
    say(
        b"  so many of the parent's numbers have lost something ",
        lost as i64,
    );
}
