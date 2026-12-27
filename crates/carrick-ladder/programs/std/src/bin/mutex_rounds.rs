//! `mutex_rounds COUNT`: what `first_mutex` does, so many times in one process. In each round musl makes four threads. They find the
//! mutex taken, wait for it, add to one number and go, and the process waits for all four.
//!
//! One run of `first_mutex` adds 400,000 times, and that is nearly all of its time. Here each thread adds five times, and keeps the mutex
//! over a `sched_yield` the first time. So a round is mostly what goes wrong once in a million: a thread's start, the wait for a mutex that
//! somebody has, the wake, and the end beside the `pthread_join`.
//!
//! If a round is wrong, the program also says which one was the first, and what its sum was.

use conformance_probes::{must, report};
use std::{
    env,
    os::raw::c_void,
    ptr::{null, null_mut},
    sync::atomic::{AtomicUsize, Ordering},
};

const THREADS: usize = 4;
const TIMES: usize = 5;

static mut MUTEX: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;
/// Only whoever has the mutex uses it, and nobody adds in one step. So it shows if two have it at once.
static mut SUM: usize = 0;
static FOUND_IT_TAKEN: AtomicUsize = AtomicUsize::new(0);

/// These functions give their error as the answer, and 0 if there is none.
fn right(answer: i32, what: &str) {
    assert_eq!(answer, 0, "{what}");
}
extern "C" fn adds(_: *mut c_void) -> *mut c_void {
    let mutex = &raw mut MUTEX;
    // SAFETY: the mutex is there as long as the program, and `SUM` is only used by whoever has it.
    unsafe {
        let taken = libc::pthread_mutex_trylock(mutex);
        assert_eq!(taken, libc::EBUSY, "the process has the mutex");
        FOUND_IT_TAKEN.fetch_add(1, Ordering::SeqCst);
        for time in 0..TIMES {
            right(libc::pthread_mutex_lock(mutex), "lock");
            let before = (&raw const SUM).read_volatile();
            if time == 0 {
                must(libc::sched_yield());
            }
            (&raw mut SUM).write_volatile(before + 1);
            right(libc::pthread_mutex_unlock(mutex), "unlock");
        }
    }
    null_mut()
}
/// What the threads have added before the mutex was free, and in all.
fn round() -> [usize; 2] {
    let mutex = &raw mut MUTEX;
    FOUND_IT_TAKEN.store(0, Ordering::SeqCst);
    // SAFETY: as above, and `threads` has what `pthread_create` puts there.
    unsafe {
        right(libc::pthread_mutex_lock(mutex), "the first lock");
        (&raw mut SUM).write_volatile(0);
        let mut threads: [libc::pthread_t; THREADS] = std::mem::zeroed();
        for thread in &mut threads {
            right(
                libc::pthread_create(thread, null(), adds, null_mut()),
                "pthread_create",
            );
        }
        while FOUND_IT_TAKEN.load(Ordering::SeqCst) < THREADS {
            must(libc::sched_yield());
        }
        let too_early = (&raw const SUM).read_volatile();
        right(libc::pthread_mutex_unlock(mutex), "the first unlock");
        for thread in threads {
            right(libc::pthread_join(thread, null_mut()), "pthread_join");
        }
        [too_early, (&raw const SUM).read_volatile()]
    }
}

fn main() {
    let count = env::args().nth(1).expect("how many rounds?");
    let count: usize = count.parse().expect("a number");
    let rounds = (0..count).map(|n| (n, round()));
    let mut wrong = rounds.filter(|(_, sums)| *sums != [0, THREADS * TIMES]);
    let first = wrong.next();
    let wrong = wrong.count() + usize::from(first.is_some());
    report!(rounds = count, wrong = wrong);
    if let Some((n, [too_early, sum])) = first {
        report!(first_wrong = n, too_early = too_early, sum = sum);
    }
}
