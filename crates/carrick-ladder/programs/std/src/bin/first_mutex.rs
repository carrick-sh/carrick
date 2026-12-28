//! The first program with threads and a lock from a C library: four threads of musl's add to one number, 100,000 times each, and
//! have a mutex for it. It needs a stack and a thread pointer for each, masks of signals, and `futex` to wait and to wake. It isn't
//! linked with anything, so it needs no more than that.
//!
//! Its process has the mutex until all four have found it taken. After that each keeps it over a `sched_yield` now and then. So
//! somebody has to wait for it on every machine, however many CPUs that has.
//!
//! `first_mutex briefly` adds only 1,001 times in each thread. So a test can run it again and again, and it waits at the same places.

use conformance_probes::{must, report};
use std::{
    os::raw::c_void,
    ptr::{null, null_mut},
    sync::atomic::{AtomicUsize, Ordering},
};

const THREADS: usize = 4;
/// How often each thread adds.
static TIMES: AtomicUsize = AtomicUsize::new(100_000);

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
        for round in 0..TIMES.load(Ordering::SeqCst) {
            right(libc::pthread_mutex_lock(mutex), "lock");
            let before = (&raw const SUM).read_volatile();
            if round % 1000 == 0 {
                must(libc::sched_yield());
            }
            (&raw mut SUM).write_volatile(before + 1);
            right(libc::pthread_mutex_unlock(mutex), "unlock");
        }
    }
    null_mut()
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("briefly") {
        TIMES.store(1_001, Ordering::SeqCst)
    }
    let mutex = &raw mut MUTEX;
    // SAFETY: as above, and `threads` has what `pthread_create` puts there.
    unsafe {
        right(libc::pthread_mutex_lock(mutex), "the first lock");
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
        let nobody_was_in = (&raw const SUM).read_volatile() == 0;
        right(libc::pthread_mutex_unlock(mutex), "the first unlock");
        for thread in threads {
            right(libc::pthread_join(thread, null_mut()), "pthread_join");
        }
        report!(
            nobody_adds_before_the_mutex_is_free = nobody_was_in,
            sum = (&raw const SUM).read_volatile(),
        );
    }
}
