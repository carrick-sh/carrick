#![no_std]
#![no_main]

//! setitimer(2) (`ITIMER_PROF` at 1 ms) beside repeated `fork(2)`:
//! a fork under a 1 ms profiling timer completes and its `SIGPROF` handler runs.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SETITIMER: u64 = number(38, 103);
const WAIT4: u64 = number(61, 260);
const ITIMER_PROF: u64 = 2;
const SIGPROF: u64 = 27;

static PROF_HITS: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_prof(_: i32, _: *const Info, _: u64) {
    PROF_HITS.fetch_add(1, Ordering::Relaxed);
}

fn reap(child: u64) {
    let mut status = 0i32;
    loop {
        let r = call(WAIT4, [child, &raw mut status as u64, 0, 0]);
        if r == -4 {
            continue;
        }
        if r != child as i64 {
            stop(b"wait4 unexpected", r);
        }
        if status != 0 {
            stop(b"child status nonzero", i64::from(status));
        }
        return;
    }
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const PAGES: usize = 16;
    let buf = must(call(
        MMAP,
        [
            0,
            (PAGES * PAGE) as u64,
            READ_WRITE,
            PRIVATE_ANONYMOUS,
            u64::MAX,
            0,
        ],
    )) as *mut u8;
    for i in 0..PAGES {
        // SAFETY: `buf` is a valid `PAGES * PAGE`-byte RW anonymous mapping.
        unsafe { buf.add(i * PAGE).write_volatile(i as u8) };
    }

    let act = Action {
        handler: on_prof as *const () as u64,
        ..Action::heard(0)
    };
    act.set(SIGPROF);

    let one_ms: [i64; 4] = [0, 1000, 0, 1000];
    must(call(SETITIMER, [ITIMER_PROF, &raw const one_ms as u64, 0]));

    let mut forks = 0u64;
    while forks < 32 || (PROF_HITS.load(Ordering::Relaxed) == 0 && forks < 512) {
        let child = fork();
        if child == 0 {
            // SAFETY: child inherits the RW mapping.
            unsafe { buf.write_volatile(1) };
            exit(0);
        }
        reap(child);
        forks += 1;
        // Burn a small amount of CPU if SIGPROF has not fired yet so the 1 ms ITIMER_PROF fires.
        if PROF_HITS.load(Ordering::Relaxed) == 0 {
            for k in 0..50_000u32 {
                core::hint::black_box(k);
            }
        }
    }

    let disarm: [i64; 4] = [0, 0, 0, 0];
    must(call(SETITIMER, [ITIMER_PROF, &raw const disarm as u64, 0]));

    title(b"forks_under_a_timer");
    say(b"  all_forks_ok ", 1);
    say(
        b"  prof_fired ",
        i64::from(PROF_HITS.load(Ordering::Relaxed) > 0),
    );
    exit(0);
}
