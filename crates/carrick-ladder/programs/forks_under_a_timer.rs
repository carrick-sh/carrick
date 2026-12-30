#![no_std]
#![no_main]

//! setitimer(2) (`ITIMER_PROF` at 1 ms) beside `fork(2)` of a parent with many written pages:
//! verifies that `ITIMER_PROF` hits while `fork(2)` is in progress, the fork still commits,
//! and the `SIGPROF` handler runs on return from `fork(2)`.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MADVISE: u64 = number(28, 233);
const SETITIMER: u64 = number(38, 103);
const WAIT4: u64 = number(61, 260);
const MADV_NOHUGEPAGE: u64 = 15;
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
    // 16384 written pages (64 MiB) so copying the page tables during fork(2) takes enough
    // kernel CPU time to reliably overlap with the 1 ms ITIMER_PROF tick.
    const PAGES: usize = 16384;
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
    must(call(
        MADVISE,
        [buf as u64, (PAGES * PAGE) as u64, MADV_NOHUGEPAGE],
    ));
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
    let mut during_fork = 0u64;
    while during_fork < 3 && forks < 2048 {
        let before = PROF_HITS.load(Ordering::Relaxed);
        let child = fork();
        if child == 0 {
            exit(0);
        }
        let after = PROF_HITS.load(Ordering::Relaxed);
        if after > before {
            during_fork += 1;
        }
        reap(child);
        forks += 1;
    }

    let disarm: [i64; 4] = [0, 0, 0, 0];
    must(call(SETITIMER, [ITIMER_PROF, &raw const disarm as u64, 0]));

    if during_fork < 3 {
        stop(b"timer did not hit during fork", during_fork as i64);
    }

    title(b"forks_under_a_timer");
    say(b"  all_forks_ok ", 1);
    say(b"  hit_during_fork ", 1);
    exit(0);
}
