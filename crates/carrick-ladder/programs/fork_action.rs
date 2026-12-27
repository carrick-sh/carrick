#![no_std]
#![no_main]

//! A `fork` while a sibling writes a word in private memory and then calls `rt_sigaction` and
//! `prlimit64`. A child must never get the new signal action or the new resource limit without
//! the word that was written before it.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_cpus;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_meet::*;
use shared_signals::*;

/// So many forks have to happen while the sibling moves on.
const FORKS: u64 = 40;
/// Enough private pages that a fork takes time beside the sibling.
const PAGES: usize = 256;
const LEN: usize = PAGES * PAGE;
/// getrlimit(2): `RLIMIT_RSS`.
const RLIMIT_RSS: u64 = 5;
/// Above `SIGKILL` (9) and `SIGSTOP` (19), which Linux strips from `sa_mask`.
const SHIFT: u32 = 20;
const MASK_BITS: u64 = (1u64 << (64 - SHIFT)) - 1;

static BEFORE_ACTION: AtomicU64 = AtomicU64::new(0);
static BEFORE_LIMIT: AtomicU64 = AtomicU64::new(0);
static ROUNDS: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicU64 = AtomicU64::new(0);

extern "C" fn updates(_: u64) {
    takes_cpu(1);
    let mut n: u64 = 0;
    while STOP.load(Ordering::SeqCst) == 0 {
        n = (n + 1) & MASK_BITS;
        if n == 0 {
            n = 1;
        }
        BEFORE_ACTION.store(n, Ordering::SeqCst);
        let action = Action {
            handler: 0,
            flags: 0,
            restorer: 0,
            mask: n << SHIFT,
        };
        must(call(
            RT_SIGACTION,
            [SIGUSR1, &raw const action as u64, 0, 8],
        ));

        BEFORE_LIMIT.store(n, Ordering::SeqCst);
        let lim = [n, u64::MAX];
        must(call(PRLIMIT64, [0, RLIMIT_RSS, &raw const lim as u64, 0]));

        ROUNDS.fetch_add(1, Ordering::SeqCst);
    }
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [0, LEN as u64, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let base = must(call(MMAP, args));
    for page in 0..PAGES {
        // SAFETY: `base..base + LEN` is a writable private mapping for the life of the program.
        unsafe { *((base as usize + page * PAGE) as *mut u8) = 1 };
    }

    let sibling = Thread::new(updates, 0);
    title(b"a sibling sets a signal action and a limit behind a word, and the first thread forks again and again");
    let (mut action_newer, mut limit_newer) = (0i64, 0i64);
    let mut forks = || {
        let at_first = ROUNDS.load(Ordering::SeqCst);
        let child = fork();
        if child == 0 {
            let mut old = Action::UNKNOWN;
            must(call(RT_SIGACTION, [SIGUSR1, 0, &raw mut old as u64, 8]));
            let seen_action = old.mask >> SHIFT;
            let before_action = BEFORE_ACTION.load(Ordering::SeqCst);

            let mut lim = [0u64; 2];
            must(call(PRLIMIT64, [0, RLIMIT_RSS, 0, &raw mut lim as u64]));
            let seen_limit = lim[0];
            let before_limit = BEFORE_LIMIT.load(Ordering::SeqCst);

            let torn_action = seen_action > before_action;
            let torn_limit = seen_limit != u64::MAX && seen_limit > before_limit;
            exit(10 + u64::from(torn_action) + 2 * u64::from(torn_limit))
        }
        let has_met = ROUNDS.load(Ordering::SeqCst) != at_first;
        let end = end_of(child);
        let says = (end >> 8).wrapping_sub(10);
        if says > 3 || end & 0xff != 0 {
            stop(b"  a child has ended with the status ", end.into())
        }
        action_newer += i64::from(says & 1 != 0);
        limit_newer += i64::from(says & 2 != 0);
        has_met.into()
    };
    until_met(FORKS, 5, |_| on_its_cpu(&mut forks));
    STOP.store(1, Ordering::SeqCst);
    sibling.join();
    say(
        b"  so many children had a newer action than memory ",
        action_newer,
    );
    say(
        b"  so many children had a newer limit than memory ",
        limit_newer,
    );
    exit(0)
}
