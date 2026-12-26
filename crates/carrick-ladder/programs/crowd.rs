#![no_std]
#![no_main]

//! A crowd at one futex: a thousand threads sleep there, and one call wakes them all. futex(2) says that FUTEX_WAKE wakes as many as
//! it's told, and answers how many those were.
//!
//! First each of them goes back to sleep at once, at the same number, while the call may still be waking others. The page doesn't say
//! that nobody is woken twice by one call then, and a kernel that wakes a crowd in portions could do so for ever. Then they are woken
//! once more, and all of them end at once.

mod shared;
mod shared_futex;
mod shared_signals;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use shared::*;
use shared_futex::*;
use shared_signals::*;

const CROWD: usize = 1000;
const TIMES: usize = 2;
/// They sleep here, and it's always 0. So whoever comes sleeps.
static HERE: AtomicU32 = AtomicU32::new(0);
/// So many calls have come back, the first ones and the second ones.
static BACK: [AtomicU64; TIMES] = [const { AtomicU64::new(0) }; TIMES];
/// So many of them said something else than 0.
static OTHERWISE: AtomicU64 = AtomicU64::new(0);

fn here() -> u64 {
    &raw const HERE as u64
}
extern "C" fn sleeps(_: u64) {
    const WAIT: u64 = 0;
    for back in &BACK {
        if call(FUTEX, [here(), WAIT | PRIVATE, 0]) != 0 {
            OTHERWISE.fetch_add(1, Ordering::SeqCst);
        }
        back.fetch_add(1, Ordering::SeqCst);
    }
}
fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    let all_sleep = || until(|| must(sleep_at(here(), PRIVATE)) == CROWD as u64);
    let so_many = |words: &[u8], which: &AtomicU64| say(words, which.load(Ordering::SeqCst) as i64);

    title(b"a thousand threads sleep at one number");
    let crowd = core::array::from_fn::<_, CROWD, _>(|_| Thread::new(sleeps, 0));
    all_sleep();
    say(b"  one call wakes ", wake(here(), PRIVATE, ALL));
    title(b"each of them goes back to sleep there");
    all_sleep();
    so_many(b"  so many were woken once ", &BACK[0]);
    so_many(b"  and twice ", &BACK[1]);
    say(b"  one call wakes ", wake(here(), PRIVATE, ALL));
    title(b"all of them end");
    crowd.into_iter().for_each(Thread::join);
    so_many(b"  so many were woken twice ", &BACK[1]);
    so_many(b"  so many calls said something else than 0 ", &OTHERWISE);
    say(b"  so many sleep there ", sleep_at(here(), PRIVATE));
}
