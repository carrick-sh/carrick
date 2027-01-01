//! Shared futex alias probe. Two futex words in the same `MAP_SHARED` page must
//! be independent wait keys: `FUTEX_WAKE(word_a, 1)` cannot consume the waiter
//! parked on `word_b`.

#[path = "../slice6/asleep.rs"]
mod asleep;
#[path = "../slice6/children.rs"]
mod children;
#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice5/sleeps.rs"]
mod sleeps;
#[path = "../slice6/mod.rs"]
mod slice6;

use asleep::{until_it_waits, waits};
use children::beside;
use futex::wake;
use slice6::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

fn main() {
    let path = at("carrick_futexsharedalias");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let [a, b, a_says, b_says] = unsafe { &*there.cast::<[AtomicU32; 4]>() };
    let sleeper = |word: &'static AtomicU32, says: &'static AtomicU32| {
        let (number, child) = beside(|| {
            waits(word, 0, says);
            0
        });
        until_it_waits(number, says);
        child
    };
    let (for_a, for_b) = (sleeper(a, a_says), sleeper(b, b_says));
    // All who wait for the one word are woken, and nobody who waits for its neighbour.
    a.store(1, SeqCst);
    println!("woken_at_a={}", wake(a, i32::MAX));
    println!("first={}", how(unsafe { for_a.ended() }));
    b.store(1, SeqCst);
    println!("woken_at_b={}", wake(b, i32::MAX));
    println!("second={}", how(unsafe { for_b.ended() }));
    unmap(there, page());
    close(file);
    remove(&path);
}
