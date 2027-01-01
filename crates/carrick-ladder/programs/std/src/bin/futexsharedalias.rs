//! Shared futex alias probe. Two futex words in the same `MAP_SHARED` page must
//! be independent wait keys: `FUTEX_WAKE(word_a, 1)` cannot consume the waiter
//! parked on `word_b`.

#[path = "../slice6/children.rs"]
mod children;
#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice5/sleeps.rs"]
mod sleeps;
#[path = "../slice6/mod.rs"]
mod slice6;

use children::beside;
use futex::{wait_while, wake};
use sleeps::until_it_sleeps;
use slice6::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

fn main() {
    let path = at("carrick_futexsharedalias");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let [a, b] = unsafe { &*there.cast::<[AtomicU32; 2]>() };
    let waits = |word: &'static AtomicU32| {
        let (number, child) = beside(|| {
            while word.load(SeqCst) == 0 {
                wait_while(word, 0);
            }
            0
        });
        until_it_sleeps(number, number);
        child
    };
    let (for_a, for_b) = (waits(a), waits(b));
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
