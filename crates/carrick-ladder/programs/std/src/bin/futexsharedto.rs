//! Minimal probe: does a SHARED (cross-process) FUTEX_WAIT with a RELATIVE
//! timeout actually time out? A `FUTEX_WAIT` on a matching word that nothing
//! wakes must return ETIMEDOUT after ~the requested interval. Uses the SHARED
//! path (no FUTEX_PRIVATE_FLAG) on a `MAP_SHARED` file word — the path carrick
//! routes through Darwin os_sync. Deterministic booleans only.

#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice6/mod.rs"]
mod slice6;

use futex::wait_for;
use slice6::*;
use std::{
    sync::atomic::AtomicU32,
    time::{Duration, Instant},
};

const TIME: Duration = Duration::from_millis(100);

fn main() {
    let path = at("fto.bin");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let word = unsafe { &*there.cast::<AtomicU32>() };
    let time = libc::timespec {
        tv_sec: 0,
        tv_nsec: TIME.subsec_nanos().into(),
    };
    // The word is 0, so it sleeps, and nobody wakes it.
    let begins = Instant::now();
    let answer = wait_for(word, 0, Some(time));
    let took = begins.elapsed();
    println!("timed_out={}", answer == Err(libc::ETIMEDOUT));
    println!("slept_for_all_of_it={}", took >= TIME);
    // It isn't 1, so nobody sleeps.
    let answer = wait_for(word, 1, Some(time));
    println!("other_word_eagain={}", answer == Err(libc::EAGAIN));
    unmap(there, page());
    close(file);
    remove(&path);
}
