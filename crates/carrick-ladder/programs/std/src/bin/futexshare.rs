//! Cross-process futex probe. A parent and a forked child rendezvous on a
//! FUTEX word living in a `MAP_SHARED` file mapping — the shape LTP's
//! `tst_checkpoint` uses everywhere for parent↔child sync. The child blocks in
//! `FUTEX_WAIT` (no timeout) until the parent flips the word and `FUTEX_WAKE`s
//! it. On macOS carrick must bridge this across processes via `__ulock`
//! (parking-lot is per-process), so this is the regression guard for that path.
//!
//! Deterministic: prints a single boolean. The parent bounds its wait (~3s,
//! retrying the wake) so a broken cross-process wake yields `false` instead of
//! hanging the harness.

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
    let path = at("carrick_futexshare_ipc");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let word = unsafe { &*there.cast::<AtomicU32>() };
    let (number, child) = beside(|| {
        // It maps the same place of the file at an address of its own. That is still the same word.
        let mine = map(file, 0, page(), both, libc::MAP_SHARED);
        let word = unsafe { &*mine.cast::<AtomicU32>() };
        while word.load(SeqCst) == 0 {
            wait_while(word, 0);
        }
        if mine == there { 1 } else { 0 }
    });
    until_it_sleeps(number, number);
    word.store(1, SeqCst);
    println!("woken={}", wake(word, i32::MAX));
    println!("child={}", how(unsafe { child.ended() }));
    unmap(there, page());
    close(file);
    remove(&path);
}
