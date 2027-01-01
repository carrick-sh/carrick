//! Diagnostic: does FUTEX_WAKE on a freshly-mapped MAP_SHARED file return
//! 0 (clean — no waiters), or does it return phantom waiter counts?
//!
//! If the wake returns N > 0 even when no FUTEX_WAIT has ever been called
//! on this brand-new page, the kernel is leaking __ulock entries across
//! unrelated mappings — which would explain LTP pause01's `waked == 1`
//! check looping forever.

#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice6/mod.rs"]
mod slice6;

use futex::wake;
use slice6::*;
use std::sync::atomic::AtomicU32;

fn main() {
    let path = at("carrick_futexghost");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let word = unsafe { &*there.cast::<AtomicU32>() };
    // Nobody has ever waited for it.
    println!("wake_pre_fork={}", wake(word, i32::MAX));
    let child = in_a_child(|| wake(word, i32::MAX) as i32);
    println!("wake_in_child={}", how(child));
    println!("wake_post_fork={}", wake(word, i32::MAX));
    unmap(there, page());
    close(file);
    remove(&path);
}
