//! Cross-process FUTEX_WAKE reliability probe (lost-wake detector).
//!
//! Two processes ping-pong a `turn` flag in a `MAP_SHARED` file word using the
//! SHARED (cross-process, no `FUTEX_PRIVATE_FLAG`) futex path — exactly what
//! carrick routes through Darwin `os_sync`/`__ulock`. On real Linux a
//! `FUTEX_WAKE` always reaches a parked `FUTEX_WAIT`, so no waiter ever blocks to
//! its timeout: `no_lost_wake=true`. A dropped cross-process wake makes a
//! waiter block until its 2s timeout while the peer has ALREADY advanced the
//! flag — that mismatch (ETIMEDOUT yet the word moved) is the lost wake.
//!
//! Deterministic output (booleans only). Runs under `--fs host` so the
//! `MAP_SHARED` file becomes a real host `MAP_SHARED` (the inter-process
//! rendezvous carrick keys `__ulock` on). run-elf's rootfs is empty, so we
//! mkdir /tmp + create the backing file ourselves.

#[path = "../slice6/futex.rs"]
mod futex;
#[path = "../slice6/mod.rs"]
mod slice6;

use futex::{wait_while, wake};
use slice6::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

const ROUNDS: u32 = 5000;
/// Whose turn it is.
const PARENT: u32 = 0;
const CHILD: u32 = 1;
const OVER: u32 = 2;

/// Waits for one's turn, and says whether it has come. Nobody counts the time: if a wake gets lost, both wait for ever.
fn has(turn: &AtomicU32, mine: u32) -> bool {
    loop {
        match turn.load(SeqCst) {
            OVER => return false,
            whose if whose == mine => return true,
            other => wait_while(turn, other),
        }
    }
}
fn give(turn: &AtomicU32, to: u32) {
    turn.store(to, SeqCst);
    wake(turn, 1);
}
fn main() {
    let path = at("futex_pp.bin");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let [turn, rounds] = unsafe { &*there.cast::<[AtomicU32; 2]>() };
    let child = must(unsafe { libc::fork() });
    if child == 0 {
        while has(turn, CHILD) {
            rounds.fetch_add(1, SeqCst);
            give(turn, PARENT);
        }
        unsafe { libc::_exit(0) }
    }
    for _ in 0..ROUNDS {
        give(turn, CHILD);
        has(turn, PARENT);
    }
    give(turn, OVER);
    let child = unsafe { conformance_probes::Child::of(child).ended() };
    println!("child={}", how(child));
    println!("rounds={}", rounds.load(SeqCst));
    unmap(there, page());
    close(file);
    remove(&path);
}
