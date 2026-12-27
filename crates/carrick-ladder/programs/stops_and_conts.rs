#![no_std]
#![no_main]

//! Signals that take each other back: signal(7) and sigaction(2) say that a stop signal takes away a SIGCONT that waits, and SIGCONT the
//! stop signals. Question for real Linux: does that reach what waits for one thread alone, and does a newer signal of the same kind leave
//! the older one there?
//!
//! Two threads hold all of them back, so nothing stops, and each says what waits.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGTSTP: u64 = 20;
const SIGTTIN: u64 = 21;
const THESE: [u64; 3] = [SIGCONT, SIGTSTP, SIGTTIN];
const WAIT: u64 = 0;
const WAKE: u64 = 1;
const EAGAIN: i64 = -11;

/// Whose turn it is. It's even if the first thread goes on, and odd if the second one says what waits for it.
static TURN: AtomicU32 = AtomicU32::new(0);
static WAITS: AtomicU64 = AtomicU64::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);

/// Sleeps as long as the word is this.
fn sleeps_at(word: &AtomicU32, is: u32) {
    while word.load(Ordering::Acquire) == is {
        let answer = call(FUTEX, [&raw const *word as u64, WAIT, is.into(), 0]);
        if answer != 0 && answer != EAGAIN {
            stop(b"futex wait failed: ", answer)
        }
    }
}
fn next_turn() {
    TURN.fetch_add(1, Ordering::AcqRel);
    must(call(FUTEX, [&raw const TURN as u64, WAKE, 1]));
}
fn waits() -> u64 {
    let mut set = 0u64;
    must(call(RT_SIGPENDING, [&raw mut set as u64, SET_LEN]));
    set
}
/// With 1 it ends.
static ENOUGH: AtomicU32 = AtomicU32::new(0);
extern "C" fn second(_: u64) {
    let mut turn = 0;
    loop {
        sleeps_at(&TURN, turn);
        if ENOUGH.load(Ordering::Acquire) != 0 {
            leave(0)
        }
        WAITS.store(waits(), Ordering::Release);
        next_turn();
        turn += 2
    }
}
/// What waits for each of them now. Then all of it is gone.
fn both_say() {
    say_set(b"  for the first ", waits());
    let turn = TURN.load(Ordering::Acquire);
    next_turn();
    sleeps_at(&TURN, turn + 1);
    say_set(b"  for the second ", WAITS.load(Ordering::Acquire));
    for signal in THESE {
        Action::plain(IGNORE).set(signal);
        Action::plain(DEFAULT).set(signal);
    }
    say(b"  ignored once, still there ", waits() as i64)
}

fn main(_: Start) {
    block_only(THESE.into_iter().map(only).sum());
    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    let number = &raw const SECOND as u64;
    let it = must(clone_does(flags, [number, number, 0], second, 0));
    let me = must(call(GETPID, []));
    let to = |thread: u64, signal: u64| must(call(TGKILL, [me, thread, signal]));
    let to_all = |signal: u64| must(call(KILL, [me, signal]));

    title(b"SIGTSTP and then SIGTTIN to the second");
    to(it, SIGTSTP);
    to(it, SIGTTIN);
    both_say();
    title(b"SIGCONT to the second and then to the first");
    to(it, SIGCONT);
    to(me, SIGCONT);
    both_say();
    title(b"SIGTSTP to the second, and then SIGCONT to the first");
    to(it, SIGTSTP);
    to(me, SIGCONT);
    both_say();
    title(b"SIGCONT to both, and then SIGTTIN to the process");
    to(me, SIGCONT);
    to(it, SIGCONT);
    to_all(SIGTTIN);
    both_say();
    title(b"SIGTSTP to the second, SIGCONT to the first, SIGTTIN to the second");
    to(it, SIGTSTP);
    to(me, SIGCONT);
    to(it, SIGTTIN);
    both_say();
    title(b"SIGTSTP and SIGTTIN to the process, and then SIGCONT to the second");
    to_all(SIGTSTP);
    to_all(SIGTTIN);
    to(it, SIGCONT);
    both_say();

    ENOUGH.store(1, Ordering::Release);
    next_turn();
    let alive = SECOND.load(Ordering::Acquire);
    if alive != 0 {
        sleeps_at(&SECOND, alive)
    }
}
