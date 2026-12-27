#![no_std]
#![no_main]

//! Question for real Linux: when the first thread holds back SIGCHLD or SIGWINCH under SIG_DFL and
//! a sibling lets them through, are they discarded once the sibling runs, while staying pending when
//! every thread holds them back?

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGWINCH: u64 = 28;
const WAIT: u64 = 0;
const WAKE: u64 = 1;
const PRIVATE: u64 = 128;
const EAGAIN: i64 = -11;

static PHASE: AtomicU32 = AtomicU32::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);

fn wait_until(word: &AtomicU32, want: u32) {
    loop {
        let now = word.load(Ordering::Acquire);
        if now == want {
            return;
        }
        let r = call(
            FUTEX,
            [&raw const *word as u64, WAIT | PRIVATE, now.into(), 0],
        );
        if r != 0 && r != EAGAIN {
            stop(b"futex wait failed: ", r)
        }
    }
}

fn advance(word: &AtomicU32, to: u32) {
    word.store(to, Ordering::Release);
    let _ = call(FUTEX, [&raw const *word as u64, WAKE | PRIVATE, 1]);
}

fn join(word: &AtomicU32) {
    loop {
        let now = word.load(Ordering::Acquire);
        if now == 0 {
            return;
        }
        let r = call(FUTEX, [&raw const *word as u64, WAIT, now.into(), 0]);
        if r != 0 && r != EAGAIN {
            stop(b"futex join failed: ", r)
        }
    }
}

fn pending() -> u64 {
    let mut set = 0u64;
    must(call(RT_SIGPENDING, [&raw mut set as u64, SET_LEN]));
    set
}

extern "C" fn sibling(_: u64) {
    block_only(NONE_AT_ALL);
    advance(&PHASE, 1);
    wait_until(&PHASE, 2);
    // Returning from futex to user space lets Linux discard any default-ignored signals.
    advance(&PHASE, 3);
    leave(0)
}

fn main(_: Start) {
    let pid = must(call(GETPID, [])) as u64;
    let both = only(SIGCHLD) | only(SIGWINCH);
    block_only(both);

    title(b"with sibling letting SIGCHLD and SIGWINCH through");
    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    let number = &raw const SECOND as u64;
    let _ = must(clone_does(flags, [number, number, 0], sibling, 0));
    wait_until(&PHASE, 1);
    must(call(KILL, [pid, SIGWINCH]));
    must(call(KILL, [pid, SIGCHLD]));
    advance(&PHASE, 2);
    wait_until(&PHASE, 3);
    join(&SECOND);
    let p = pending();
    say(b"  winch pending ", i64::from((p & only(SIGWINCH)) != 0));
    say(b"  chld pending ", i64::from((p & only(SIGCHLD)) != 0));

    title(b"alone blocking SIGWINCH");
    must(call(KILL, [pid, SIGWINCH]));
    let p2 = pending();
    say(b"  winch pending ", i64::from((p2 & only(SIGWINCH)) != 0));
}
