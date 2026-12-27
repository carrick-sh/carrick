#![no_std]
#![no_main]

//! `FUTEX_WAIT_BITSET` without a time and with all bits set (`FUTEX_BITSET_MATCH_ANY`), with `FUTEX_CLOCK_REALTIME` or without, and
//! private or not. glibc's `pthread_join` and condition variables ask for those four forms, and abort if the kernel answers ENOSYS.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WAIT_BITSET: u64 = 9;
const WAKE: u64 = 1;
const PRIVATE: u64 = 128;
const CLOCK_REALTIME: u64 = 256;
const ALL_BITS: u64 = u32::MAX as u64;
const EAGAIN: i64 = -11;

static WORD: AtomicU32 = AtomicU32::new(0);
static SECOND: AtomicU32 = AtomicU32::new(0);
static OP: AtomicU32 = AtomicU32::new(0);

#[track_caller]
fn wait_bitset(word: &AtomicU32, op: u64, expected: u32) -> i64 {
    call(
        FUTEX,
        [&raw const *word as u64, op, expected.into(), 0, 0, ALL_BITS],
    )
}

extern "C" fn sleeper(_: u64) {
    let op = u64::from(OP.load(Ordering::Acquire));
    loop {
        if WORD.load(Ordering::Acquire) == 1 {
            break;
        }
        let answer = wait_bitset(&WORD, op, 0);
        if answer != 0 && answer != EAGAIN {
            stop(b"  wait_bitset failed: ", answer)
        }
    }
    leave(0)
}

#[track_caller]
fn join_with_bitset(number: &AtomicU32) {
    loop {
        let now = number.load(Ordering::Acquire);
        if now == 0 {
            return;
        }
        let answer = wait_bitset(number, WAIT_BITSET | CLOCK_REALTIME, now);
        if answer != 0 && answer != EAGAIN {
            stop(b"  join failed: ", answer)
        }
    }
}

fn check(words: &[u8], wait_op: u64, wake_op: u64) {
    title(words);
    WORD.store(0, Ordering::Release);
    say(b"  another value ", wait_bitset(&WORD, wait_op, 1));
    OP.store(wait_op as u32, Ordering::Release);
    let flags = A_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    let number = &raw const SECOND as u64;
    let _id = must(clone_does(flags, [number, number, 0], sleeper, 0));
    WORD.store(1, Ordering::Release);
    let _woken = must(call(FUTEX, [&raw const WORD as u64, wake_op, 1]));
    join_with_bitset(&SECOND);
    say(b"  joined ", SECOND.load(Ordering::Acquire).into());
}

fn main(_: Start) {
    check(b"WAIT_BITSET", WAIT_BITSET, WAKE);
    check(
        b"WAIT_BITSET | PRIVATE",
        WAIT_BITSET | PRIVATE,
        WAKE | PRIVATE,
    );
    check(
        b"WAIT_BITSET | CLOCK_REALTIME",
        WAIT_BITSET | CLOCK_REALTIME,
        WAKE,
    );
    check(
        b"WAIT_BITSET | PRIVATE | CLOCK_REALTIME",
        WAIT_BITSET | PRIVATE | CLOCK_REALTIME,
        WAKE | PRIVATE,
    );
    title(b"bad addresses");
    let at = &raw const WORD as u64;
    say(
        b"  unaligned ",
        call(FUTEX, [at + 1, WAIT_BITSET | PRIVATE, 0, 0, 0, ALL_BITS]),
    );
    say(
        b"  null ",
        call(FUTEX, [0, WAIT_BITSET | PRIVATE, 0, 0, 0, ALL_BITS]),
    );
    say(
        b"  kernel ",
        call(FUTEX, [KERNELS, WAIT_BITSET | PRIVATE, 0, 0, 0, ALL_BITS]),
    );
}
