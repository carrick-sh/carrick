#![no_std]
#![no_main]

//! The other program of `by_turns`, which starts it. It answers each number by its own rule, until nobody gives it any more.

mod shared;
use shared::*;

const NUMBERS: Reader = Reader(10);
const ANSWERS: Writer = Writer(11);

/// At its address `by_turns` has other code.
#[inline(never)]
fn rule(number: i64) -> i64 {
    core::hint::black_box(number) * 7 + 3
}

fn main(_: Start) {
    let mut number = 0i64;
    let at = &raw mut number as u64;
    while must(call(READ, [NUMBERS.0, at, 8])) == 8 {
        // SAFETY: the kernel has written it.
        ANSWERS.give(rule(unsafe { (&raw const number).read_volatile() }))
    }
}
