#![no_std]
#![no_main]

//! futex(2), FUTEX_WAKE and nothing else, for a number that nobody waits on. The C library asks for it in programs with a single thread
//! too, whenever something has been done that is done only once. It ends a program that hears any other mistake than those that the page
//! has. `futex` asks who is woken if somebody waits.
//!
//! The page doesn't say which mistake wins, nor that a number that only one process has isn't looked at. One answer of Linux's isn't here,
//! because carrick gives another one: `docs/linux.md`, "A wake where nobody can write".

mod shared;
use shared::*;

const FUTEX: u64 = number(202, 98);
const MMAP: u64 = number(9, 222);
const WAKE: u64 = 1;
const PRIVATE: u64 = 128;
const EVERYBODY: u64 = i32::MAX as u64;
const VALUE: u32 = 7;

/// Beside each other, and the first is at a multiple of 8.
#[repr(align(8))]
struct Words([u32; 2]);
static WORDS: Words = Words([VALUE; 2]);

fn wake(operation: u64, at: u64) -> i64 {
    call(FUTEX, [at, operation, EVERYBODY])
}
/// A page of its own that nobody has touched, with these rights.
fn page(rights: u64) -> u64 {
    const PRIVATE_ZEROS: u64 = 0x22;
    must(call(
        MMAP,
        [0, PAGE as u64, rights, PRIVATE_ZEROS, u64::MAX, 0],
    ))
}
fn how_many(operation: u64) {
    let at = &raw const WORDS as u64;
    let some = |count: u64| call(FUTEX, [at, operation, count]);
    say(b"  everybody ", some(EVERYBODY));
    say(b"  one ", some(1));
    say(b"  nobody ", some(0));
    say(b"  fewer than nobody ", some(u32::MAX.into()));
    say(b"  one, and more in the upper half ", some(HIGH | 1));
    say(
        b"  the upper half of the operation says something ",
        wake(HIGH | operation, at),
    );
    say(
        b"  the other three arguments are nonsense ",
        call(
            FUTEX,
            [at, operation, EVERYBODY, NOWHERE, KERNELS + 1, u64::MAX],
        ),
    );
    let same = core::hint::black_box(&WORDS).0 == [VALUE; 2];
    say(b"  the number is as before ", same.into());
}
fn where_it_is(operation: u64) {
    const NOTHING: u64 = 0;
    const READ_AND_WRITE: u64 = 3;
    let at = &raw const WORDS as u64;
    let its = |words, at| say(words, wake(operation, at));
    its(b"  at a multiple of 4 ", at + 4);
    its(b"  2 bytes behind that ", at + 2);
    its(b"  1 byte behind that ", at + 1);
    its(b"  at 0 ", 0);
    its(b"  at 1 ", 1);
    its(b"  nowhere ", NOWHERE);
    its(b"  nowhere, and 1 byte further ", NOWHERE + 1);
    its(b"  in the kernel's half ", KERNELS);
    its(b"  in the kernel's half, and 1 byte further ", KERNELS + 1);
    its(
        b"  where one may only read ",
        READ_ONLY.as_ptr() as u64 & !3,
    );
    its(
        b"  in a page that nobody has touched ",
        page(READ_AND_WRITE),
    );
    its(b"  in one where nobody may do anything ", page(NOTHING));
}

fn main(_: Start) {
    for (words, operation) in [
        (&b"numbers that all may have"[..], WAKE),
        (b"numbers of this process", WAKE | PRIVATE),
    ] {
        title(words);
        how_many(operation);
        title(b" and where it is");
        where_it_is(operation);
    }
}
