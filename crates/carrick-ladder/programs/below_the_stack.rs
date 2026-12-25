#![no_std]
#![no_main]

//! mprotect(2) at the lower end of the first stack. PROT_GROWSDOWN goes "down to the beginning of a mapping that grows downward". The page
//! doesn't say what holds for a range that begins below that, where nothing is.
//!
//! On real Linux such a range begins with the stack. The stack doesn't grow, and nothing is there afterwards either. A range that has no
//! page of the stack finds nothing. It's all the same if the program has unmapped what is below its stack, where it has nothing anyway.
//!
//! Where the stack ends isn't said here: that depends on the machine, and on how much of the stack was needed.

mod shared;
use shared::*;

const NONE: u64 = 0;
const READ_ONLY: u64 = 1;
const READ_WRITE: u64 = 3;
const PROT_GROWSDOWN: u64 = 1 << 24;
const PROT_GROWSUP: u64 = 1 << 25;
const ONE: u64 = PAGE as u64;

/// So many pages, from so many below `end`.
fn mprotect(end: u64, below: u64, pages: u64, rights: u64) -> i64 {
    call(MPROTECT, [end - below * ONE, pages * ONE, rights])
}
/// The lowest page of this stack. All pages from there to this one are there, and the one below isn't. To give a page the rights that it
/// has changes nothing, and it's an error if a page isn't there.
fn lowest() -> u64 {
    let here = 0_u8;
    let here = &raw const here as u64 / ONE;
    // No stack is longer than 8 MiB.
    let (mut there, mut not_there) = (here, here - (16 << 20) / ONE);
    while there - not_there > 1 {
        let page = not_there + (there - not_there) / 2;
        let all = [page * ONE, (here + 1 - page) * ONE, READ_WRITE];
        if call(MPROTECT, all) == 0 {
            there = page
        } else {
            not_there = page
        }
    }
    there * ONE
}
/// 0 if a child can write there, and otherwise the signal that has ended it.
fn a_child_writes(at: u64) -> i64 {
    let child = fork();
    if child == 0 {
        // SAFETY: it's below all that anybody uses of this stack. If it isn't allowed, the child ends, as it should.
        unsafe { (at as *mut u8).write_volatile(1) }
        exit(0)
    }
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    (end_of(child) & !128).into()
}
fn asks(stack: u64) {
    for (words, rights) in [
        (&b"PROT_READ and PROT_WRITE"[..], READ_WRITE),
        (b"PROT_NONE", NONE),
        (b"PROT_READ and PROT_GROWSDOWN", READ_ONLY | PROT_GROWSDOWN),
        (b"PROT_NONE and PROT_GROWSDOWN", NONE | PROT_GROWSDOWN),
        (b"PROT_READ and PROT_GROWSUP", READ_ONLY | PROT_GROWSUP),
    ] {
        title(words);
        say(
            b"  the page below the stack ",
            mprotect(stack, 1, 1, rights),
        );
        say(b"  three pages below it ", mprotect(stack, 4, 3, rights));
        say(
            b"  four pages below it, and one of its own ",
            mprotect(stack, 4, 5, rights),
        );
        say(b"    a child writes to that one ", a_child_writes(stack));
        say(b"    and to the next ", a_child_writes(stack + ONE));
        must(mprotect(stack, 0, 1, READ_WRITE));
        say(b"  how far the stack has grown ", (stack - lowest()) as i64);
    }
}
fn main(_: Start) {
    no_core_dumps();
    let stack = lowest();
    title(b"BELOW A STACK");
    asks(stack);
    title(b"THE SAME, ONCE 1 MIB BELOW IT HAS BEEN UNMAPPED");
    const MIB: u64 = 1 << 20;
    must(call(MUNMAP, [stack - MIB, MIB]));
    asks(stack);
    title(b"A PAGE OF ITS OWN, THREE BELOW THE STACK");
    const PRIVATE_ANONYMOUS_FIXED: u64 = 0x32;
    let own = [stack - 3 * ONE, ONE, READ_WRITE, PRIVATE_ANONYMOUS_FIXED];
    let [at, len, rights, how] = own;
    must(call(MMAP, [at, len, rights, how, u64::MAX, 0]));
    let down = READ_WRITE | PROT_GROWSDOWN;
    say(
        b"  PROT_GROWSDOWN, from below that page on ",
        mprotect(stack, 4, 5, down),
    );
    say(b"  and from above it ", mprotect(stack, 2, 3, down));
    say(
        b"  only the hole below that page ",
        mprotect(stack, 4, 1, down),
    );
}
