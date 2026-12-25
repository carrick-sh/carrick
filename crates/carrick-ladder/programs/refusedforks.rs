#![no_std]
#![no_main]

//! Which number does the next child get after a fork that was refused? fork(2) has ENOMEM and leaves that open. Real Linux says it.
//!
//! The fork is refused because the program has been promised more memory than there is: two halves, each by itself, that are one
//! mapping now. It touches none of it. Nobody else may make a process meanwhile, so this needs a container of its own.

mod shared;
use shared::*;

const MUNMAP: u64 = number(11, 215);
const NONE: u64 = 0;
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const SIGCHLD: u64 = 17;

fn map(length: u64, rights: u64) -> i64 {
    call(MMAP, [0, length, rights, PRIVATE_ANONYMOUS, u64::MAX, 0])
}
/// The child ends at once.
fn fork() -> i64 {
    let child = call(CLONE, [SIGCHLD]);
    if child == 0 {
        exit(0)
    }
    child
}
/// The number of one that has come and gone.
fn child() -> u64 {
    let child = must(fork());
    must(call(WAIT4, [child]));
    child
}
/// The most that one mapping to write to may have here. It tries half as much each time.
fn most() -> u64 {
    let mut length = 1 << 45;
    loop {
        let place = map(length, READ_WRITE);
        if place > 0 {
            must(call(MUNMAP, [place as u64, length]));
            return length;
        }
        if length == PAGE as u64 {
            stop(b"not even a page is promised: ", place)
        }
        length /= 2
    }
}

pub fn main(_: Start) {
    let before = child();
    let half = most();
    let place = must(map(2 * half, NONE));
    for start in [place, place + half] {
        must(call(MPROTECT, [start, half, READ_WRITE]));
    }
    say(b"a fork is refused ", fork());
    say(b"  and once more ", fork());
    must(call(MUNMAP, [place, 2 * half]));
    let more = child() - before;
    say(b"the next child's number is higher by ", more as i64);
}
