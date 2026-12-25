#![no_std]
#![no_main]

//! Who a process is: getuid(2) and getgid(2), and setuid(2) and setgid(2) as far as they change nothing. As everywhere in a container,
//! that is root. What comes of becoming somebody else, nobody asks here.

mod shared;
use shared::*;

const GETUID: u64 = number(102, 174);
const GETGID: u64 = number(104, 176);
const SETUID: u64 = number(105, 146);
const SETGID: u64 = number(106, 144);
const GETEUID: u64 = number(107, 175);
const GETEGID: u64 = number(108, 177);
/// The largest number, as a C program writes it. No user has it, and no group.
const MINUS_1: u64 = 0xffff_ffff;

fn who() {
    for (words, ask) in [
        (&b"  its user "[..], GETUID),
        (b"  whose rights it has ", GETEUID),
        (b"  its group ", GETGID),
        (b"  the group whose rights it has ", GETEGID),
    ] {
        say(words, call(ask, []));
    }
}
fn asks() {
    title(b"a program of root");
    who();
    // They have no arguments.
    let anything = [NOWHERE, u64::MAX, KERNELS, 1, NOBODY, HIGH];
    let all = [GETUID, GETEUID, GETGID, GETEGID].map(|ask| call(ask, anything));
    let same = all == [GETUID, GETEUID, GETGID, GETEGID].map(|ask| call(ask, []));
    say(b"  the same with anything in the registers ", same.into());
}
fn becomes_itself() {
    for (words, set) in [(&b"setuid"[..], SETUID), (b"setgid", SETGID)] {
        title(words);
        say(b"  root again ", call(set, [0]));
        say(
            b"  with anything in the other registers ",
            call(set, [0, u64::MAX, NOWHERE, KERNELS, 1, HIGH]),
        );
        say(b"  only the low half counts ", call(set, [HIGH]));
        say(b"  the largest number of 32 bits ", call(set, [MINUS_1]));
        say(b"  the largest number ", call(set, [u64::MAX]));
        say(
            b"  the largest number of 32 bits, and 1 above it ",
            call(set, [HIGH | MINUS_1]),
        );
    }
    title(b"after all that");
    who();
}
/// fork(2) doesn't name them among what a child has of its own.
fn a_child() {
    title(b"a child");
    let child = fork();
    if child == 0 {
        who();
        say(b"  setuid ", call(SETUID, [0]));
        say(b"  setgid ", call(SETGID, [0]));
        exit(0)
    }
    ended(child, 0);
}

fn main(_: Start) {
    asks();
    becomes_itself();
    a_child();
}
