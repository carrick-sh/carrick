#![no_std]
#![no_main]

//! Calls `sendmsg` on its standard output. That is a pipe, so it hears ENOTSOCK: sendmsg(2). `refuses` makes this call for itself, and
//! still has to hear and refuse the one of a program.

mod shared;
use shared::*;

// Not in `shared`: a line more there gives every other program new bytes.
const SENDMSG: u64 = if cfg!(target_arch = "x86_64") {
    46
} else {
    211
};

fn main(_: Start) {
    say(b"sendmsg answers ", call(SENDMSG, [1]))
}
