#![no_std]
#![no_main]

//! What Linux says about non-stream `socketpair(AF_UNIX, ...)` types (`SOCK_DGRAM` = 2,
//! `SOCK_RAW` = 3, `SOCK_SEQPACKET` = 5), split out of `unix_pair` because N5b builds only
//! `SOCK_STREAM` (#5840, slice 7).

mod shared;
use shared::*;

const SOCKETPAIR: u64 = number(53, 199);
const AF_UNIX: u64 = 1;

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    title(b"AF_UNIX non-stream types");
    let mut fds = [0i32; 2];
    for ty in [2u64, 3, 5] {
        let rc = call(SOCKETPAIR, [AF_UNIX, ty, 0, fds.as_mut_ptr() as u64]);
        say(b"  AF_UNIX type ", ty as i64);
        say(b"    rc ", rc);
        if rc == 0 {
            must(call(CLOSE, [fds[0] as u64]));
            must(call(CLOSE, [fds[1] as u64]));
        }
    }
}
