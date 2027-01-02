#![no_std]
#![no_main]

//! How many writes of one size fit into a pair of Unix sockets before the next one is EAGAIN: unix(7), socket(7) (#5840). The pages say that what the kernel
//! needs beside the bytes counts too, and not how much that is. Nobody reads while it fills. Then one piece after the other is read, until there is room again.

mod shared;
use shared::*;

const SOCKETPAIR: u64 = number(53, 199);
const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_NONBLOCK: u64 = 0o4000;
const MOST: usize = 65_536;

fn fills(words: &[u8], size: usize) {
    let mut ends = [0i32; 2];
    must(call(
        SOCKETPAIR,
        [
            AF_UNIX,
            SOCK_STREAM | SOCK_NONBLOCK,
            0,
            ends.as_mut_ptr() as u64,
        ],
    ));
    let [end, other] = ends.map(|end| end as u64);
    // What the bytes are doesn't matter. They come back to where they came from.
    let mut piece = Memory([0u8; MOST]);
    let at = piece.0.as_mut_ptr() as u64;
    let writes = || call(WRITE, [other, at, size as u64]);
    title(words);
    let (mut whole, mut bytes) = (0, 0);
    let last = loop {
        let wrote = writes();
        if wrote != size as i64 {
            break wrote;
        }
        whole += 1;
        bytes += wrote
    };
    say(b"  so many go in whole ", whole);
    say(b"    and so many bytes ", bytes);
    say(b"  the next one ", last);
    let mut reads = 0;
    let again = loop {
        if must(call(READ, [end, at, size as u64])) == 0 {
            stop(b"  nothing is left to read ", reads)
        }
        reads += 1;
        let wrote = writes();
        if wrote > 0 {
            break wrote;
        }
    };
    say(b"  so many are read until one goes in again ", reads);
    say(b"    and that says ", again);
    must(call(CLOSE, [end]));
    must(call(CLOSE, [other]));
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    fills(b"single bytes:", 1);
    fills(b"a thousand bytes:", 1000);
    fills(b"a page:", PAGE);
    fills(b"65,536 bytes:", MOST)
}
