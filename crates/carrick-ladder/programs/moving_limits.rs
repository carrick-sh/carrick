#![no_std]
#![no_main]

//! copy_file_range(2), sendfile(2) and splice(2) into a file, by a process that may make no file longer than 4 bytes: `RLIMIT_FSIZE` of setrlimit(2).
//!
//! **What the pages don't say:** `copy_file_range` refuses a place at the limit before it looks at how many bytes there are, so also for none at all. And
//! only the bytes that have room count when it asks whether two ranges of one file meet.
//!
//! The other two are done in rounds. So if there is more than has room, they say how much has gone, and the signal comes all the same.
//!
//! The handler of SIGXFSZ does nothing but count. Nobody waits: the pipe is open with `O_NONBLOCK`.

mod shared;
mod shared_copies;
mod shared_files;
mod shared_signals;
use shared::*;
use shared_copies::*;
use shared_files::*;
use shared_signals::{Action, how_many, limit};

const COPY_FILE_RANGE: u64 = number(326, 285);
const O_NONBLOCK: u64 = 0o4000;
const RLIMIT_FSIZE: u64 = 1;
const SIGXFSZ: u64 = 25;
const MOST: u64 = 4;
/// So long are both files. The limit came after them.
const LONG: u64 = 10;

/// What it answers, and how often the signal has come so far.
fn asks(words: &[u8], answer: i64) {
    say(words, answer);
    say(b"    signals so far ", how_many())
}
fn copies(from: u64, [at, to]: [i64; 2], into: u64, len: u64) -> i64 {
    let (mut at, mut to) = (at, to);
    let places = [&raw mut at as u64, &raw mut to as u64];
    call(COPY_FILE_RANGE, [from, places[0], into, places[1], len, 0])
}
fn sends(from: u64, at: i64, [into, to]: [u64; 2], len: u64) -> i64 {
    goes_to(into, to);
    let mut at = at;
    call(SENDFILE, [into, from, &raw mut at as u64, len])
}
fn splices(from: u64, into: u64, to: i64, len: u64) -> i64 {
    let mut to = to;
    call(SPLICE, [from, 0, into, &raw mut to as u64, len, 0])
}

pub fn main(_: Start) {
    let from = file_of(c"/a/from", LONG);
    let to = file_of(c"/a/to", LONG);
    Action::heard(0).set(SIGXFSZ);
    limit(RLIMIT_FSIZE, MOST);
    title(b"copy_file_range");
    asks(b"  up to it ", copies(from, [0, 1], to, LONG));
    asks(b"  from there on ", copies(from, [0, 4], to, LONG));
    asks(b"  further on ", copies(from, [0, 7], to, LONG));
    asks(b"  no bytes, below it ", copies(from, [0, 3], to, 0));
    asks(b"  no bytes, from there on ", copies(from, [0, 4], to, 0));
    asks(
        b"  from the other's end, below it ",
        copies(from, [10, 3], to, LONG),
    );
    asks(
        b"  from the other's end, from there on ",
        copies(from, [10, 4], to, LONG),
    );
    title(b"copy_file_range in one file");
    asks(
        b"  what has room is in front ",
        copies(from, [4, 2], from, 5),
    );
    asks(b"  what has room isn't ", copies(from, [3, 2], from, 5));
    asks(b"  from there on ", copies(from, [4, 4], from, 5));
    title(b"sendfile");
    asks(b"  up to it ", sends(from, 0, [to, 1], LONG));
    asks(b"  as much as has room ", sends(from, 0, [to, 1], 3));
    asks(b"  there is no more ", sends(from, 7, [to, 1], LONG));
    asks(b"  from there on ", sends(from, 0, [to, 4], LONG));
    asks(b"  no bytes, from there on ", sends(from, 0, [to, 4], 0));
    asks(
        b"  from the other's end, from there on ",
        sends(from, 10, [to, 4], LONG),
    );
    title(b"splice");
    let [out, into] = pair(O_NONBLOCK);
    asks(
        b"  an empty pipe, from there on ",
        splices(out, to, 4, LONG),
    );
    whole(call(WRITE, [into, b"abcdefgh".as_ptr() as u64, 8]), 8);
    asks(b"  up to it ", splices(out, to, 1, LONG));
    asks(b"  from there on ", splices(out, to, 4, LONG));
    asks(b"  below it, all but one ", splices(out, to, 0, 4));
    close(into);
    asks(b"  from there on, the last one ", splices(out, to, 4, LONG));
    asks(b"  the last one ", splices(out, to, 0, LONG));
    asks(
        b"  nobody writes, from there on ",
        splices(out, to, 4, LONG),
    );
    for one in [out, from, to] {
        close(one)
    }
}
