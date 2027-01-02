#![no_std]
#![no_main]

//! splice(2), tee(2) and sendfile(2) with a pipe of packets, `O_DIRECT` in pipe(7): whether a packet stays one when its page goes into another pipe, when two
//! pipes have it, and when only a part of it goes.
//!
//! **What the pages don't say:** all of that. They name only read(2) and write(2).
//!
//! Each read says what it has got as a number: `a` is 1, `b` is 2. Nobody here ever waits: each pipe is open with `O_NONBLOCK`.

mod shared;
mod shared_copies;
mod shared_files;
use shared::*;
use shared_copies::*;
use shared_files::*;

const TEE: u64 = number(276, 77);
const O_NONBLOCK: u64 = 0o4000;
const O_DIRECT: u64 = number(0o40000, 0o200000);
const FILE: &core::ffi::CStr = c"/a/file";

type Moves = fn(u64, u64, u64) -> i64;
fn tees(from: u64, to: u64, len: u64) -> i64 {
    call(TEE, [from, to, len, 0])
}
fn splices(from: u64, to: u64, len: u64) -> i64 {
    call(SPLICE, [from, 0, to, 0, len, 0])
}
fn sends(from: u64, to: u64, len: u64) -> i64 {
    call(SENDFILE, [to, from, 0, len])
}
fn puts(into: u64, bytes: &[u8]) {
    let len = bytes.len() as u64;
    whole(call(WRITE, [into, bytes.as_ptr() as u64, len]), len)
}
/// What it gets, read like digits, or the error.
fn gets(out: u64, most: u64) -> i64 {
    let mut bytes = [0u8; 16];
    let some = call(READ, [out, bytes.as_mut_ptr() as u64, most]);
    (bytes.iter().take(some.max(0) as usize)).fold(some.min(0), |all, byte| {
        all * 10 + i64::from(byte - b'a') + 1
    })
}
/// First a read for one byte, and then for all, until there is nothing.
fn says_all(whose: &[u8], out: u64) {
    title(whose);
    say(b"      for one byte ", gets(out, 1));
    loop {
        let some = gets(out, 16);
        say(b"      for all ", some);
        if some <= 0 {
            break;
        }
    }
}
fn close_all(ends: impl IntoIterator<Item = u64>) {
    for end in ends {
        close(end)
    }
}

pub fn main(_: Start) {
    for (name, moves) in [(&b"splice:"[..], splices as Moves), (b"tee:", tees)] {
        title(name);
        for (kinds, first, second) in [
            (&b" from packets to bytes:"[..], O_DIRECT, 0),
            (b" from bytes to packets:", 0, O_DIRECT),
            (b" from packets to packets:", O_DIRECT, O_DIRECT),
        ] {
            title(kinds);
            between(moves, first | O_NONBLOCK, second | O_NONBLOCK)
        }
    }
    out_of_a_file();
    into_a_file()
}
fn between(moves: Moves, first: u64, second: u64) {
    for (words, len) in [
        (&b"  all of `abcd` and `efg`:"[..], 7),
        (b"  only `abcd`:", 4),
        (b"  a part, `ab`:", 2),
        (b"  `abcd` and a part, `e`:", 5),
    ] {
        title(words);
        let [out, into] = pair(first);
        let [its_out, its_into] = pair(second);
        puts(into, b"abcd");
        puts(into, b"efg");
        say(b"    it says ", moves(out, its_into, len));
        // Whether that goes into a page that is there.
        puts(into, b"h");
        puts(its_into, b"i");
        says_all(b"    the first one:", out);
        says_all(b"    the second one:", its_out);
        close_all([out, into, its_out, its_into])
    }
}
/// The bytes of a file go into a pipe of packets.
fn out_of_a_file() {
    title(b"from a file to packets:");
    for (words, moves) in [
        (&b"  splice "[..], splices as Moves),
        (b"  sendfile ", sends),
    ] {
        let file = must(open(FILE, O_CREAT | O_TRUNC | O_RDWR));
        puts(file, b"abcdefg");
        goes_to(file, 0);
        let [out, into] = pair(O_DIRECT | O_NONBLOCK);
        say(words, moves(file, into, 4));
        say(b"    and again ", moves(file, into, 4));
        puts(into, b"h");
        says_all(b"    the pipe:", out);
        close_all([file, out, into])
    }
}
/// Packets go into a file.
fn into_a_file() {
    title(b"from packets to a file:");
    for (words, len) in [(&b"  splice of all "[..], 16), (b"  of a part ", 5)] {
        let file = must(open(FILE, O_CREAT | O_TRUNC | O_RDWR));
        let [out, into] = pair(O_DIRECT | O_NONBLOCK);
        puts(into, b"abcd");
        puts(into, b"efg");
        say(words, splices(out, file, len));
        goes_to(file, 0);
        say(b"    the file has ", gets(file, 16));
        says_all(b"    the pipe:", out);
        close_all([file, out, into])
    }
}
