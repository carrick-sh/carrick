#![no_std]
#![no_main]

//! tee(2), and splice(2) from one pipe into another: who is refused, and into which pages a short write still goes afterwards. `filetopipe` asks when they
//! sleep.
//!
//! **What the pages don't say:** a page that goes as a whole still takes short writes. One that two pipes have takes them only in the pipe that it came from.
//! And `tee` looks at its flags first, also if it's to move nothing.
//!
//! Nobody here ever waits: each pipe that a call finds empty or full is open with `O_NONBLOCK`.

mod shared;
mod shared_copies;
mod shared_files;
use shared::*;
use shared_copies::*;
use shared_files::*;

const TEE: u64 = number(276, 77);
const EVENTFD2: u64 = number(290, 19);
const SIGPIPE: u64 = 13;
const O_NONBLOCK: u64 = 0o4000;
/// The first flag that nobody knows.
const NO_FLAG: u64 = 16;
const NOBODY: u64 = 99;

fn tees(from: u64, to: u64, len: u64, flags: u64) -> i64 {
    call(TEE, [from, to, len, flags])
}
fn splices(from: u64, to: u64, len: u64, flags: u64) -> i64 {
    call(SPLICE, [from, 0, to, 0, len, flags])
}
/// How many bytes still go in, one by one. Then it's full.
fn takes_still(into: u64) -> i64 {
    let mut many = 0;
    while call(WRITE, [into, b".".as_ptr() as u64, 1]) == 1 {
        many += 1
    }
    many
}
/// The first four bytes of a pipe, as one number. It reads them like digits: `a` is 1.
#[track_caller]
fn begins_with(out: u64) -> i64 {
    let mut four = [0u8; 4];
    must(call(READ, [out, four.as_mut_ptr() as u64, 4]));
    let digit = |byte: &u8| match byte {
        b'.' => 0,
        byte => i64::from(byte - b'a') + 1,
    };
    four.iter().fold(0, |all, byte| all * 10 + digit(byte))
}

pub fn main(_: Start) {
    no_signal();
    for (title_of, moves) in [
        (&b"splice:"[..], splices as fn(u64, u64, u64, u64) -> i64),
        (b"tee:", tees),
    ] {
        title(title_of);
        for (what, len) in [(&b"  all four bytes "[..], 4), (b"  two of four ", 2)] {
            let [out, into] = pair(O_NONBLOCK);
            let [its_out, its_into] = pair(O_NONBLOCK);
            whole(call(WRITE, [into, b"abcd".as_ptr() as u64, 4]), 4);
            say(what, moves(out, its_into, len, 0));
            say(
                b"    single bytes that the first one still takes ",
                takes_still(into),
            );
            say(b"    and the second one ", takes_still(its_into));
            say(b"    the first one begins with ", begins_with(out));
            say(b"    and the second one ", begins_with(its_out));
            for end in [out, into, its_out, its_into] {
                close(end)
            }
        }
        refuses(moves);
        ends(moves)
    }
}
/// Nobody dies of a pipe without a reader.
fn no_signal() {
    const IGNORE: [u64; 4] = [1, 0, 0, 0];
    must(call(RT_SIGACTION, [SIGPIPE, IGNORE.as_ptr() as u64, 0, 8]));
}
fn refuses(asks: fn(u64, u64, u64, u64) -> i64) {
    let [out, into] = pair(O_NONBLOCK);
    let [its_out, its_into] = pair(O_NONBLOCK);
    let file = must(open(c"/proc/self/exe", 0));
    let event = must(call(EVENTFD2, [0, 0]));
    const ANY: u64 = 5;
    say(
        b"  no bytes, and nobody is there ",
        asks(NOBODY, NOBODY, 0, 0),
    );
    say(
        b"    and a flag that nobody knows ",
        asks(NOBODY, NOBODY, 0, NO_FLAG),
    );
    say(
        b"  such a flag, and nobody is there ",
        asks(NOBODY, NOBODY, ANY, NO_FLAG),
    );
    say(b"  out of nobody ", asks(NOBODY, its_into, ANY, 0));
    say(b"  into nobody ", asks(out, NOBODY, ANY, 0));
    say(b"  into the same pipe ", asks(out, into, ANY, 0));
    say(b"    by the wrong ends ", asks(into, out, ANY, 0));
    say(b"  out of a writing end ", asks(into, its_into, ANY, 0));
    say(b"  into a reading end ", asks(out, its_out, ANY, 0));
    say(
        b"  into a file that is open to read ",
        asks(out, file, ANY, 0),
    );
    say(b"  from file to file ", asks(file, file, ANY, 0));
    say(b"  out of an eventfd ", asks(event, its_into, ANY, 0));
    say(b"  into an eventfd ", asks(out, event, ANY, 0));
    say(b"  both are empty ", asks(out, its_into, ANY, 0));
    for end in [out, into, its_out, its_into, file, event] {
        close(end)
    }
}
/// What each says once somebody has gone.
fn ends(asks: fn(u64, u64, u64, u64) -> i64) {
    let [out, into] = pair(O_NONBLOCK);
    let [its_out, its_into] = pair(O_NONBLOCK);
    close(its_out);
    say(
        b"  nobody reads the second one, and the first is empty ",
        asks(out, its_into, 5, 0),
    );
    whole(call(WRITE, [into, b"ab".as_ptr() as u64, 2]), 2);
    say(b"    and with two bytes ", asks(out, its_into, 5, 0));
    say(b"    they are still there ", reads_all(out));
    close(into);
    say(
        b"    nobody writes either, and nothing is in ",
        asks(out, its_into, 5, 0),
    );
    close(its_into);
    let [its_out, its_into] = pair(O_NONBLOCK);
    say(
        b"  the first one has ended ",
        asks(out, its_into, u64::MAX, 0),
    );
    for end in [out, its_out, its_into] {
        close(end)
    }
}
/// Reads what is in, and says how many bytes that was.
fn reads_all(out: u64) -> i64 {
    let mut bytes = [0u8; 16];
    call(READ, [out, bytes.as_mut_ptr() as u64, 16])
}
