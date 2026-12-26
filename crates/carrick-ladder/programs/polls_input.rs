#![no_std]
#![no_main]

//! poll(2) of the standard input. Its page says what POLLIN and POLLHUP mean for a pipe. A program that waits for its input that way must
//! hear of the first byte and of the end, or it hangs.
//!
//! - `polls_input` has 200,000 bytes there, and then the end. That is more than a pipe holds, so while it hasn't read anything, the end
//!   can't have come.
//! - `polls_input end` reads all of them first and polls then, so nobody has to wait.
//! - `polls_input nothing` has the null device.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const POLLIN: u64 = 1;
const POLLOUT: u64 = 4;
const ALL: usize = 200_000;

/// What `poll` says of the standard input, and its bits.
fn ask(events: u64, waits: bool) -> (i64, i64) {
    // `struct pollfd`: the descriptor, and in the upper half what one asks for. The answer is in the upper quarter.
    let mut one = events << 32;
    let at_once = [0u64; 2];
    let time = if waits { 0 } else { at_once.as_ptr() as u64 };
    let answer = call(PPOLL, [&raw mut one as u64, 1, time]);
    (answer, (one >> 48) as i64)
}
fn say_poll(words: &[u8], events: u64, waits: bool) {
    let (answer, events) = ask(events, waits);
    say(words, answer);
    say(b"    events ", events);
}
static mut ROOM: Memory<PAGE> = Memory([0; PAGE]);
fn read(len: usize) -> i64 {
    call(READ, [0, &raw mut ROOM as u64, len as u64])
}

fn counted() {
    title(b"nobody has read anything");
    say_poll(b"  POLLIN, for ever ", POLLIN, true);
    say_poll(b"  POLLIN, at once ", POLLIN, false);
    say_poll(b"  nothing, at once ", 0, false);
    let first = read(1);
    say(b"  a byte is read ", first);
    if first != 1 {
        stop(b"  it needs an input through a pipe ", first)
    }
    title(b"poll, and then read what is there, again and again");
    let (mut bytes, mut otherwise) = (1, 0);
    loop {
        let (answer, events) = ask(POLLIN, true);
        let len = must(read(PAGE)) as usize;
        if len == 0 {
            // There was nothing but the end.
            say(b"  before the end, poll says ", answer);
            say(b"    events ", events);
            break;
        }
        // With the last bytes, the end may have come already.
        otherwise += i64::from(answer != 1 || events as u64 & POLLIN == 0);
        bytes += len;
    }
    say(b"  all bytes have come ", (bytes == ALL).into());
    say(
        b"  so often poll said something else than POLLIN before them ",
        otherwise,
    );
    behind_the_end();
}
fn behind_the_end() {
    title(b"behind the end");
    say_poll(b"  POLLIN, for ever ", POLLIN, true);
    say_poll(b"  nothing, for ever ", 0, true);
    say(b"  read ", read(1));
}
fn end() {
    title(b"everything is read, and then the end");
    let mut bytes = 0;
    loop {
        match must(read(PAGE)) as usize {
            0 => break,
            len => bytes += len,
        }
    }
    if bytes != ALL {
        stop(b"  other bytes have come, so many ", bytes as i64)
    }
    behind_the_end();
}
fn nothing_there() {
    title(b"the null device");
    say_poll(b"  POLLIN, for ever ", POLLIN, true);
    say_poll(b"  POLLIN and POLLOUT, at once ", POLLIN | POLLOUT, false);
    say_poll(b"  nothing, at once ", 0, false);
    say(b"  read ", read(1));
}

fn main(start: Start) {
    match start.part {
        b"" => counted(),
        b"end" => end(),
        b"nothing" => nothing_there(),
        _ => no_such_part(),
    }
}
