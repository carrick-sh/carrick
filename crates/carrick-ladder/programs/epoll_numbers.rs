#![no_std]
#![no_main]

//! epoll(7) watches an open file, and the program names it by a number. The page says: "Will closing a file descriptor cause it to be
//! removed from all epoll interest lists? Yes, but" only when nobody has the file any more. So a set may tell of a number that is
//! somebody else's by now. And another thread may close a number while somebody waits for it, which close(2) calls "probably unwise".
//!
//! - `epoll_numbers` asks what becomes of a number that is closed, and used again.
//! - `epoll_numbers threads` asks what becomes of a thread that waits for it.

use core::ptr::addr_of_mut;

mod shared;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_in_call::*;
use shared_signals::*;

const DUP3: u64 = number(292, 24);
const SOCKETPAIR: u64 = number(53, 199);
const SHUTDOWN: u64 = number(48, 210);
const SIGPIPE: u64 = 13;

/// This number now means that file.
#[track_caller]
fn becomes(number: u64, file: u64) {
    must(call(DUP3, [file, number, 0]));
}

fn used_again() {
    title(b"a watched number is closed. The file has a second one");
    let set = Epoll::new();
    let (old, writes_old) = Pipe::ends();
    set.add(old.0, EPOLLIN, 1);
    let second = must(call(DUP, [old.0]));
    let number = old.0;
    old.close();
    writes_old.give(1);
    set.say(b"  somebody writes ", 8, AT_ONCE);
    say(
        b"  EPOLL_CTL_DEL for the old number ",
        set.control(DEL, number, 0, 0),
    );
    say(b"    for the second one ", set.control(DEL, second, 0, 0));

    title(b"another file gets the old number");
    // A new one always gets the lowest number that is free.
    let (new, writes_new) = Pipe::ends();
    say(b"  a new pipe's end has it ", (new.0 == number).into());
    say(b"  EPOLL_CTL_MOD ", set.control(MOD, number, EPOLLIN, 2));
    say(b"  EPOLL_CTL_DEL ", set.control(DEL, number, 0, 0));
    set.say(b"  the old file is watched still ", 8, AT_ONCE);
    say(b"  EPOLL_CTL_ADD ", set.control(ADD, number, EPOLLIN, 2));
    writes_new.give(1);
    set.say(b"  somebody writes to the new one too ", 8, AT_ONCE);
    say(
        b"  EPOLL_CTL_MOD, with other data ",
        set.control(MOD, number, EPOLLIN, 3),
    );
    set.say(b"  now ", 8, AT_ONCE);
    say(b"  EPOLL_CTL_DEL ", set.control(DEL, number, 0, 0));
    set.say(b"  now ", 8, AT_ONCE);

    title(b"the old file gets its old number back");
    becomes(number, second);
    say(b"  EPOLL_CTL_ADD ", set.control(ADD, number, EPOLLIN, 4));
    say(b"  EPOLL_CTL_DEL ", set.control(DEL, number, 0, 0));
    set.say(b"  now ", 8, AT_ONCE);

    title(b"a file with one number is there, and dup3 puts another one in its place");
    set.add(number, EPOLLIN, 5);
    must(call(CLOSE, [second]));
    set.say(b"  before ", 8, AT_ONCE);
    let (last, writes_last) = Pipe::ends();
    writes_last.give(1);
    becomes(number, last.0);
    set.say(b"  after ", 8, AT_ONCE);
    say(b"  EPOLL_CTL_ADD ", set.control(ADD, number, EPOLLIN, 6));
    set.say(b"  now ", 8, AT_ONCE);

    title(b"the set itself gets a second number, and the first one is closed");
    let another = Epoll(must(call(DUP, [set.0])));
    set.close();
    another.say(b"  it says ", 8, AT_ONCE);
    say(
        b"  EPOLL_CTL_ADD for the same file ",
        another.control(ADD, number, EPOLLIN, 7),
    );
}

/// What `epoll_pwait` has told a thread.
static mut TOLD: [Event; 4] = [OLD_EVENT; 4];
#[track_caller]
fn waits_at(set: &Epoll) -> InCall {
    InCall::new(EPOLL_PWAIT, [set.0, addr_of_mut!(TOLD) as u64, 4, FOR_EVER])
}
#[track_caller]
fn say_told(words: &[u8], thread: InCall) {
    let count = thread.answer();
    say(words, count);
    // SAFETY: the thread that has written there has gone.
    let told = unsafe { addr_of_mut!(TOLD).read() };
    for event in &told[..count.clamp(0, 4) as usize] {
        say(b"      for ", { event.data } as i64);
        say(b"        events ", { event.events }.into());
    }
}
/// `struct pollfd`: the descriptor, and in the upper half POLLIN. The answer is in the upper quarter.
static mut POLLED: u64 = 0;
#[track_caller]
fn polls(descriptor: u64) -> InCall {
    // SAFETY: no thread looks at it now.
    unsafe { addr_of_mut!(POLLED).write(descriptor | 1 << 32) };
    InCall::new(PPOLL, [addr_of_mut!(POLLED) as u64, 1])
}
#[track_caller]
fn say_polled(thread: InCall) {
    say(b"  poll says ", thread.answer());
    // SAFETY: the thread that has written there has gone.
    say(
        b"      events ",
        (unsafe { addr_of_mut!(POLLED).read() } >> 48) as i64,
    );
}
static mut NUMBER: i64 = 0;
#[track_caller]
fn reads(descriptor: u64) -> InCall {
    // SAFETY: no thread looks at it now.
    unsafe { addr_of_mut!(NUMBER).write(0) };
    InCall::new(READ, [descriptor, addr_of_mut!(NUMBER) as u64, 8])
}
#[track_caller]
fn say_read(thread: InCall) {
    say(b"  read says ", thread.answer());
    // SAFETY: the thread that has written there has gone.
    say(b"      the number ", unsafe { addr_of_mut!(NUMBER).read() });
}
fn write(descriptor: u64, number: i64) -> i64 {
    call(WRITE, [descriptor, &raw const number as u64, 8])
}

fn by_another() {
    // Whoever writes to a pipe that nobody reads hears of it from `write`.
    Action::plain(IGNORE).set(SIGPIPE);

    title(b"a thread waits in read, and another one closes the number");
    let (reader, writer) = Pipe::ends();
    let thread = reads(reader.0);
    say(b"  close ", call(CLOSE, [reader.0]));
    say(b"  it waits still ", thread.waits().into());
    say(b"  somebody writes ", write(writer.0, 33));
    say_read(thread);
    say(b"  once more. Now nobody can read it ", write(writer.0, 34));

    title(b"another file gets the number meanwhile");
    let [(old, writes_old), (new, writes_new)] = [Pipe::ends(), Pipe::ends()];
    let thread = reads(old.0);
    becomes(old.0, new.0);
    writes_new.give(2);
    say(
        b"  somebody writes to the new one. It waits still ",
        thread.waits().into(),
    );
    writes_old.give(1);
    say_read(thread);

    title(b"a thread waits in poll, and another one closes the number");
    let (reader, writer) = Pipe::ends();
    let thread = polls(reader.0);
    say(b"  close ", call(CLOSE, [reader.0]));
    say(b"  it waits still ", thread.waits().into());
    say(b"  somebody writes ", write(writer.0, 33));
    say_polled(thread);

    title(b"a thread waits in epoll_pwait, and another one closes a number of its set");
    let set = Epoll::new();
    let [(reader, writer), (other, writes_other)] = [Pipe::ends(), Pipe::ends()];
    set.add(reader.0, EPOLLIN, 1);
    set.add(other.0, EPOLLIN, 2);
    let thread = waits_at(&set);
    say(b"  close ", call(CLOSE, [reader.0]));
    say(b"  it waits still ", thread.waits().into());
    say(b"  somebody writes ", write(writer.0, 33));
    say(b"  it waits still ", thread.waits().into());
    say(b"  to the other pipe ", write(writes_other.0, 34));
    say_told(b"  epoll_pwait says ", thread);
    say(b"    somebody takes that ", other.take());

    title(b"another one closes the set");
    let thread = waits_at(&set);
    say(b"  close ", call(CLOSE, [set.0]));
    say(b"  it waits still ", thread.waits().into());
    say(b"  somebody writes ", write(writes_other.0, 35));
    say_told(b"  epoll_pwait says ", thread);
}
/// Two ends of a stream. The first is for the thread that waits.
#[track_caller]
fn stream() -> [u64; 2] {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    let mut ends = [0u32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM, 0, &raw mut ends as u64],
    ));
    ends.map(u64::from)
}
/// That is how a program ends such a wait: shutdown(2).
fn shut_down() {
    const BOTH: u64 = 2;
    title(b"a thread waits for a stream, and another one shuts it down");
    let [end, _other] = stream();
    let thread = reads(end);
    say_must(b"  shutdown ", call(SHUTDOWN, [end, BOTH]));
    say_read(thread);
    let [end, _other] = stream();
    let thread = polls(end);
    must(call(SHUTDOWN, [end, BOTH]));
    say_polled(thread);
    let [end, _other] = stream();
    let set = Epoll::new();
    set.add(end, EPOLLIN, 1);
    let thread = waits_at(&set);
    must(call(SHUTDOWN, [end, BOTH]));
    say_told(b"  epoll_pwait says ", thread);
}

fn main(start: Start) {
    match start.part {
        b"" => used_again(),
        b"threads" => {
            by_another();
            shut_down();
        }
        _ => no_such_part(),
    }
}
