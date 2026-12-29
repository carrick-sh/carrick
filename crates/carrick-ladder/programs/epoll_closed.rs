#![no_std]
#![no_main]

//! close(2) says that a call which already works with a file may go on with it after another thread has closed its number. epoll(7) says
//! that a file leaves a set when nobody has it any more. It doesn't say whether such a call still has it. Real Linux has answered that.
//!
//! A thread writes more to a stream than there is room for, so it waits until somebody takes that. The first byte that comes out says
//! that its call has the file. The set watches the same end for something to read. That is there from the beginning, and nobody takes
//! it, so the set has something to tell as long as it knows the file.

mod shared;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_in_call::*;
use shared_signals::*;

const SOCKETPAIR: u64 = number(53, 199);
const SIGPIPE: u64 = 13;
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
/// Far more than there is room for in a stream: socket(7), `wmem_default`.
const MUCH: u64 = 4 << 20;

/// Two ends of a stream.
#[track_caller]
fn stream() -> [u64; 2] {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    let mut ends = [0u32; 2];
    let at = &raw mut ends as u64;
    must(call(SOCKETPAIR, [AF_UNIX, SOCK_STREAM, 0, at]));
    ends.map(u64::from)
}

fn main(_: Start) {
    Action::plain(IGNORE).set(SIGPIPE);
    let [end, other] = stream();
    let room = [0, MUCH, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let room = must(call(MMAP, room));
    must(call(WRITE, [other, room, 1]));
    let set = Epoll::new();
    set.add(end, EPOLLIN, 1);

    title(b"a set watches one end of a stream, and a thread waits in write for the same one");
    let thread = InCall::new(WRITE, [end, room, MUCH]);
    until(|| poll(other) == 1 || thread.has_answered());
    if thread.has_answered() {
        stop(b"  its write doesn't wait, but says ", thread.answer())
    }
    let mut taken = must(call(READ, [other, room, 1]));
    set.say(b"  the set says ", 8, AT_ONCE);
    say(b"  another thread closes its number ", call(CLOSE, [end]));
    say(b"    the first one waits still ", thread.waits().into());
    set.say(b"    the set says ", 8, AT_ONCE);
    say(b"    EPOLL_CTL_MOD ", set.control(MOD, end, EPOLLIN, 2));
    say(b"    EPOLL_CTL_DEL ", set.control(DEL, end, 0, 0));
    title(b"  somebody takes all that it writes");
    while taken < MUCH {
        match must(call(READ, [other, room, MUCH])) {
            0 => stop(b"  the stream has ended after ", taken as i64),
            more => taken += more,
        }
    }
    say(
        b"    its write says what it should ",
        is(thread.answer(), MUCH),
    );
    set.say(b"    the set says ", 8, AT_ONCE);
    say(b"    somebody writes to it ", call(WRITE, [other, room, 1]));
}
