#![no_std]
#![no_main]

//! SIGINT and SIGTERM, as somebody who starts a container sends them to its process 1.
//!
//! - `asked` has them from a child of its own, so Linux can be asked about it as about any other program.
//! - `asked outside` waits for two that come from outside of its container, and `asked deaf` has a handler for neither. Nobody asks Linux
//!   about these two, because no record has a sender outside: `tests/asked.rs` runs them. By hand, with `docker kill`, Linux 6.12 said on
//!   x86-64 what that file wants: the code of `kill`, process 0 and user 0, and a process 1 without a handler goes on.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const RT_SIGSUSPEND: u64 = number(130, 133);
const SIGINT: u64 = 2;

/// Both wait until somebody sleeps for them, so none can come before that.
fn hears_both() {
    for signal in [SIGINT, SIGTERM] {
        Action::heard(0).set(signal)
    }
    block_only(only(SIGINT) | only(SIGTERM))
}
/// Sleeps until a handler has run, and says what that heard. `child` is who may have sent it.
fn hears_one(child: u64) {
    let none = NONE_AT_ALL;
    let answer = call(RT_SIGSUSPEND, [&raw const none as u64, SET_LEN]);
    say(b"  rt_sigsuspend ", answer);
    say_who(child)
}
fn say_who(child: u64) {
    say(b"  handlers have heard ", how_many());
    heard(|info, _| {
        say(b"    signal ", info.signal.into());
        say(b"      code ", info.code.into());
        let who = match info.pid as u64 {
            0 => 0,
            pid if pid == child => 1,
            _ => 2,
        };
        say(b"      from ", who);
        say(b"      user ", info.uid.into())
    })
}
/// Each child has gone before this looks. So its signal is there, and without some call, such as `kill`, this ends and doesn't wait for ever.
fn from_a_child() {
    hears_both();
    let me = must(call(GETPID, []));
    for signal in [SIGINT, SIGTERM] {
        title(b"from a child");
        let child = fork();
        if child == 0 {
            must(call(KILL, [me, signal]));
            exit(0)
        }
        ended(child, 0);
        hears_one(child)
    }
}
/// Whoever sends them waits for each of these lines. The first one is there already when this looks, so without it this says so at once.
fn from_outside() {
    hears_both();
    title(b"ready");
    say(b"  read ", read_one());
    block_only(NONE_AT_ALL);
    say_who(0);
    hears_both();
    title(b"once more");
    hears_one(0);
    title(b"done")
}
/// From its input: 1, or 0 at its end.
fn read_one() -> i64 {
    let mut byte = 0u8;
    call(READ, [0, &raw mut byte as u64, 1])
}
fn deaf() {
    title(b"ready");
    say(b"  read ", read_one());
    title(b"it goes on")
}

fn main(start: Start) {
    match start.part {
        b"" => from_a_child(),
        b"outside" => from_outside(),
        b"deaf" => deaf(),
        _ => no_such_part(),
    }
}
