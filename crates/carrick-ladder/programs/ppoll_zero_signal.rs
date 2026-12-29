#![no_std]
#![no_main]

//! `ppoll` with a zero timeout and a signal mask that unblocks a waiting signal.
//!
//! `futex` (`FUTEX_CLOCK_REALTIME`) and `clock_nanosleep` (`CLOCK_REALTIME`, `TIMER_ABSTIME`) have no
//! atomic unmask-and-wait, so an unblocked signal sent by another thread races with syscall entry;
//! they are not asked here because they cannot be made without luck.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const PPOLL: u64 = number(271, 73);
const POLLOUT: u16 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    fd: i32,
    events: u16,
    revents: u16,
}

fn send_self(signal: u64) {
    let pid = must(call(GETPID, []));
    let tid = must(call(GETTID, []));
    must(call(TGKILL, [pid, tid, signal]));
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    Action::heard(0).set(SIGUSR1);

    let zero: [i64; 2] = [0, 0];
    let none = NONE_AT_ALL;

    title(b"ppoll with time 0 and a waiting signal");
    block_only(only(SIGUSR1));
    send_self(SIGUSR1);
    let answer = call(
        PPOLL,
        [0, 0, &raw const zero as u64, &raw const none as u64, SET_LEN],
    );
    say(b"  no descriptor ", answer);
    say(b"    heard ", how_many());
    say_set(b"    blocked ", blocked());
    block_only(NONE_AT_ALL);
    say(b"    heard after unblocking ", how_many());
    heard(|_, _| {});

    let mut out = Entry {
        fd: 1,
        events: POLLOUT,
        revents: 0,
    };
    block_only(only(SIGUSR1));
    send_self(SIGUSR1);
    let answer = call(
        PPOLL,
        [
            &raw mut out as u64,
            1,
            &raw const zero as u64,
            &raw const none as u64,
            SET_LEN,
        ],
    );
    say(b"  ready descriptor ", answer);
    say(b"    revents ", i64::from(out.revents));
    say(b"    heard ", how_many());
    say_set(b"    blocked ", blocked());
    block_only(NONE_AT_ALL);
    say(b"    heard after unblocking ", how_many());
    heard(|_, _| {});
}
