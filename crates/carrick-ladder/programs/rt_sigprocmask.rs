#![no_std]
#![no_main]

//! sigprocmask(2): which signals a thread doesn't want now. The page doesn't say what holds after a call that can't write the old set,
//! nor which of two mistakes wins. Real Linux has answered that.
//!
//! - `rt_sigprocmask` asks about the call itself, and nobody sends a signal.
//! - `rt_sigprocmask waits` asks what becomes of a signal that is blocked.
//! - `rt_sigprocmask fork` asks what a child has: its parent's set, and none of the signals that wait for its parent (fork(2)).
//! - `rt_sigprocmask threads` asks whether each thread has a set of its own.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const THREE: u64 = only(SIGUSR1) | only(SIGUSR2) | only(LAST_SIGNAL);

fn mask(how: u64, set: u64, old: u64, len: u64) -> i64 {
    call(RT_SIGPROCMASK, [how, set, old, len])
}
fn address(set: &u64) -> u64 {
    &raw const *set as u64
}
/// Prints what it has answered, what it says of the old set, and what is blocked now.
fn change(words: &[u8], how: u64, set: u64) {
    let mut old = 0;
    say(
        words,
        mask(how, address(&set), &raw mut old as u64, SET_LEN),
    );
    say_set(b"    blocked before ", old);
    say_set(b"    and now ", blocked());
}
fn each_way() {
    // Whoever has started this program may have blocked some.
    block_only(NONE_AT_ALL);
    say_set(b"to begin with ", blocked());
    change(b"SIG_BLOCK two ", BLOCK, only(SIGUSR1) | only(SIGUSR2));
    change(
        b"SIG_BLOCK one of them, and another one ",
        BLOCK,
        only(SIGUSR2) | only(1),
    );
    change(b"SIG_BLOCK none ", BLOCK, NONE_AT_ALL);
    change(
        b"SIG_UNBLOCK one, and one that isn't blocked ",
        UNBLOCK,
        only(1) | only(3),
    );
    change(b"SIG_UNBLOCK none ", UNBLOCK, NONE_AT_ALL);
    change(
        b"SIG_SETMASK the first and the last ",
        SET,
        only(1) | only(LAST_SIGNAL),
    );
    change(b"SIG_SETMASK none ", SET, NONE_AT_ALL);
    title(b"every one");
    for (words, how) in [(&b"  SIG_BLOCK "[..], BLOCK), (b"  SIG_SETMASK ", SET)] {
        block_only(NONE_AT_ALL);
        say(words, mask(how, address(&EVERY_ONE), 0, SET_LEN));
        say_set(b"    not blocked are ", !blocked());
    }
    say(
        b"  SIG_UNBLOCK ",
        mask(UNBLOCK, address(&EVERY_ONE), 0, SET_LEN),
    );
    say_set(b"    blocked are ", blocked());
}
/// "If set is NULL, then the signal mask is unchanged (i.e., how is ignored)". And nobody has to take the old one.
fn no_address() {
    block_only(THREE);
    title(b"no new set");
    for (words, how) in [
        (&b"  SIG_BLOCK "[..], BLOCK),
        (b"  SIG_UNBLOCK ", UNBLOCK),
        (b"  SIG_SETMASK ", SET),
        (b"  a way that there isn't ", 3),
    ] {
        let mut old = 0u64;
        say(words, mask(how, 0, &raw mut old as u64, SET_LEN));
        say(b"    the old one is right ", (old == THREE).into());
        say(b"    and nothing changes ", (blocked() == THREE).into());
    }
    say(b"neither of them ", mask(SET, 0, 0, SET_LEN));
    say(b"  a way that there isn't ", mask(3, 0, 0, SET_LEN));
    title(b"both in the same place");
    let mut both = only(1);
    let at = &raw mut both as u64;
    say(b"  SIG_SETMASK ", mask(SET, at, at, SET_LEN));
    say_set(b"    there is now ", both);
    say_set(b"    and blocked are ", blocked());
}
fn mistakes() {
    let set = only(1);
    let old = |words: &[u8], how: u64, set: u64, len: u64| {
        block_only(THREE);
        let mut old = Memory([OLD; PAGE]);
        say(words, mask(how, set, old.0.as_mut_ptr() as u64, len));
        say(b"    bytes of the old set ", changed(&old.0));
        say(b"    nothing has changed ", (blocked() == THREE).into());
    };
    let at = address(&set);
    title(b"a way that there isn't");
    for (words, how) in [
        (&b"  3 "[..], 3),
        (b"  the largest number ", u64::MAX),
        (b"  2^31 ", 1 << 31),
    ] {
        old(words, how, at, SET_LEN);
    }
    // `how` is an int.
    old(b"  2^32, and SIG_BLOCK ", HIGH | BLOCK, at, SET_LEN);
    title(b"a length that isn't 8");
    for (words, len) in [
        (&b"  0 "[..], 0),
        (b"  4 ", 4),
        (b"  7 ", 7),
        (b"  9 ", 9),
        (b"  16 ", 16),
        (b"  128 ", 128),
        (b"  2^32 + 8 ", HIGH | 8),
        (b"  the largest number ", u64::MAX),
    ] {
        old(words, BLOCK, at, len);
    }
    title(b"a new set that can't be read");
    old(b"  nowhere ", BLOCK, NOWHERE, SET_LEN);
    old(b"  the kernel's ", BLOCK, KERNELS, SET_LEN);
    old(b"  and a way that there isn't ", 3, NOWHERE, SET_LEN);
    old(b"  and a wrong length ", BLOCK, NOWHERE, 4);
    title(b"an old set that can't be written");
    for (words, how, set, old) in [
        (&b"  nowhere "[..], BLOCK, at, NOWHERE),
        (b"  the kernel's ", BLOCK, at, KERNELS),
        (
            b"  where one may only read ",
            SET,
            at,
            READ_ONLY.as_ptr() as u64,
        ),
        (b"  and no new one ", BLOCK, 0, NOWHERE),
        (b"  and a way that there isn't ", 3, at, NOWHERE),
    ] {
        block_only(THREE);
        say(words, mask(how, set, old, SET_LEN));
        say_set(b"    blocked are ", blocked());
    }
    say(b"  written there ", changed_where_one_may_only_read());
}
/// A signal that is blocked waits. "If there are any pending unblocked signals after the call [...], at least one of those signals is
/// delivered before sigprocmask() returns."
fn it_waits() {
    let me = must(call(GETPID, []));
    let send = |signal: u64| must(call(KILL, [me, signal]));
    for signal in [SIGUSR1, SIGUSR2, 34, 35] {
        Action::heard(0).set(signal);
    }
    let four = only(SIGUSR1) | only(SIGUSR2) | only(34) | only(35);
    block_only(four);
    title(b"blocked signals come: 35, 34 twice, 12, 10 twice");
    for signal in [35, 34, 34, SIGUSR2, SIGUSR1, SIGUSR1] {
        send(signal);
    }
    say_heard(b"  heard ");
    say(
        b"  SIG_UNBLOCK 12 ",
        mask(UNBLOCK, address(&only(SIGUSR2)), 0, SET_LEN),
    );
    say_heard(b"  heard ");
    say(
        b"  SIG_BLOCK one more ",
        mask(BLOCK, address(&only(1)), 0, SET_LEN),
    );
    say_heard(b"  heard ");
    say(
        b"  SIG_SETMASK none ",
        mask(SET, address(&NONE_AT_ALL), 0, SET_LEN),
    );
    say_heard(b"  heard ");
    send(SIGUSR1);
    say_heard(b"one that isn't blocked: heard ");
}
fn a_child() {
    let me = must(call(GETPID, []));
    Action::heard(0).set(SIGUSR1);
    block_only(THREE);
    must(call(KILL, [me, SIGUSR1]));
    let child = fork();
    if child == 0 {
        say(
            b"a child has its parent's set ",
            (blocked() == THREE).into(),
        );
        block_only(NONE_AT_ALL);
        say_heard(b"  its parent's signal has come to it ");
        exit(0)
    }
    ended(child, 0);
    say(
        b"its parent's set is as before ",
        (blocked() == THREE).into(),
    );
    block_only(NONE_AT_ALL);
    say_heard(b"  its signal comes ");
}

/// "Each of the threads in a process has its own signal mask."
fn a_thread() {
    extern "C" fn thread(_: u64) {
        say(
            b"a thread begins with the set of the one that has made it ",
            (blocked() == THREE).into(),
        );
        block_only(only(1));
        say_set(b"  it blocks others ", blocked());
    }
    block_only(THREE);
    Thread::new(thread, 0).join();
    say(
        b"the first one's is as before ",
        (blocked() == THREE).into(),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            each_way();
            no_address();
            mistakes();
        }
        b"waits" => it_waits(),
        b"fork" => a_child(),
        b"threads" => a_thread(),
        _ => no_such_part(),
    }
}
