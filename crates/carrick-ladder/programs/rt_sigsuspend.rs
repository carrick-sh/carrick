#![no_std]
#![no_main]

//! sigsuspend(2) and pause(2): a process sleeps until a handler has run. The page of sigsuspend doesn't say which mistake wins. Real Linux
//! has answered that.
//!
//! - `rt_sigsuspend` asks about signals that have come before, so nobody depends on when they come.
//! - `rt_sigsuspend sleeps` asks about signals that come while it sleeps.
//! - `rt_sigsuspend pause` asks the same about `pause`, which has no set of its own. Only x86-64 has that call.

use core::sync::atomic::{AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_RESTART: u64 = 0x1000_0000;
const WUNTRACED: u64 = 2;

fn suspend(set: u64) -> i64 {
    call(RT_SIGSUSPEND, [&raw const set as u64, SET_LEN])
}
/// Which signals a handler has heard, and what was blocked meanwhile.
fn say_after(words: &[u8], answer: i64) {
    say(words, answer);
    say(b"    heard ", how_many());
    heard(|info, blocked| {
        say(b"      signal ", info.signal.into());
        say_set(b"        blocked meanwhile ", blocked);
    });
    say_set(b"    blocked afterwards ", blocked());
    say_set(b"    waiting ", waiting());
}
fn handlers(flags: u64) {
    for signal in [SIGUSR1, SIGUSR2, 40] {
        Action {
            mask: NONE_AT_ALL,
            ..Action::heard(flags)
        }
        .set(signal);
    }
}
fn what_is_there() {
    let three = only(SIGUSR1) | only(SIGUSR2) | only(40);
    handlers(0);
    block_only(three);
    title(b"SIGUSR1, SIGUSR2 and 40 are blocked");
    send(SIGUSR1);
    say_after(b"  10 has come, and none is blocked ", suspend(NONE_AT_ALL));
    send(SIGUSR1);
    send(SIGUSR2);
    say_after(
        b"  10 and 12 have come, and 10 and 1 are blocked ",
        suspend(only(SIGUSR1) | only(1)),
    );
    say_after(b"  every one is blocked but 10 ", suspend(!only(SIGUSR1)));
    send(SIGUSR1);
    send(SIGUSR2);
    must(queue(must(call(GETPID, [])), 40, 1));
    must(queue(must(call(GETPID, [])), 40, 2));
    say_after(
        b"  10, 12, and 40 twice have come, and none is blocked ",
        suspend(NONE_AT_ALL),
    );
    handlers(SA_RESTART);
    send(SIGUSR1);
    say_after(b"  with SA_RESTART ", suspend(NONE_AT_ALL));
    handlers(0);
    title(b"a signal that is ignored doesn't end it");
    Action::plain(DEFAULT).set(SIGURG);
    block_only(three | only(SIGURG));
    send(SIGURG);
    send(SIGUSR1);
    say_after(b"  23 and 10 have come ", suspend(NONE_AT_ALL));
    title(b"a child sleeps, and has no handler");
    for (words, signal, set) in [
        (
            &b"  SIGTERM has come, and none is blocked "[..],
            SIGTERM,
            NONE_AT_ALL,
        ),
        // Nobody can block it.
        (
            b"  its parent sends SIGKILL, and every one is blocked ",
            SIGKILL,
            EVERY_ONE,
        ),
    ] {
        Action::plain(DEFAULT).set(SIGTERM);
        block_only(EVERY_ONE);
        let child = fork();
        if child == 0 {
            suspend(set);
            exit(0)
        }
        must(call(KILL, [child, signal]));
        say(words, end_of(child).into());
    }
    title(b"a child is stopped while it sleeps, and goes on");
    let child = fork();
    if child == 0 {
        // SIGSTOP comes at any time, before it sleeps or after that.
        let answer = suspend(!only(SIGUSR1));
        say_after(b"  the child's ", answer);
        exit(0)
    }
    must(call(KILL, [child, SIGSTOP]));
    let mut status = 0u32;
    must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
    say(b"  its parent waits ", status.into());
    must(call(KILL, [child, SIGCONT]));
    must(call(KILL, [child, SIGUSR1]));
    say(b"  its end ", end_of(child).into());
}
fn mistakes() {
    block_only(only(3));
    let set = NONE_AT_ALL;
    let good = &raw const set as u64;
    title(b"wrong lengths and addresses");
    for (words, set, len) in [
        (&b"  length 0 "[..], good, 0),
        (b"  length 4 ", good, 4),
        (b"  length 16 ", good, 16),
        (b"  length 2^32 + 8 ", good, HIGH | 8),
        (b"  the largest number ", good, u64::MAX),
        (b"  nowhere ", NOWHERE, SET_LEN),
        (b"  no set ", 0, SET_LEN),
        (b"  the kernel's ", KERNELS, SET_LEN),
        (b"  nowhere, and length 4 ", NOWHERE, 4),
    ] {
        say(words, call(RT_SIGSUSPEND, [set, len]));
        say_set(b"    blocked are ", blocked());
    }
}

/// On arm64 there is no such call. A libc does it with another one there, and this is the same: what is blocked now stays blocked.
/// The set that is blocked has SIGUSR2 in it, before and while it sleeps.
fn asleep(sleeps: fn() -> i64) {
    block_only(only(SIGUSR2));
    Action::plain(DEFAULT).set(SIGURG);
    for (words, flags) in [
        (&b"a handler hears a signal "[..], 0),
        (b"  with SA_RESTART ", SA_RESTART),
    ] {
        Action {
            handler: counts as *const () as u64,
            ..Action::heard(flags)
        }
        .set(SIGUSR1);
        let caller = Caller::new(SIGUSR1);
        let answer = sleeps();
        caller.enough();
        say(words, answer);
        say_set(b"    blocked afterwards ", blocked());
    }
    // Most of the first ones come while it sleeps. Only the one with a handler ends that, and it comes until this process is awake.
    COUNT.store(0, Ordering::Relaxed);
    let awake = Together::new();
    let parent = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        let tell = |signal: u64| {
            must(call(KILL, [parent, signal]));
            must(call(NANOSLEEP, [[0u64, 1_000_000].as_ptr() as u64]));
        };
        for signal in [SIGURG; 20].into_iter().chain([SIGUSR2]) {
            tell(signal)
        }
        while awake.get() == 0 {
            tell(SIGUSR1)
        }
        exit(0)
    }
    let answer = sleeps();
    let heard = COUNT.load(Ordering::Relaxed);
    awake.add();
    // One more may come, and it would end the wait for the child.
    block_only(only(SIGUSR1) | only(SIGUSR2));
    ended(child, 0);
    say(
        b"signals that are ignored, one that is blocked, and one with a handler ",
        answer,
    );
    say(b"  the handler has run ", (heard > 0).into());
    say_set(b"  waiting ", waiting() & only(SIGUSR2));
    block_only(only(SIGUSR2));
    Action::plain(IGNORE).set(SIGUSR2);
    Action::plain(DEFAULT).set(SIGUSR2);
    // This one waits for a signal, and one that it has no handler for ends it.
    let child = fork();
    if child == 0 {
        sleeps();
        exit(0)
    }
    must(call(KILL, [child, SIGTERM]));
    say(b"SIGTERM ends a child that sleeps ", end_of(child).into());
}
static COUNT: AtomicUsize = AtomicUsize::new(0);
extern "C" fn counts(_: i32) {
    COUNT.fetch_add(1, Ordering::Relaxed);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            what_is_there();
            mistakes();
        }
        b"sleeps" => asleep(|| suspend(only(SIGUSR2))),
        b"pause" => {
            only_on_x86();
            const PAUSE: u64 = 34;
            asleep(|| call(PAUSE, []))
        }
        _ => no_such_part(),
    }
}
