#![no_std]
#![no_main]

//! A handler for SIGCHLD with `SA_NOCLDWAIT`: sigaction(2), "do not transform children into zombies when they terminate". The page leaves
//! open whether the handler still hears of a child then: "POSIX.1 leaves it unspecified whether a SIGCHLD signal is generated".
//!
//! Each question is asked without the flag too, so that one sees what it changes.

use core::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_NOCLDWAIT: u64 = 2;
/// Any child, for wait4(2).
const ANY: u64 = -1i64 as u64;

/// What the handler has been told of the last child, and what a wait has said in it. The parent keeps `SIGCHLD` back while it reads them.
static RUNS: AtomicUsize = AtomicUsize::new(0);
static TOLD: [AtomicI64; 4] = [const { AtomicI64::new(0) }; 4];
static WAITED: AtomicI64 = AtomicI64::new(0);
/// As most programs write it: the handler waits for whoever has ended.
extern "C" fn waits(_: i32, info: *const Info, _: u64) {
    // SAFETY: the kernel has given it a whole one.
    let info = unsafe { *info };
    // `si_status` is the first half of what `value` is for a signal with a value.
    let told = [info.signal, info.code, info.value as i32, info.pid];
    for (place, now) in TOLD.iter().zip(told) {
        place.store(now.into(), Ordering::SeqCst)
    }
    WAITED.store(call(WAIT4, [ANY, 0, WNOHANG]), Ordering::SeqCst);
    RUNS.fetch_add(1, Ordering::SeqCst);
}
/// Says how often the handler has run since the last time, and what it knows of `child`.
fn say_told(child: u64) {
    say(
        b"    its handler has run ",
        RUNS.swap(0, Ordering::SeqCst) as i64,
    );
    let [signal, code, status, pid] = TOLD.each_ref().map(|told| told.swap(0, Ordering::SeqCst));
    say(b"      signal ", signal);
    say(b"      code ", code);
    say(b"      status ", status);
    say(b"      it names the child ", (pid == child as i64).into());
    say(
        b"      a wait in it says ",
        is(WAITED.swap(0, Ordering::SeqCst), child),
    );
}
/// A child that does this at once.
fn child(does: fn()) -> u64 {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    child
}

fn main(_: Start) {
    for (words, flag) in [
        (&b"a handler with SA_NOCLDWAIT"[..], SA_NOCLDWAIT),
        (b"a handler without it", 0),
    ] {
        title(words);
        block_only(only(SIGCHLD));
        Action {
            handler: waits as *const () as u64,
            ..Action::heard(flag)
        }
        .set(SIGCHLD);
        for (words, does) in [
            (&b"  a child ends with 3"[..], (|| exit(3)) as fn()),
            (b"  a child is killed", || send(SIGKILL)),
        ] {
            title(words);
            let one = child(does);
            // The signal comes with the end, and nothing else sends one.
            until(|| waiting() == only(SIGCHLD));
            block_only(NONE_AT_ALL);
            block_only(only(SIGCHLD));
            say_told(one);
            say(b"    a wait after that ", call(WAIT4, [one, 0, WNOHANG]));
        }
        title(b"  two end while the signal is held back");
        let first = child(|| ());
        until(|| waiting() == only(SIGCHLD));
        let second = child(|| ());
        // With the flag, that is over when the second one has gone.
        if flag == 0 {
            has_ended(second)
        } else {
            say(b"    a wait for the second ", call(WAIT4, [second]))
        }
        block_only(NONE_AT_ALL);
        block_only(only(SIGCHLD));
        say_told(first);
        let left = [first, second].map(|one| is(call(WAIT4, [one, 0, WNOHANG]), one));
        say(b"    a wait for the first ", left[0]);
        say(b"    a wait for the second ", left[1]);
    }
    title(b"its parent sits in a wait, and nothing is held back");
    Action {
        handler: waits as *const () as u64,
        ..Action::heard(SA_NOCLDWAIT)
    }
    .set(SIGCHLD);
    block_only(NONE_AT_ALL);
    let one = child(|| a_moment());
    say(b"  the wait says ", call(WAIT4, [one]));
    block_only(only(SIGCHLD));
    say_told(one);
}
