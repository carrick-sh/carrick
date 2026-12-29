#![no_std]
#![no_main]

//! Who hears that a child has stopped, when the manual pages don't say it: signal(7), wait(2), clone(2).
//!
//! - `stop_news` asks which signal a parent gets for a stop if its child names another one for its end, and which child a wait for any
//!   gives if one has stopped and the other one has ended.
//! - `stop_news orphans` asks what the new parent hears of an orphan that has stopped, or goes on again.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WUNTRACED: u64 = 2;
const WSTOPPED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 1 << 24;
/// Children that send another signal than SIGCHLD too.
const WALL: u64 = 1 << 30;
const P_PID: u64 = 1;
const ANYBODY: u64 = u64::MAX;

/// A child that sleeps until somebody kills it, and names this signal for its end.
#[track_caller]
fn sleeper(at_its_end: u64) -> u64 {
    let id = must(call(CLONE, [at_its_end]));
    if id == 0 {
        // Every signal that it could wait for ends it, stops it or lets it go on.
        loop {
            let long = [1000u64, 0];
            call(NANOSLEEP, [long.as_ptr() as u64]);
        }
    }
    id
}
/// Waits until this has happened to that child, and leaves the news for the next wait.
#[track_caller]
fn once(child: u64, has: u64) {
    must(call(WAITID, [P_PID, child, 0, has | WNOWAIT | WALL]));
}
/// A wait for this one or for anybody, which doesn't sleep.
#[track_caller]
fn hears(words: &[u8], whom: u64, options: u64, children: &[u64]) {
    let mut status = 0u32;
    let args = [whom, &raw mut status as u64, options | WNOHANG | WALL];
    let who = must(call(WAIT4, args));
    let which = children.iter().position(|&child| child == who);
    say(words, which.map_or(0, |which| which as i64 + 1));
    if who != 0 {
        say(b"      its status ", status.into());
    }
}
#[track_caller]
fn stops(child: u64) {
    must(call(KILL, [child, SIGSTOP]));
    once(child, WSTOPPED);
}
#[track_caller]
fn goes_on(child: u64) {
    must(call(KILL, [child, SIGCONT]));
    once(child, WCONTINUED);
}
#[track_caller]
fn ends(child: u64) {
    must(call(KILL, [child, SIGKILL]));
    once(child, WEXITED);
}
#[track_caller]
fn is_gone(child: u64) {
    must(call(WAIT4, [child, 0, WALL]));
}

/// What this process has got by now. These have to be among it. A child that goes on sends its parent the signal itself, once it runs, and
/// a wait may hear of it before that. So this waits for them, but not for ever.
#[track_caller]
fn has_got(words: &[u8], those: &[u64]) {
    let late = time_by(MONOTONIC) + 10_000_000_000;
    let all = those.iter().fold(NONE_AT_ALL, |all, &one| all | only(one));
    until(|| waiting() & all == all || time_by(MONOTONIC) > late);
    // Time for one that nobody expects.
    a_moment();
    say_set(words, waiting());
}
/// In a process of its own, so that nothing waits there before.
#[track_caller]
fn beside(does: impl Fn()) {
    let id = fork();
    if id == 0 {
        block_only(EVERY_ONE);
        does();
        exit(0)
    }
    ended(id, 0);
}
fn which_signal() {
    for (words, at_its_end) in [
        (&b"a child that sends SIGCHLD at its end"[..], SIGCHLD),
        (b"one that sends SIGUSR1", SIGUSR1),
        (b"one that sends nothing", 0),
    ] {
        title(words);
        beside(|| {
            let child = sleeper(at_its_end);
            stops(child);
            has_got(b"  it stops, and its parent gets ", &[SIGCHLD]);
            ends(child);
            let both = [SIGCHLD, at_its_end];
            let those = if at_its_end == 0 { &both[..1] } else { &both };
            has_got(b"  it's killed, and by now its parent has got ", those);
            is_gone(child);
        });
        beside(|| {
            let child = sleeper(at_its_end);
            Action::plain(IGNORE).set(SIGCHLD);
            stops(child);
            has_got(b"  the parent ignores SIGCHLD. After a stop ", &[]);
            Action::plain(DEFAULT).set(SIGCHLD);
            goes_on(child);
            has_got(b"  it goes on, and nobody ignores anything ", &[SIGCHLD]);
            ends(child);
            is_gone(child);
        });
    }
}
fn which_child() {
    for (words, older_ends) in [
        (
            &b"the first child has stopped, and the second has ended"[..],
            false,
        ),
        (
            b"the first child has ended, and the second has stopped",
            true,
        ),
    ] {
        title(words);
        let both = [sleeper(SIGCHLD), sleeper(SIGCHLD)];
        let [first, second] = both;
        let (stopped, ended) = if older_ends {
            (second, first)
        } else {
            (first, second)
        };
        ends(ended);
        stops(stopped);
        hears(b"  a wait for any gives number ", ANYBODY, WUNTRACED, &both);
        hears(b"  the next one ", ANYBODY, WUNTRACED, &both);
        hears(b"  the next one ", ANYBODY, WUNTRACED, &both);
        ends(stopped);
        is_gone(stopped);
    }
}
/// A child of this one makes a sleeper, does something to it, and ends. Then the sleeper is this one's.
#[track_caller]
fn orphan(does: impl Fn(u64)) -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    // No pipe: the sleeper would have its other end, and whoever reads there would wait for ever once its parent has given up.
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    let page = must(call(MMAP, args));
    // SAFETY: a new page that is all 0, and both use it as this.
    let number = unsafe { &*(page as *const AtomicU64) };
    let parent = fork();
    if parent == 0 {
        let child = sleeper(SIGCHLD);
        number.store(child, Ordering::SeqCst);
        does(child);
        exit(0)
    }
    // From now on the child is this one's.
    ended(parent, 0);
    number.load(Ordering::SeqCst)
}
fn orphans() {
    let looks = |child: u64| {
        let one = [child];
        hears(b"  its new parent hears of a stop ", child, WUNTRACED, &one);
        hears(b"  once more ", child, WUNTRACED, &one);
        hears(b"  that it goes on ", child, WCONTINUED, &one);
        ends(child);
        is_gone(child);
    };
    title(b"a child has stopped, and nobody has asked before its parent ends");
    looks(orphan(stops));
    title(b"its parent has asked");
    looks(orphan(|child| {
        stops(child);
        hears(
            b"  its first parent hears of a stop ",
            child,
            WUNTRACED,
            &[child],
        );
    }));
    title(b"it goes on again, and nobody has asked for either");
    looks(orphan(|child| {
        stops(child);
        goes_on(child);
    }));
}
fn main(start: Start) {
    match start.part {
        b"" => {
            which_signal();
            which_child()
        }
        b"orphans" => orphans(),
        _ => no_such_part(),
    }
}
