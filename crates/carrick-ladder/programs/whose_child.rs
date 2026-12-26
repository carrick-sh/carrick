#![no_std]
#![no_main]

//! A child has ended, and its parent holds SIGCHLD back. Then a program sends SIGCHLD by hand. Which of them tells of the child?
//!
//! - It's sent to the process, or to the thread. signal(7) says that one signal of a kind waits for the process, and one for each thread.
//! - The parent has ignored SIGCHLD in between, and then has a handler again. sigaction(2) says that this drops a signal that waits.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// It has ended with 7, its parent holds SIGCHLD back, and this happens then. Whom does the handler hear of?
fn hears(words: &[u8], then: impl FnOnce()) {
    title(words);
    block_only(only(SIGCHLD));
    let child = fork();
    if child == 0 {
        exit(7)
    }
    has_ended(child);
    then();
    block_only(NONE_AT_ALL);
    say(b"  handlers that have run ", how_many());
    heard(|info, _| {
        let is_its = info.pid as u64 == child;
        say(b"    it tells of the child ", is_its.into());
        if is_its {
            say(b"      how it has ended ", info.value as i32 as i64)
        }
    });
    ended(child, 7)
}
/// SIGCHLD does nothing for a moment, and then it has its handler again.
fn ignores_it() {
    Action::plain(IGNORE).set(SIGCHLD);
    Action::heard(0).set(SIGCHLD)
}
fn to_the_thread() {
    let me = must(call(GETTID, []));
    must(call(TKILL, [me, SIGCHLD]));
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    Action::heard(0).set(SIGCHLD);
    hears(b"a child has ended", || ());
    hears(b"and SIGCHLD is sent to the process", || send(SIGCHLD));
    hears(b"and SIGCHLD is sent to the thread", to_the_thread);
    hears(b"and SIGCHLD was ignored in between", ignores_it);
    hears(b"and it was ignored, and then sent to the process", || {
        ignores_it();
        send(SIGCHLD)
    });
    hears(b"and it was sent to the process, and then ignored", || {
        send(SIGCHLD);
        ignores_it()
    })
}
