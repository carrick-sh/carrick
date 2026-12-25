#![no_std]
#![no_main]

//! Process 1 waits for none of its children: it has SA_NOCLDWAIT, sigaction(2). One of them ends, and leaves it very many that have ended
//! before. They leave nothing to wait for either, but SIGCHLD comes for them. The pages don't say until when.
//!
//! On real Linux it has come before a wait says ECHILD, and it never comes after that, also while those children are only just going. So
//! a program that has heard ECHILD knows that this was the last SIGCHLD of them.
//!
//! This has to be the first process of its container, because that one gets the children that others leave behind.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_NOCLDWAIT: u64 = 2;
const WALL: u64 = 1 << 30;
const ECHILD: i64 = -10;
const ESRCH: i64 = -3;
/// So many that carrick lets go of them in many steps.
const CHILDREN: usize = 1_000;

fn wants(handler: u64, flags: u64) {
    let action = Action {
        flags,
        ..Action::plain(handler)
    };
    action.set(SIGCHLD)
}
/// It makes them, waits until each has ended, and says the number of the last one. Then it ends with this signal, or with none.
fn parent(signal: u64) -> (u64, u64) {
    let last = Pipe::new();
    let child = must(call(CLONE, [signal]));
    if child == 0 {
        wants(DEFAULT, 0);
        let mut each = 0;
        for _ in 0..CHILDREN {
            each = fork();
            if each == 0 {
                exit(0)
            }
            has_ended(each)
        }
        last.writer().give(each as i64);
        exit(0)
    }
    (child, last.reader().take() as u64)
}
fn asks(words: &[u8], signal: u64) {
    title(words);
    wants(DEFAULT, SA_NOCLDWAIT);
    let (parent, last) = parent(signal);
    if signal != SIGCHLD {
        // SA_NOCLDWAIT is only for a child that ends with SIGCHLD. So this one can be waited for once.
        say(
            b"  a wait for it ",
            is(call(WAIT4, [parent, 0, WALL]), parent),
        )
    }
    // Not for any child: under `refuses calls` there is another one.
    let answer = call(WAIT4, [parent, 0, WALL]);
    say(b"  a wait for it, and nobody is there ", answer);
    if answer != ECHILD {
        exit(1)
    }
    say_set(b"  these wait ", waiting());
    // Whoever ignores a signal has none waiting: sigaction(2).
    wants(IGNORE, SA_NOCLDWAIT);
    wants(DEFAULT, SA_NOCLDWAIT);
    say_set(b"  these wait, once it has been ignored ", waiting());
    until(|| {
        let answer = call(KILL, [last]);
        answer == ESRCH || must(answer) != 0
    });
    say_set(b"  these wait, once the last child has gone ", waiting())
}

fn main(_: Start) {
    if must(call(GETPID, [])) != 1 {
        title(b"this has to be process 1");
        exit(2)
    }
    block_only(only(SIGCHLD));
    asks(b"its parent ends with SIGCHLD", SIGCHLD);
    asks(b"its parent ends without a signal", 0)
}
