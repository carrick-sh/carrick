#![no_std]
#![no_main]

//! A thread sleeps in a wait for a group, and another thread moves a child there that has ended already. wait(2) says that a wait for a
//! group is about "any child process whose process group ID is equal" to that, but not whether a sleeper looks again when that changes.
//! `wait4_threads` asks the same about a child that ends later, and `regroup` about children that leave the group.
//!
//! What the sleeper hears in the end says what has woken it. Another child of the group ends last, and a wait looks at the older children
//! first. So if that other one is older, the sleeper hears of it only if the move didn't wake it.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

const WNOHANG: u64 = 1;

/// A child that ends when it's told to.
struct Child {
    id: u64,
    may_end: Writer,
}
impl Child {
    fn new(code: u64) -> Child {
        let pipe = Pipe::new();
        let id = fork();
        if id == 0 {
            pipe.reader().take();
            exit(code)
        }
        let may_end = pipe.writer();
        Child { id, may_end }
    }
    /// It has ended when this comes back, and nobody has collected it.
    fn ends(&self) {
        self.may_end.give(1);
        has_ended(self.id)
    }
}

static GROUP: AtomicU64 = AtomicU64::new(0);
static ANSWER: AtomicI64 = AtomicI64::new(0);
/// Waits for the group.
extern "C" fn waits(_: u64) {
    ANSWER.store(call(WAIT4, [of_the_group(), 0, 0]), Ordering::SeqCst)
}
fn of_the_group() -> u64 {
    GROUP.load(Ordering::SeqCst).wrapping_neg()
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    let me = must(call(GETPID, []));
    title(b"a thread waits for a group, where one child is. Another child has ended, and is moved there. Then the first one ends too");
    for (words, moved_is_older) in [
        (&b"the moved one is younger"[..], false),
        (b"the moved one is older", true),
    ] {
        title(words);
        let both = [Child::new(1), Child::new(2)];
        let [older, younger] = &both;
        let (moved, stays) = if moved_is_older {
            (older, younger)
        } else {
            (younger, older)
        };
        let outside = Child::new(3);
        must(call(SETPGID, [stays.id, stays.id]));
        GROUP.store(stays.id, Ordering::SeqCst);
        moved.ends();
        let thread = Thread::new(waits, 0);
        until(|| match sleeps_in(me, thread.id) {
            Ok(one) => one == Some(WAIT4),
            Err(why) => stop(b"  nobody says where the thread is: ", why),
        });
        say(b"  setpgid says ", call(SETPGID, [moved.id, stays.id]));
        // Somebody else ends meanwhile. That isn't for this wait.
        outside.ends();
        stays.ends();
        thread.join();
        let answer = ANSWER.load(Ordering::SeqCst);
        say(
            b"  the thread hears of the moved one ",
            is(answer, moved.id),
        );
        say(b"    of the one that has ended last ", is(answer, stays.id));
        let next = call(WAIT4, [of_the_group(), 0, WNOHANG]);
        say(
            b"  another wait then hears of the moved one ",
            is(next, moved.id),
        );
        say(b"    of the other one ", is(next, stays.id));
        say(
            b"  then there is none ",
            call(WAIT4, [of_the_group(), 0, WNOHANG]),
        );
        ended(outside.id, 3);
        for child in both {
            child.may_end.close()
        }
        outside.may_end.close();
    }
}
