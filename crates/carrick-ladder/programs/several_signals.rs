#![no_std]
#![no_main]

//! Several signals are there at once when a call that waits is interrupted. signal(7) says that ordinary signals come in no special order,
//! and real-time ones by their number. It doesn't say which handler then runs first, or what the call says if only one of the two has
//! SA_RESTART. Real Linux has answered that.
//!
//! A child sleeps in `read`, and is stopped. While it's stopped, everything comes that a row says. Then it goes on. So nobody guesses what
//! was there at once.
//!
//! - `several_signals` asks about one thread.
//! - `several_signals threads` asks whose call is interrupted if several threads wait.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_proc::*;
use shared_signals::*;

const SA_RESTART: u64 = 0x1000_0000;
const NODEFER: u64 = 0x4000_0000;
const REAL_TIME: u64 = 40;

fn read(from: u64) -> i64 {
    let mut number = 0i64;
    let answer = call(READ, [from, &raw mut number as u64, 8]);
    if answer == 8 { number } else { answer }
}
/// It keeps the order, and says when it has begun.
extern "C" fn notes(signal: i32, info: *const Info, context: u64) {
    hear(signal, info, context);
    is_handled(signal);
}
fn handles(signal: u64, flags: u64, mask: u64) {
    Action {
        handler: notes as *const () as u64,
        flags: flags | SA_SIGINFO | SA_RESTORER,
        mask,
        ..Action::heard(0)
    }
    .set(signal)
}
/// A child waits in `read`, with these handlers. It's stopped, and meanwhile this comes.
fn ask(words: &[u8], ready: impl Fn(), comes: impl Fn(&Caught, &Writer), handlers: usize) {
    title(words);
    let child = fork();
    if child == 0 {
        let (reader, writer) = Pipe::ends();
        let makes = || {
            let answer = read(reader.0);
            say_heard(b"    handlers, in this order ");
            answer
        };
        let one = Caught::new(READ, &ready, makes);
        one.stops();
        comes(&one, &writer);
        one.hears(SIGCONT);
        one.has_handled(handlers);
        // Without a handler nobody knows whether it goes on already. Then its call has to come back by itself.
        if handlers != 0 && one.sleeps() {
            title(b"    it waits still, and hears 33");
            writer.give(33)
        }
        say(b"    the call says ", one.answer());
        exit(0)
    }
    ended(child, 0)
}
fn one_thread() {
    let both = |one: &Caught, _: &Writer| {
        one.hears(SIGUSR2);
        one.hears(SIGUSR1);
    };
    title(b"SIGUSR2 comes, and then SIGUSR1");
    for (words, first, second) in [
        (&b"  neither has SA_RESTART"[..], 0, 0),
        (b"  only SIGUSR1 has it", SA_RESTART, 0),
        (b"  only SIGUSR2 has it", 0, SA_RESTART),
        (b"  both have it", SA_RESTART, SA_RESTART),
    ] {
        let ready = || {
            handles(SIGUSR1, first, 0);
            handles(SIGUSR2, second, 0)
        };
        ask(words, ready, both, 2);
    }
    let blocks = || {
        handles(SIGUSR1, SA_RESTART, EVERY_ONE);
        handles(SIGUSR2, 0, EVERY_ONE)
    };
    ask(
        b"  only SIGUSR1 has it, and each handler blocks all signals",
        blocks,
        both,
        2,
    );
    let blocks = || {
        handles(SIGUSR1, 0, EVERY_ONE);
        handles(SIGUSR2, SA_RESTART, EVERY_ONE)
    };
    ask(
        b"  only SIGUSR2 has it, and each handler blocks all signals",
        blocks,
        both,
        2,
    );
    let ignores = || {
        Action::plain(IGNORE).set(SIGUSR1);
        handles(SIGUSR2, SA_RESTART, 0)
    };
    ask(
        b"  SIGUSR1 is ignored, and SIGUSR2 has SA_RESTART",
        ignores,
        both,
        1,
    );
    let one_blocked = || {
        handles(SIGUSR1, 0, 0);
        handles(SIGUSR2, SA_RESTART, 0);
        block_only(only(SIGUSR1))
    };
    ask(
        b"  SIGUSR1 is blocked, and SIGUSR2 has SA_RESTART",
        one_blocked,
        both,
        1,
    );

    title(b"more of them");
    let plain = |flags: u64| {
        for signal in [SIGUSR1, SIGUSR2, REAL_TIME, REAL_TIME + 1] {
            handles(signal, flags, 0)
        }
    };
    let ready = || plain(SA_RESTART);
    ask(
        b"  SIGUSR1, three times",
        ready,
        |one, _| (0..3).for_each(|_| one.hears(SIGUSR1)),
        1,
    );
    ask(
        b"  the signals 41, 40, 40, 12 and 10",
        ready,
        |one, _| {
            for signal in [REAL_TIME + 1, REAL_TIME, REAL_TIME, SIGUSR2, SIGUSR1] {
                one.hears(signal)
            }
        },
        5,
    );
    let blocks = || {
        for signal in [SIGUSR1, SIGUSR2, REAL_TIME, REAL_TIME + 1] {
            handles(signal, SA_RESTART, EVERY_ONE)
        }
    };
    ask(
        b"  the same, and each handler blocks all signals",
        blocks,
        |one, _| {
            for signal in [REAL_TIME + 1, REAL_TIME, REAL_TIME, SIGUSR2, SIGUSR1] {
                one.hears(signal)
            }
        },
        5,
    );
    ask(
        b"  the signal 40 twice, with SA_NODEFER",
        || handles(REAL_TIME, SA_RESTART | NODEFER, 0),
        |one, _| {
            one.hears(REAL_TIME);
            one.hears(REAL_TIME)
        },
        2,
    );
    ask(
        b"  10 for the process, and 12 for its only thread",
        ready,
        |one, _| {
            one.hears(SIGUSR1);
            must(call(TGKILL, [one.id, one.id, SIGUSR2]));
        },
        2,
    );

    title(b"what the call waits for comes too");
    for (words, flags) in [
        (&b"  a number, and SIGUSR1"[..], 0),
        (b"  with SA_RESTART", SA_RESTART),
    ] {
        ask(
            words,
            || handles(SIGUSR1, flags, 0),
            |one, writer| {
                writer.give(11);
                one.hears(SIGUSR1)
            },
            1,
        );
    }
    ask(b"  only a number", || (), |_, writer| writer.give(11), 0);
}

/// Two threads of a process sleep in `read`, each at a pipe of its own. One signal comes for them, and has a handler without SA_RESTART.
fn threads() {
    /// What the second thread and everybody else have together.
    #[repr(C)]
    struct Second {
        thread: AtomicU64,
        reads: AtomicU64,
        /// What its call has said, and 1 more, or 0 while it waits.
        answer: AtomicU64,
        /// The thread that has run the handler.
        handles: AtomicU64,
    }
    static SECOND: AtomicU64 = AtomicU64::new(0);
    fn second() -> &'static Second {
        // SAFETY: each row has put a page there that is all 0, and everybody uses it as this.
        unsafe { &*(SECOND.load(Ordering::SeqCst) as *const Second) }
    }
    extern "C" fn who(signal: i32) {
        second()
            .handles
            .store(must(call(GETTID, [])), Ordering::SeqCst);
        is_handled(signal);
    }
    extern "C" fn reads(_: u64) {
        let answer = read(second().reads.load(Ordering::SeqCst));
        second()
            .answer
            .store((answer + 1000) as u64, Ordering::SeqCst);
    }
    let kill = |one: &Caught| one.hears(SIGUSR1);
    let to_the_second = |one: &Caught| {
        let thread = second().thread.load(Ordering::SeqCst);
        must(call(TGKILL, [one.id, thread, SIGUSR1]));
    };
    let stop = |one: &Caught| {
        one.stops();
        one.hears(SIGCONT);
    };
    for (words, first_blocks, comes, handlers) in [
        (
            &b"a signal for the process"[..],
            false,
            &kill as &dyn Fn(&Caught),
            1,
        ),
        (b"the same, and the first thread blocks it", true, &kill, 1),
        (b"a signal for the second thread", false, &to_the_second, 1),
        (b"the process is stopped and goes on", false, &stop, 0),
    ] {
        title(words);
        in_a_child(|| {
            const READ_WRITE: u64 = 3;
            const SHARED_ANONYMOUS: u64 = 0x21;
            let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
            SECOND.store(must(call(MMAP, args)), Ordering::SeqCst);
            let (own, others) = (Pipe::ends(), Pipe::ends());
            let ready = || {
                Action {
                    handler: who as *const () as u64,
                    flags: SA_RESTORER,
                    ..Action::heard(0)
                }
                .set(SIGUSR1);
                second().reads.store(others.0.0, Ordering::SeqCst);
                let thread = Thread::new(reads, 0);
                second().thread.store(thread.id, Ordering::SeqCst);
                if first_blocks {
                    block_only(only(SIGUSR1))
                }
            };
            let makes = || {
                let answer = read(own.0.0);
                // The process stays until the second one has said something too.
                until(|| second().answer.load(Ordering::SeqCst) != 0);
                answer
            };
            let one = Caught::new(READ, ready, makes);
            let thread = second().thread.load(Ordering::SeqCst);
            // Whether it sleeps. If not, it has said something.
            let sleeps = || {
                until_some(|| {
                    let its = sleeps_in(one.id, thread);
                    if second().answer.load(Ordering::SeqCst) != 0 {
                        return Some(false);
                    }
                    (its == Ok(Some(READ))).then_some(true)
                })
            };
            sleeps();
            comes(&one);
            one.has_handled(handlers);
            if handlers != 0 {
                let handles = second().handles.load(Ordering::SeqCst);
                say(
                    b"  the handler runs in thread ",
                    if handles == one.id {
                        1
                    } else if handles == thread {
                        2
                    } else {
                        0
                    },
                );
            }
            // Whoever still waits hears a number.
            own.1.give(33);
            others.1.give(33);
            say(b"  the first one's call says ", one.answer());
            say(
                b"  the second one's ",
                second().answer.load(Ordering::SeqCst) as i64 - 1000,
            );
        })
    }
}
/// Everything that this makes goes with it.
#[track_caller]
fn in_a_child(does: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}

fn main(start: Start) {
    match start.part {
        b"" => one_thread(),
        b"threads" => threads(),
        _ => no_such_part(),
    }
}
