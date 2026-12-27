#![no_std]
#![no_main]

//! A thread sleeps in a read of what comes from outside, and another thread of its process sends a signal: signal(7), "Interruption of
//! system calls and library functions by signal handlers". Without SA_RESTART the read answers EINTR, and with it the read goes on. If the
//! signal is ignored, or the thread holds it back, the read hears nothing of it.
//!
//! **Whoever starts it answers each line `more N`** with the next N letters, as for `hears_letters`, and closes the input after the line
//! `the end`. If a file is open as number 3, that is its input.
//!
//! Nobody here can ask whether the thread sleeps already. So the signal comes many times, each one after the handler has run for the last.
//! The first may be too early, and the answers are the same then. If the read has to end, the next one leaves the thread twice as much
//! time as the last. Otherwise a slow CPU would have the next signal before the thread is back in its program, and only run handlers.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const DUP3: u64 = number(292, 24);
const SA_RESTART: u64 = 0x1000_0000;
/// So often the signal comes if the read goes on.
const OFTEN: u64 = 100;
const TURNS: u64 = 10;

/// Whom the signal is for.
#[derive(Clone, Copy, PartialEq)]
enum For {
    TheThread,
    /// Everybody else holds it back.
    TheProcess,
}
/// What the signal does.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    Ends,
    Restarts,
    Nothing,
    /// The thread holds it back.
    Waits,
}
/// The thread that reads.
static READER: AtomicU64 = AtomicU64::new(0);
/// How often a handler has run there, and how often elsewhere.
static THERE: AtomicU64 = AtomicU64::new(0);
static ELSEWHERE: AtomicI64 = AtomicI64::new(0);
/// What the read has answered: a letter by its number, or the answer if that isn't 1.
static ANSWER: AtomicI64 = AtomicI64::new(NOT_YET);
const NOT_YET: i64 = i64::MIN;
/// The thread may leave. Before that, no signal can miss it.
static MAY_LEAVE: AtomicU64 = AtomicU64::new(0);

fn my_thread() -> u64 {
    must(call(GETTID, []))
}
extern "C" fn hears(_: i32) {
    if my_thread() == READER.load(SeqCst) {
        THERE.fetch_add(1, SeqCst);
    } else {
        ELSEWHERE.fetch_add(1, SeqCst);
    }
}
fn letter() -> i64 {
    let mut byte = 0u8;
    match call(READ, [0, &raw mut byte as u64, 1]) {
        1 => byte.into(),
        other => other,
    }
}
extern "C" fn reads(holds_back: u64) {
    block_only(holds_back);
    READER.store(my_thread(), SeqCst);
    ANSWER.store(letter(), SeqCst);
    until(|| MAY_LEAVE.load(SeqCst) != 0)
}
fn asks(words: &[u8], whom: For, does: Does) {
    title(words);
    let restarts = if does == Does::Restarts {
        SA_RESTART
    } else {
        0
    };
    let handler = match does {
        Does::Nothing => IGNORE,
        _ => hears as *const () as u64,
    };
    Action {
        handler,
        flags: SA_RESTORER | restarts,
        restorer: back as *const () as u64,
        mask: 0,
    }
    .set(SIGUSR1);
    READER.store(0, SeqCst);
    THERE.store(0, SeqCst);
    ANSWER.store(NOT_YET, SeqCst);
    MAY_LEAVE.store(0, SeqCst);
    let this = only(SIGUSR1);
    block_only(if whom == For::TheProcess {
        this
    } else {
        NONE_AT_ALL
    });
    let thread = Thread::new(
        reads,
        if does == Does::Waits {
            this
        } else {
            NONE_AT_ALL
        },
    );
    until(|| READER.load(SeqCst) != 0);
    let process = must(call(GETPID, []));
    let has_answered = || ANSWER.load(SeqCst) != NOT_YET;
    // So often everybody else has a turn before the next one.
    let sends = |turns: u64| {
        let before = THERE.load(SeqCst);
        must(match whom {
            For::TheThread => call(TGKILL, [process, READER.load(SeqCst), SIGUSR1]),
            For::TheProcess => call(KILL, [process, SIGUSR1]),
        });
        if matches!(does, Does::Ends | Does::Restarts) {
            until(|| THERE.load(SeqCst) != before || has_answered())
        } else {
            until(|| true)
        }
        // The thread comes back to its read, or goes on.
        for _ in 0..turns {
            until(|| true)
        }
    };
    if does == Does::Ends {
        let mut turns = TURNS;
        while !has_answered() {
            sends(turns);
            turns *= 2
        }
    } else {
        for _ in 0..OFTEN {
            sends(TURNS)
        }
        say(b"  the read has ended ", has_answered().into());
        title(b"more 1");
    }
    MAY_LEAVE.store(1, SeqCst);
    thread.join();
    say(b"  what it answers ", ANSWER.load(SeqCst));
    block_only(NONE_AT_ALL);
}

fn main(_: Start) {
    // Mostly it says that there is no number 3.
    call(DUP3, [3, 0, 0]);
    let (thread, process) = (For::TheThread, For::TheProcess);
    asks(b"for the thread", thread, Does::Ends);
    asks(b"for the process", process, Does::Ends);
    title(b"more 1");
    say(b"  the next letter ", letter());
    asks(b"for the thread, with SA_RESTART", thread, Does::Restarts);
    asks(b"for the process, with SA_RESTART", process, Does::Restarts);
    asks(b"ignored", thread, Does::Nothing);
    asks(b"held back by the thread", thread, Does::Waits);
    say(
        b"a handler has run in another thread ",
        ELSEWHERE.load(SeqCst),
    );
    title(b"the end");
    say(b"  nobody gives any more ", letter());
}
