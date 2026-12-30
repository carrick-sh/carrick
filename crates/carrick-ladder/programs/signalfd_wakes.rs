#![no_std]
#![no_main]

//! signalfd(2): who wakes in a `read` or a `poll` of one. The page says nothing of a set that somebody changes meanwhile, nor who gets a
//! signal that has a handler too.

mod shared;
mod shared_proc;
mod shared_signals;
mod shared_sleeper;
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};
use shared::*;
use shared_signals::*;
use shared_sleeper::*;

fn polls(one: u64) -> i64 {
    poll_for(one, POLLIN)
}
/// Whether the program had come to its next step before this one woke. That is 100 more than it says otherwise.
fn polls_and_looks(one: u64) -> i64 {
    polls(one) + 100 * STEP.load(SeqCst) as i64
}
fn reads_and_looks(one: u64) -> i64 {
    next(one) + 100 * STEP.load(SeqCst) as i64
}
type Way = (&'static [u8], fn(u64) -> i64, u64);

fn another_set() {
    title(b"SIGUSR1 waits, and isn't in the set. Now another thread puts it in");
    const WAYS: [Way; 2] = [(b"  poll ", polls, PPOLL), (b"  read ", next, READ)];
    for (words, does, call) in WAYS {
        let one = must(signalfd(NEW, only(SIGUSR2), 0));
        send(SIGUSR1);
        let task = Task::new(does, one);
        let sleeper = Sleeper::new(&task, call);
        // Nothing else wakes it.
        must(signalfd(one, only(SIGUSR1), 0));
        say(words, sleeper.ends());
        must(self::call(CLOSE, [one]));
        takes_all()
    }
    // On real Linux it sleeps on until another signal comes, also if that isn't in the set. A kernel that wakes it at once shows by a number
    // without the 100, unless the thread is so slow that it comes after the next step. So this is never red by luck, but it may be green.
    title(b"a child does it, and then its parent gets SIGUSR2");
    const LOOK: [Way; 2] = [
        (b"  poll ", polls_and_looks, PPOLL),
        (b"  read ", reads_and_looks, READ),
    ];
    for (words, does, call) in LOOK {
        STEP.store(0, SeqCst);
        let one = must(signalfd(NEW, only(SIGUSR2), 0));
        send(SIGUSR1);
        let task = Task::new(does, one);
        let sleeper = Sleeper::new(&task, call);
        let child = Helper::new(|| {
            must(signalfd(one, only(SIGUSR1), 0));
        });
        STEP.store(1, SeqCst);
        send(SIGUSR2);
        say(words, sleeper.ends());
        child.ends();
        must(self::call(CLOSE, [one]));
        takes_all()
    }
}
fn two_threads() {
    title(b"one signal, and two threads");
    let one = must(signalfd(NEW, only(SIGUSR1), 0));
    let tasks = [Task::new(polls, one), Task::new(polls, one)];
    let both = tasks.each_ref().map(|task| Sleeper::new(task, PPOLL));
    send(SIGUSR1);
    for one in both {
        say(b"  in poll, each says ", one.ends())
    }
    takes_all();
    let tasks = [Task::new(next, one), Task::new(next, one)];
    let both = tasks.each_ref().map(|task| Sleeper::new(task, READ));
    send(SIGUSR1);
    until(|| both.iter().any(Sleeper::is_done));
    send(SIGUSR1);
    for one in both {
        say(b"  in read, each gets one of two ", one.ends())
    }
    // Neither has left one.
    let all = must(signalfd(NEW, EVERY_ONE, O_NONBLOCK));
    say(b"    another read ", next(all));
}
/// The first thread sleeps in a `read`, and holds these back no more. Another one sends.
fn not_held_back() {
    const IS_OVER: u64 = 2;
    static FIRST: AtomicU64 = AtomicU64::new(0);
    extern "C" fn sends(signal: u64) {
        let (process, first) = (must(call(GETPID, [])), FIRST.load(SeqCst));
        until(|| {
            // Its call is over already. It says why.
            let is_over = STEP.load(SeqCst) == IS_OVER;
            is_over
                || match shared_proc::sleeps_in(process, first) {
                    Ok(call) => call == Some(READ),
                    Err(why) => stop(b"nobody says in which call it sleeps: ", why),
                }
        });
        if signal == SIGURG {
            send(SIGURG);
            // Nobody wakes for that. If somebody does, `read` says so.
            send(SIGUSR2);
        } else {
            must(call(TKILL, [first, signal]));
        }
    }
    FIRST.store(must(call(GETTID, [])), SeqCst);
    let one = must(signalfd(
        NEW,
        only(SIGUSR1) | only(SIGUSR2) | only(SIGURG),
        0,
    ));
    title(b"a read sleeps, and its thread doesn't hold the signal back");
    Action::heard(0).set(SIGUSR1);
    STEP.store(0, SeqCst);
    let sender = Thread::new(sends, SIGUSR1);
    block_only(!only(SIGUSR1));
    let answer = next(one);
    STEP.store(IS_OVER, SeqCst);
    block_only(EVERY_ONE);
    say(b"  it has a handler. read ", answer);
    say(b"    heard ", how_many());
    sender.join();
    STEP.store(0, SeqCst);
    let sender = Thread::new(sends, SIGURG);
    block_only(!only(SIGURG));
    let answer = next(one);
    STEP.store(IS_OVER, SeqCst);
    block_only(EVERY_ONE);
    say(
        b"  it's ignored by default. read, after SIGUSR2 too ",
        answer,
    );
    sender.join()
}
fn main(_: Start) {
    block_only(EVERY_ONE);
    another_set();
    two_threads();
    not_held_back()
}
