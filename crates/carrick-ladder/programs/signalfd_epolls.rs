#![no_std]
#![no_main]

//! signalfd(2) in an epoll set: whose signals count. The page says that it's the process that has added the descriptor. Several threads show
//! more than that.
//!
//! - `signalfd_epolls` asks what is so for every thread.
//! - `signalfd_epolls callers` asks whose signals count if one thread adds, and another one waits.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_proc;
mod shared_signals;
mod shared_sleeper;
use shared::*;
use shared_signals::*;
use shared_sleeper::*;

const EPOLL_CREATE1: u64 = number(291, 20);
const EPOLL_CTL: u64 = number(233, 21);
const EPOLL_PWAIT: u64 = number(281, 22);
const EPOLLIN: u32 = 1;
const EPOLLET: u32 = 1 << 31;

fn new_set() -> u64 {
    must(call(EPOLL_CREATE1, []))
}
#[track_caller]
fn adds(epoll: u64, one: u64, events: u32) {
    const ADD: u64 = 1;
    // The events are first on both CPUs, and nobody asks for the rest.
    let event = [events, 0, 0, 0];
    must(call(EPOLL_CTL, [epoll, ADD, one, event.as_ptr() as u64]));
}
fn waits(epoll: u64, time: i64) -> i64 {
    let mut events = [0u32; 4];
    let place = events.as_mut_ptr() as u64;
    call(EPOLL_PWAIT, [epoll, place, 1, time as u64, 0, 0])
}
fn asks(epoll: u64) -> i64 {
    waits(epoll, 0)
}
fn sleeps(epoll: u64) -> i64 {
    waits(epoll, -1)
}
fn to(thread: u64, signal: u64) {
    must(call(TKILL, [thread, signal]));
}
fn me() -> u64 {
    must(call(GETTID, []))
}

/// Another thread, which adds the descriptor, and then does what it's told.
struct Adder {
    thread: Thread,
}
static ONE: AtomicU64 = AtomicU64::new(0);
static EPOLL: AtomicU64 = AtomicU64::new(0);
static ANSWER: AtomicI64 = AtomicI64::new(0);
const IDLE: u64 = 0;
const ASKS: u64 = 1;
const READS: u64 = 2;
const ENDS: u64 = 3;
impl Adder {
    #[track_caller]
    fn new(epoll: u64, one: u64) -> Adder {
        extern "C" fn works(_: u64) {
            let (epoll, one) = (EPOLL.load(SeqCst), ONE.load(SeqCst));
            adds(epoll, one, EPOLLIN);
            STEP.store(IDLE, SeqCst);
            loop {
                until(|| STEP.load(SeqCst) != IDLE);
                match STEP.load(SeqCst) {
                    ASKS => ANSWER.store(asks(epoll), SeqCst),
                    READS => ANSWER.store(next(one), SeqCst),
                    _ => return,
                }
                STEP.store(IDLE, SeqCst)
            }
        }
        EPOLL.store(epoll, SeqCst);
        ONE.store(one, SeqCst);
        STEP.store(ENDS, SeqCst);
        let thread = Thread::new(works, 0);
        until(|| STEP.load(SeqCst) == IDLE);
        Adder { thread }
    }
    fn does(&self, step: u64) -> i64 {
        STEP.store(step, SeqCst);
        until(|| STEP.load(SeqCst) == IDLE);
        ANSWER.load(SeqCst)
    }
    #[track_caller]
    fn ends(self) {
        STEP.store(ENDS, SeqCst);
        self.thread.join()
    }
}
/// Signals for the process. Everybody hears of them.
fn for_the_process(one: u64) {
    title(b"another thread has added it, and lives on");
    let epoll = new_set();
    let adder = Adder::new(epoll, one);
    send(SIGUSR1);
    say(b"  one for the process. This thread asks ", asks(epoll));
    say(b"    the other one asks ", adder.does(ASKS));
    say(b"    read ", next(one));
    to(adder.thread.id, SIGUSR1);
    say(b"  one for the other one, which asks ", adder.does(ASKS));
    say(b"    read ", adder.does(READS));
    say(b"    it asks ", adder.does(ASKS));
    title(b"whoever has added it has ended");
    adder.ends();
    send(SIGUSR1);
    say(b"  one for the process ", asks(epoll));
    say(b"    read ", next(one));
    must(call(CLOSE, [epoll]));
}
/// It goes by whoever asks, and not by whoever has added it. Who asks and finds nothing takes the news from the others.
fn callers(one: u64) {
    title(b"another thread has added it, and lives on");
    let epoll = new_set();
    let adder = Adder::new(epoll, one);
    to(me(), SIGUSR1);
    say(b"  one for this thread. It asks ", asks(epoll));
    say(b"    read ", next(one));
    say(b"    it asks ", asks(epoll));
    to(adder.thread.id, SIGUSR1);
    say(b"  one for the other one. This thread asks ", asks(epoll));
    say(b"    the other one asks ", adder.does(ASKS));
    say(b"    read ", adder.does(READS));
    // A kernel that lets it sleep on shows by a 0.
    fn sleeps_a_while(epoll: u64) -> i64 {
        waits(epoll, 2000)
    }
    let task = Task::new(sleeps_a_while, epoll);
    let third = Sleeper::new(&task, EPOLL_PWAIT);
    to(third.id(), SIGUSR1);
    say(b"  a third sleeps there, and gets one ", third.ends());
    title(b"whoever has added it has ended");
    adder.ends();
    to(me(), SIGUSR1);
    say(b"  one for this thread ", asks(epoll));
    say(b"    read ", next(one));
    must(call(CLOSE, [epoll]));
    title(b"a child has the same set");
    let epoll = new_set();
    adds(epoll, one, EPOLLIN);
    send(SIGUSR1);
    let child = Helper::new(|| say(b"  its parent has one. It asks ", asks(epoll)));
    // The child is still there, so no SIGCHLD has come.
    say(b"    its parent asks ", asks(epoll));
    child.ends()
}
fn edges(one: u64) {
    title(b"EPOLLET");
    let epoll = new_set();
    adds(epoll, one, EPOLLIN | EPOLLET);
    send(SIGUSR1);
    say(b"  one has come ", asks(epoll));
    say(b"    again ", asks(epoll));
    send(SIGUSR1);
    say(b"  the same one again ", asks(epoll));
    send(SIGUSR2);
    say(b"  one that isn't in its set ", asks(epoll));
    say(b"    read ", next(one));
    must(call(CLOSE, [epoll]));
    takes_all()
}
fn another_set(one: u64) {
    title(b"SIGUSR2 waits, and somebody sleeps. Now another set has it");
    let epoll = new_set();
    adds(epoll, one, EPOLLIN);
    send(SIGUSR2);
    let task = Task::new(sleeps, epoll);
    let sleeper = Sleeper::new(&task, EPOLL_PWAIT);
    must(signalfd(one, only(SIGUSR2), 0));
    say(b"  says ", sleeper.ends());
    must(signalfd(one, only(SIGUSR1), 0));
    takes_all();
    must(call(CLOSE, [epoll]));
}
fn main(start: Start) {
    block_only(EVERY_ONE);
    let one = must(signalfd(NEW, only(SIGUSR1), O_NONBLOCK));
    match start.part {
        b"" => {
            for_the_process(one);
            edges(one);
            another_set(one)
        }
        b"callers" => callers(one),
        _ => no_such_part(),
    }
}
