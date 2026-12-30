//! A thread that sleeps in one call while others let something happen, for programs that ask who wakes.
#![allow(dead_code)]

use crate::{shared::*, shared_proc::sleeps_in, shared_signals::*};
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};

pub const POLLIN: u64 = 1;
/// What `poll` finds there once it has found something of these. It has no time limit.
pub fn poll_for(descriptor: u64, events: u64) -> i64 {
    // `struct pollfd`, as in `poll`.
    let mut one = descriptor & 0xffff_ffff | events << 32;
    let answer = call(PPOLL, [&raw mut one as u64, 1, 0]);
    if answer < 0 {
        answer
    } else {
        (one >> 48) as i64
    }
}
/// The signal that a signalfd gives, or an error.
pub fn next(descriptor: u64) -> i64 {
    let mut told = [0u32; 32];
    match call(READ, [descriptor, told.as_mut_ptr() as u64, 128]) {
        128 => told[0].into(),
        answer if answer < 0 => answer,
        answer => stop(b"a read gives another length: ", answer),
    }
}
/// A signalfd, or another set for one that is there.
pub fn signalfd(descriptor: u64, set: u64, flags: u64) -> i64 {
    const SIGNALFD4: u64 = number(289, 74);
    call(
        SIGNALFD4,
        [descriptor, &raw const set as u64, SET_LEN, flags],
    )
}
pub const NEW: u64 = -1i64 as u64;
/// Takes all signals that wait for this thread or for the process, so that the next question begins with none.
#[track_caller]
pub fn takes_all() {
    let all = must(signalfd(NEW, EVERY_ONE, O_NONBLOCK));
    while next(all) > 0 {}
    must(call(CLOSE, [all]));
}

/// What one thread is to do, and what has come of it.
pub struct Task {
    does: fn(u64) -> i64,
    with: u64,
    answer: AtomicI64,
}
const NOT_YET: i64 = i64::MIN;
impl Task {
    pub const fn new(does: fn(u64) -> i64, with: u64) -> Task {
        Task {
            does,
            with,
            answer: AtomicI64::new(NOT_YET),
        }
    }
}
/// A thread that is in one call.
pub struct Sleeper<'a> {
    task: &'a Task,
    thread: Thread,
    call: u64,
}
impl<'a> Sleeper<'a> {
    /// It comes back once the thread sleeps in this call.
    #[track_caller]
    pub fn new(task: &'a Task, call: u64) -> Sleeper<'a> {
        extern "C" fn works(task: u64) {
            // SAFETY: whoever has made the thread waits for its end, and has the task until then.
            let task = unsafe { &*(task as *const Task) };
            let answer = (task.does)(task.with);
            task.answer.store(answer, SeqCst)
        }
        let thread = Thread::new(works, &raw const *task as u64);
        let it = Sleeper { task, thread, call };
        it.sleeps_or_is_done();
        if !it.is_asleep() {
            stop(b"it doesn't sleep, and says ", task.answer.load(SeqCst))
        }
        it
    }
    /// Whoever was woken may still look asleep for a moment. So "it sleeps" never says that nobody has woken it.
    pub fn is_asleep(&self) -> bool {
        let process = must(call(GETPID, []));
        match sleeps_in(process, self.thread.id) {
            Ok(call) => call == Some(self.call),
            // It has just gone.
            Err(_) if self.is_done() => false,
            Err(why) => stop(b"nobody says in which call it sleeps: ", why),
        }
    }
    pub fn id(&self) -> u64 {
        self.thread.id
    }
    pub fn is_done(&self) -> bool {
        self.task.answer.load(SeqCst) != NOT_YET
    }
    /// If a wake says only "look again", it may be awake for a moment.
    pub fn sleeps_or_is_done(&self) {
        until(|| self.is_done() || self.is_asleep())
    }
    #[track_caller]
    pub fn ends(self) -> i64 {
        self.thread.join();
        self.task.answer.load(SeqCst)
    }
}
/// A number that a child tells once it has done something, and then it lives on until its parent is done.
pub struct Helper {
    child: u64,
    go: Writer,
}
impl Helper {
    #[track_caller]
    pub fn new(does: impl FnOnce()) -> Helper {
        let (done, says) = Pipe::ends();
        let (ends, go) = Pipe::ends();
        let child = fork();
        if child == 0 {
            does();
            says.give(1);
            ends.take();
            exit(0)
        }
        done.take();
        done.close();
        says.close();
        ends.close();
        Helper { child, go }
    }
    #[track_caller]
    pub fn ends(self) {
        self.go.give(1);
        self.go.close();
        ended(self.child, 0)
    }
}
/// What a program has come to: for a thread that does several things one after the other, or that says what woke it.
pub static STEP: AtomicU64 = AtomicU64::new(0);
