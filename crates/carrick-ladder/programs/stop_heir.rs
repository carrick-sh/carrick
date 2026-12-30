#![no_std]
#![no_main]

//! A child has stopped, or goes on again, and nobody has asked for that. Then its parent ends, and process 1 gets it: wait(2), signal(7).
//!
//! - `stop_heir` looks once the child has come. Is there a SIGCHLD for it, and does a wait find the news?
//! - `stop_heir sleeps` sleeps in such a wait as the child comes. Does that wake it?
//!
//! The parent that ends is a grandchild, so its own end tells process 1 nothing.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_caught;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_caught::*;
use shared_proc::*;
use shared_signals::*;

const WUNTRACED: u64 = 2;
const WSTOPPED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 1 << 24;
const P_PID: u64 = 1;
const ANYBODY: u64 = u64::MAX;

/// Process 1 has a child, that one has another one, and that one has the child that stops. They tell each other in shared memory how far they are.
struct Family {
    /// The one in the middle.
    middle: u64,
    /// The one that stops, once it has made it.
    child: &'static AtomicU64,
    /// Its parent may end.
    ends: Together,
    /// It has ended, and the one in the middle knows that.
    has_ended: Together,
    /// The one in the middle may end.
    is_over: Together,
}
/// What happens to the child before.
#[derive(Clone, Copy)]
struct News {
    words: &'static [u8],
    goes_on: bool,
    /// How a wait asks for it.
    asks: u64,
}
const BOTH: [News; 2] = [
    News {
        words: b"it has stopped",
        goes_on: false,
        asks: WUNTRACED,
    },
    News {
        words: b"it has stopped, and goes on",
        goes_on: true,
        asks: WCONTINUED,
    },
];
/// Waits until this has happened to that child, and leaves the news for the next wait.
#[track_caller]
fn once(child: u64, has: u64) {
    must(call(WAITID, [P_PID, child, 0, has | WNOWAIT]));
}
impl Family {
    /// The one in the middle does the first of these before the parent ends, and the second one once the child is process 1's.
    #[track_caller]
    fn new(news: News, before: impl Fn(), then: impl Fn(&Family)) -> Family {
        // SAFETY: a new page that is all 0, and everybody uses it as this.
        let child = unsafe { &*(page() as *const AtomicU64) };
        let [ends, has_ended, is_over] = [(); 3].map(|()| Together::new());
        let mut its = Family {
            middle: 0,
            child,
            ends,
            has_ended,
            is_over,
        };
        its.middle = fork();
        if its.middle == 0 {
            let parent = fork();
            if parent == 0 {
                its.has_a_child(news);
                exit(0)
            }
            before();
            its.ends.add();
            ended(parent, 0);
            its.has_ended.add();
            then(&its);
            exit(0)
        }
        its
    }
    #[track_caller]
    fn has_a_child(&self, news: News) {
        let child = fork();
        if child == 0 {
            // Every signal that it could wait for ends it, stops it or lets it go on.
            loop {
                let long = [1000u64, 0];
                call(NANOSLEEP, [long.as_ptr() as u64]);
            }
        }
        Family::sends(child, SIGSTOP, WSTOPPED);
        if news.goes_on {
            forgets_sigchld();
            Family::sends(child, SIGCONT, WCONTINUED)
        }
        self.child.store(child, Ordering::SeqCst);
        until(|| self.ends.get() != 0)
    }
    /// The child gets this signal, and its parent the news and its SIGCHLD. A child that goes on sends that itself, once it runs. If its parent ended
    /// before, somebody else would get it.
    #[track_caller]
    fn sends(child: u64, signal: u64, news: u64) {
        must(call(KILL, [child, signal]));
        once(child, news);
        until(|| waiting() & only(SIGCHLD) != 0)
    }
    /// What a wait has given: the child, the one in the middle, or nobody.
    #[track_caller]
    fn says(&self, words: &[u8], who: u64, status: u32) {
        let both = [self.child.load(Ordering::SeqCst), self.middle];
        let which = both.iter().position(|&one| one == who);
        say(words, which.map_or(0, |which| which as i64 + 1));
        if who != 0 {
            say(b"      its status ", status.into())
        }
    }
    /// Nobody of them is left.
    #[track_caller]
    fn goes(self) {
        self.is_over.add();
        // If the one in the middle has gone too early, that one's child still waits for this.
        self.ends.add();
        let child = self.child.load(Ordering::SeqCst);
        if child == 0 {
            stop(b"  nobody has stopped ", 0)
        }
        must(call(KILL, [child, SIGKILL]));
        while call(WAIT4, [ANYBODY]) > 0 {}
        forgets_sigchld()
    }
}
/// One that waits is gone if it's ignored.
#[track_caller]
fn forgets_sigchld() {
    Action::plain(IGNORE).set(SIGCHLD);
    Action::plain(DEFAULT).set(SIGCHLD)
}
/// A new page that is all 0, and that a child shares.
#[track_caller]
fn page() -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    must(call(MMAP, args))
}
/// Time enough for what nobody expects.
#[track_caller]
fn a_while() {
    let end = time_by(MONOTONIC) + 20_000_000;
    until(|| time_by(MONOTONIC) >= end)
}

fn looks_later() {
    for news in BOTH {
        title(news.words);
        let its = Family::new(news, || (), |its| until(|| its.is_over.get() != 0));
        until(|| its.has_ended.get() != 0 || has_gone(its.middle));
        a_while();
        let has_come = waiting() & only(SIGCHLD) != 0;
        say(b"  a SIGCHLD has come with it ", has_come.into());
        for words in [&b"  a wait gives number "[..], b"  the next one "] {
            let mut status = 0u32;
            let args = [ANYBODY, &raw mut status as u64, news.asks | WNOHANG];
            its.says(words, must(call(WAIT4, args)), status)
        }
        its.goes()
    }
}
fn sleeps() {
    for news in BOTH {
        title(news.words);
        let [sleeps, hears] = [(); 2].map(|()| Together::new());
        // The one in the middle lets the parent end only once process 1 sleeps, and then it waits for that one to wake. If it doesn't, the end of
        // the one in the middle wakes it.
        let process_1_sleeps = || {
            until(|| {
                sleeps.get() != 0
                    && match state_of(1, 1) {
                        Ok(letter) => letter == b'S',
                        Err(why) => stop(b"  nobody says how process 1 is: ", why),
                    }
            })
        };
        let its = Family::new(news, process_1_sleeps, |its| {
            let late = time_by(MONOTONIC) + 1_000_000_000;
            until(|| hears.get() != 0 || time_by(MONOTONIC) > late);
            its.is_over.add()
        });
        // Between this and the end of its sleep it makes no other call, so the letter S can only mean that it sleeps in this one.
        sleeps.add();
        let mut status = 0u32;
        let who = must(call(WAIT4, [ANYBODY, &raw mut status as u64, news.asks]));
        say(b"  another end had to wake it ", its.is_over.get() as i64);
        hears.add();
        its.says(b"  its wait gives number ", who, status);
        its.goes()
    }
}
fn main(start: Start) {
    block_only(only(SIGCHLD));
    match start.part {
        b"" => looks_later(),
        b"sleeps" => sleeps(),
        _ => no_such_part(),
    }
}
