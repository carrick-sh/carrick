//! What the programs have in common that send a signal just when a call waits: `cut_short`, `handler_helps`, `several_signals` and
//! `stop_threads`. A file of its own, so that no other program's lines move.
#![allow(dead_code)]

use crate::{shared::*, shared_proc::*, shared_signals::*};
use core::sync::atomic::{AtomicUsize, Ordering};

/// A child that makes a call, and what others may know of it. `/proc` says in which call it sleeps, so its parent sends a signal just
/// then and never guesses.
pub struct Caught {
    pub id: u64,
    seen: &'static Seen,
    /// The number of the call.
    call: u64,
}
/// What both have together.
#[repr(C)]
pub struct Seen {
    begins: AtomicUsize,
    answer: AtomicUsize,
    handlers: AtomicUsize,
}
static SEEN: AtomicUsize = AtomicUsize::new(0);
/// For a handler of such a child: it has begun.
pub extern "C" fn is_handled(_: i32) {
    // SAFETY: `Caught::new` has put it there, and its page never goes away.
    let seen = unsafe { &*(SEEN.load(Ordering::SeqCst) as *const Seen) };
    seen.handlers.fetch_add(1, Ordering::SeqCst);
}
/// What a call that has restarted looks like in `/proc`, if it isn't the same as before: restart_syscall(2).
const RESTART_SYSCALL: u64 = number(219, 128);
impl Caught {
    /// In its place while the call hasn't come back. No call says that.
    const STILL: usize = 1 << 32;
    /// A page that a child shares, all 0.
    #[track_caller]
    fn page() -> usize {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        must(call(MMAP, args)) as usize
    }
    /// A child gets ready, and makes this call. It sleeps there when this comes back.
    #[track_caller]
    pub fn new(call: u64, ready: impl FnOnce(), makes: impl FnOnce() -> i64) -> Caught {
        let at = Caught::page();
        SEEN.store(at, Ordering::SeqCst);
        // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this.
        let seen = unsafe { &*(at as *const Seen) };
        seen.answer.store(Caught::STILL, Ordering::SeqCst);
        let id = fork();
        if id == 0 {
            ready();
            seen.begins.store(1, Ordering::SeqCst);
            let answer = makes();
            seen.answer.store(answer as usize, Ordering::SeqCst);
            exit(0)
        }
        let one = Caught { id, seen, call };
        until(|| {
            one.is_there();
            seen.begins.load(Ordering::SeqCst) == 1
        });
        if !one.sleeps() {
            stop(
                b"  its call doesn't wait, but says ",
                one.said().unwrap_or(0),
            )
        }
        one
    }
    /// If it has ended before its time, nobody waits for it in vain.
    #[track_caller]
    pub fn is_there(&self) {
        // First whether it has gone, or it could say something and go in between.
        if has_gone(self.id) && self.said().is_none() {
            stop(b"  the child has gone, and its call hasn't come back: ", 0)
        }
    }
    /// What its call has said, if it has come back.
    pub fn said(&self) -> Option<i64> {
        let said = self.seen.answer.load(Ordering::SeqCst);
        (said != Caught::STILL).then_some(said as i64)
    }
    /// Waits until it sleeps in its call, or that has come back. It says whether it sleeps.
    #[track_caller]
    pub fn sleeps(&self) -> bool {
        until_some(|| {
            // First where it is, and then whether it has said something. It may say that and go at any moment.
            let its = sleeps_in(self.id, self.id);
            if self.said().is_some() {
                return Some(false);
            }
            match its {
                Ok(Some(call)) if call == self.call || call == RESTART_SYSCALL => Some(true),
                // It's awake, or it will never say anything again.
                Ok(_) => {
                    self.is_there();
                    None
                }
                Err(why) => stop(b"  nobody says where the child is: ", why),
            }
        })
    }
    #[track_caller]
    pub fn hears(&self, signal: u64) {
        must(call(KILL, [self.id, signal]));
    }
    /// Waits until so many handlers have begun.
    #[track_caller]
    pub fn has_handled(&self, count: usize) {
        until(|| {
            self.is_there();
            self.seen.handlers.load(Ordering::SeqCst) == count
        })
    }
    /// Sends it SIGSTOP, and waits until it has stopped.
    #[track_caller]
    pub fn stops(&self) {
        const WUNTRACED: u64 = 2;
        self.hears(SIGSTOP);
        let mut status = 0u32;
        must(call(WAIT4, [self.id, &raw mut status as u64, WUNTRACED]));
        if status != (SIGSTOP as u32) << 8 | 0x7f {
            stop(b"  it hasn't stopped, but ", status.into())
        }
    }
    /// Waits for its end, and says what its call has answered.
    #[track_caller]
    pub fn answer(self) -> i64 {
        ended(self.id, 0);
        self.seen.answer.load(Ordering::SeqCst) as i64
    }
}
/// Whether this child has ended. It stays there: waitid(2).
#[track_caller]
pub fn has_gone(child: u64) -> bool {
    const P_PID: u64 = 1;
    const WNOHANG: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    let mut info = Info::EMPTY;
    let args = [
        P_PID,
        child,
        &raw mut info as u64,
        WEXITED | WNOHANG | WNOWAIT,
    ];
    must(call(WAITID, args));
    info.signal != 0
}
