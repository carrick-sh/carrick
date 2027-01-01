//! A thread that waits in a call while another one does something to it: for `epoll_numbers`, `epoll_changes` and `one_counter`. A file of
//! its own, so that no other program's lines move.
#![allow(dead_code)]

use crate::{shared::*, shared_proc::*, shared_signals::*};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Another thread that makes a call which has to wait. `/proc` says in which call it sleeps, so nobody guesses.
pub struct InCall {
    thread: Thread,
    seen: &'static Called,
}
/// The call's number and what it is given, and what it has said.
#[repr(C)]
struct Called {
    call: [AtomicUsize; 7],
    answer: AtomicUsize,
    has_answered: AtomicU32,
}
impl InCall {
    /// It sleeps there when this comes back.
    #[track_caller]
    pub fn new<const N: usize>(number: u64, args: [u64; N]) -> InCall {
        extern "C" fn makes(seen: u64) {
            // SAFETY: `new` has put it there, and its page never goes away.
            let seen = unsafe { &*(seen as *const Called) };
            let [number, args @ ..] = seen.call.each_ref();
            let args = args.map(|arg| arg.load(Ordering::SeqCst) as u64);
            let answer = call(number.load(Ordering::SeqCst) as u64, args);
            seen.answer.store(answer as usize, Ordering::SeqCst);
            seen.has_answered.store(1, Ordering::SeqCst);
        }
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let room = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, room));
        // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this.
        let seen = unsafe { &*(at as *const Called) };
        for (place, value) in seen.call.iter().zip([number].iter().chain(&args)) {
            place.store(*value as usize, Ordering::SeqCst);
        }
        let one = InCall {
            thread: Thread::new(makes, at),
            seen,
        };
        if !one.waits() {
            stop(b"  the call doesn't wait, but says ", one.answer())
        }
        one
    }
    /// Whether it waits still. If somebody has just woken it, this comes back when it sleeps again, or has an answer.
    #[track_caller]
    pub fn waits(&self) -> bool {
        let me = must(call(GETPID, []));
        let number = self.seen.call[0].load(Ordering::SeqCst) as u64;
        until_some(|| {
            // First where it is, and then whether it has an answer: it may get that and go at any moment.
            let its = sleeps_in(me, self.thread.id);
            if self.has_answered() {
                return Some(false);
            }
            match its {
                Ok(one) => (one == Some(number)).then_some(true),
                Err(why) => stop(b"  nobody says where the thread is: ", why),
            }
        })
    }
    pub fn has_answered(&self) -> bool {
        self.seen.has_answered.load(Ordering::SeqCst) == 1
    }
    /// Waits until the call has come back.
    #[track_caller]
    pub fn answer(self) -> i64 {
        self.thread.join();
        self.seen.answer.load(Ordering::SeqCst) as i64
    }
}
impl InCall {
    /// The thread gets this signal while it waits. Nobody else does.
    #[track_caller]
    pub fn gets(&self, signal: u64) {
        let me = must(call(GETPID, []));
        must(call(TGKILL, [me, self.thread.id, signal]));
    }
}
