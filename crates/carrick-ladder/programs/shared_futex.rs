//! What the programs about sleepers in `futex` have in common: `futex_pages`, `futex_requeue`, `futex_times` and `futex_ends`. See
//! `shared_signals.rs` for why it's a file of its own.
#![allow(dead_code)]

use crate::{shared::*, shared_signals::*};
use core::sync::atomic::{AtomicUsize, Ordering};

/// FUTEX_PRIVATE_FLAG: only threads of this process sleep and wake there. futex(2) says that it isn't needed for what they do, and makes
/// it faster.
pub const PRIVATE: u64 = 128;
/// As many as there are.
pub const ALL: u64 = i32::MAX as u64;
/// How many sleep at this address. FUTEX_REQUEUE says how many it has moved, and moving them from there to there changes nothing.
pub fn sleep_at(address: u64, private: u64) -> i64 {
    const REQUEUE: u64 = 3;
    call(FUTEX, [address, REQUEUE | private, 0, ALL, address])
}
/// FUTEX_WAKE
pub fn wake(address: u64, private: u64, count: u64) -> i64 {
    const WAKE: u64 = 1;
    call(FUTEX, [address, WAKE | private, count])
}
/// Whoever waits for something from this child asks this too. If the child has ended, nothing comes any more, and this program can't go on.
#[track_caller]
pub fn still_runs(child: u64) {
    const WNOHANG: u64 = 1;
    let mut status = 0u32;
    let ended = must(call(WAIT4, [child, &raw mut status as u64, WNOHANG]));
    if ended != 0 {
        stop(
            b"  a child has ended too early, with the status ",
            status.into(),
        )
    }
}
/// Somebody who sleeps in `futex`, and what the call has said in the end.
pub struct Asleep {
    who: Who,
    answer: Place,
}
enum Who {
    Thread(Thread),
    Process(u64),
}
impl Asleep {
    /// What is in its place while it sleeps. No call says that.
    const STILL: usize = 1 << 32;
    /// A thread makes this call, and waits at this address. It sleeps when this comes back.
    #[track_caller]
    pub fn thread(call: [u64; 6]) -> Asleep {
        extern "C" fn sleeps(this: u64) {
            // SAFETY: whoever has made this thread waits until it is asleep, and the numbers are copied before that.
            let (args, answer) = unsafe { *(this as *const ([u64; 6], Place)) };
            Asleep::sleeps(args, answer)
        }
        let what = (call, Place::new());
        Asleep::begins(call, what.1, || {
            Who::Thread(Thread::new(sleeps, &raw const what as u64))
        })
    }
    /// The same, and a child does it.
    #[track_caller]
    pub fn process(call: [u64; 6]) -> Asleep {
        let answer = Place::new();
        Asleep::begins(call, answer, || {
            let child = fork();
            if child == 0 {
                Asleep::sleeps(call, answer);
                exit(0)
            }
            Who::Process(child)
        })
    }
    fn sleeps(args: [u64; 6], answer: Place) {
        answer.is(call(FUTEX, args) as usize)
    }
    /// One more sleeps there when this comes back. If its call has come back, this program can't go on.
    #[track_caller]
    fn begins(call: [u64; 6], answer: Place, who: impl FnOnce() -> Who) -> Asleep {
        let [address, does, ..] = call;
        let sleep_there = || must(sleep_at(address, does & PRIVATE));
        let before = sleep_there();
        answer.is(Asleep::STILL);
        let one = Asleep { who: who(), answer };
        until(|| {
            if let Some(answer) = one.said() {
                stop(b"  it should sleep, and its call has said ", answer)
            }
            if let Who::Process(child) = one.who {
                still_runs(child)
            }
            sleep_there() > before
        });
        one
    }
    /// The number of the child that sleeps.
    #[track_caller]
    pub fn child(&self) -> u64 {
        match self.who {
            Who::Process(child) => child,
            Who::Thread(_) => stop(b"  it's a thread, and no child ", 0),
        }
    }
    /// What its call has said, if it has come back.
    pub fn said(&self) -> Option<i64> {
        let said = self.answer.get();
        (said != Asleep::STILL).then_some(said as i64)
    }
    /// Waits until it has come back.
    #[track_caller]
    pub fn answer(self) -> i64 {
        match self.who {
            Who::Thread(thread) => thread.join(),
            Who::Process(child) => ended(child, 0),
        }
        self.answer.get() as i64
    }
}
/// A number that a process and its children see. It's 0 at first.
#[derive(Clone, Copy)]
pub struct Place(&'static AtomicUsize);
impl Place {
    #[track_caller]
    pub fn new() -> Place {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, args));
        // SAFETY: the page is there from now on, it's all 0, and everybody uses it as this number.
        Place(unsafe { &*(at as *const AtomicUsize) })
    }
    pub fn address(self) -> u64 {
        self.0.as_ptr() as u64
    }
    pub fn get(self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
    /// Everybody sees this number from now on.
    pub fn is(self, number: usize) {
        self.0.store(number, Ordering::SeqCst)
    }
}
