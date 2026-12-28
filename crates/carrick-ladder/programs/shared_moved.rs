//! Sleepers in `futex` that somebody moves to another number: `futex_requeue` and `futex_ends`. See `shared_signals.rs` for why it's a file
//! of its own.
//!
//! **A wait may begin again, whatever the program does.** It then begins with the address of its own call. So a sleeper that was moved is
//! back at its first number, on real Linux too (#5379). `futex_requeue stopped` makes that happen with a stop from outside. It was also seen
//! where nobody is known to have stopped anything, once in 23,000 runs at most, and why is open. These sleepers don't depend on it:
//!
//! - Whoever moves sleepers says first where they belong ([`Movable::moves`]), and changes the number that they leave. A wait that begins
//!   again there says EAGAIN, and the sleeper goes where it belongs by itself. Each user of a condition variable has such a loop.
//! - Such a one sleeps nowhere for a moment. So [`Movable::places`] waits until each is asleep or back, and [`Movable::wakes`] says each
//!   answer until a wake has reached somebody.
//!
//! **One thing is left: what a single call answers that finds sleepers,** as in `moved 2`, and what follows from it. If one is on its way
//! just then, the call finds one fewer. With one stop from outside in each run that was about 5 in 1,000 runs of `futex_requeue`, and of its
//! part `processes` between 1 in 10,000 and 1 in 100. Without a stop it hasn't been seen. If a record from Linux ever has such a number,
//! this may be why. On carrick no wait begins again without a reason: `futexes::a_moved_sleeper_sleeps_on`.
#![allow(dead_code)]

use crate::{shared::*, shared_futex::*, shared_signals::*};
use core::sync::atomic::{AtomicU32, Ordering};

const WAIT_BITSET: u64 = 9;
const REQUEUE: u64 = 3;
pub const EVERY_BIT: u64 = u32::MAX as u64;
pub const FOR_EVER: u64 = 0;
const EAGAIN: i64 = -11;
/// The number at this address. It's there as long as the program runs.
pub fn number_at(address: u64) -> &'static AtomicU32 {
    // SAFETY: the page is there, the address is a multiple of 4, and everybody uses it as this number.
    unsafe { &*(address as *const AtomicU32) }
}

/// What a sleeper does. A thread and a child of its maker have the same pages behind each [`Place`].
#[derive(Clone, Copy)]
pub struct Sleeps {
    first: u64,
    private: u64,
    bits: u64,
    /// The address of the number where it belongs, once it has left the first one. 0 if nobody can sleep there yet.
    belongs: Place,
    /// What its call has said in the end, or one of the two below. No call says those.
    said: Place,
}
impl Sleeps {
    /// It doesn't know yet what to call.
    const NOT_YET: usize = 1 << 33;
    const STILL: usize = 1 << 32;
    fn sleeps(self) {
        self.said.is(Sleeps::STILL);
        let (mut address, mut number) = (self.first, 0);
        let answer = loop {
            let does = WAIT_BITSET | self.private;
            match call(FUTEX, [address, does, number, FOR_EVER, 0, self.bits]) {
                EAGAIN => {}
                answer => break answer,
            }
            // The number has changed, so it belongs elsewhere.
            (address, number) = until_some(|| {
                let address = self.belongs.get();
                if address == 0 {
                    return None;
                }
                let number = number_at(address as u64).load(Ordering::SeqCst);
                // Whoever moves it on names the new place before the number changes. So this is the right number for that place, or
                // it looks once more.
                (self.belongs.get() == address).then_some((address as u64, number.into()))
            });
        };
        self.said.is(answer as usize)
    }
}
pub enum Who {
    Thread(Thread),
    Child(u64),
}
/// So many who sleep at the first number, and later where they belong.
pub struct Movable<const N: usize> {
    /// `None` once it has been killed.
    all: [Option<(Who, Sleeps)>; N],
    pub belongs: Place,
    private: u64,
}
impl<const N: usize> Movable<N> {
    /// Each wants to hear of its bits. All are asleep when this comes back.
    #[track_caller]
    fn begin(first: u64, private: u64, bits: [u64; N], who: fn(&Sleeps) -> Who) -> Movable<N> {
        number_at(first).store(0, Ordering::SeqCst);
        let belongs = Place::new();
        let mut so_many = 0;
        let all = bits.map(|bits| {
            let said = Place::new();
            said.is(Sleeps::NOT_YET);
            let what = Sleeps {
                first,
                private,
                bits,
                belongs,
                said,
            };
            let who = who(&what);
            so_many += 1;
            until(|| {
                Sleeps::goes_on(&who, &what);
                said.get() == Sleeps::STILL && sleep_at(first, private) == so_many
            });
            Some((who, what))
        });
        Movable {
            all,
            belongs,
            private,
        }
    }
    /// Threads of this process sleep there.
    #[track_caller]
    pub fn threads(first: u64, private: u64, bits: [u64; N]) -> Movable<N> {
        extern "C" fn sleeps(this: u64) {
            // SAFETY: whoever has made this thread waits until it says `STILL`, and this is copied before that.
            let this = unsafe { *(this as *const Sleeps) };
            this.sleeps()
        }
        Movable::begin(first, private, bits, |what| {
            Who::Thread(Thread::new(sleeps, what as *const Sleeps as u64))
        })
    }
    /// Its children sleep there. Both have this number.
    #[track_caller]
    pub fn children(first: u64) -> Movable<N> {
        Movable::begin(first, 0, [EVERY_BIT; N], |what| {
            let child = fork();
            if child == 0 {
                what.sleeps();
                exit(0)
            }
            Who::Child(child)
        })
    }
    /// The number of this child.
    #[track_caller]
    pub fn child(&self, which: usize) -> u64 {
        match self.all[which] {
            Some((Who::Child(child), _)) => child,
            _ => stop(b"  there is no such child ", which as i64),
        }
    }
    /// Kills this child, and says how it has ended.
    #[track_caller]
    pub fn kills(&mut self, which: usize) -> u32 {
        let child = self.child(which);
        must(call(KILL, [child, SIGKILL]));
        self.all[which] = None;
        end_of(child)
    }
    /// They belong at `to` from now on, and nobody who comes to `from` sleeps there any more. Then this moves so many, and says how many
    /// that were.
    pub fn moves(&self, from: u64, to: u64, so_many: u64) -> i64 {
        self.belongs.is(to as usize);
        if from != to {
            number_at(from).fetch_add(1, Ordering::SeqCst);
        }
        call(FUTEX, [from, REQUEUE | self.private, 0, so_many, to])
    }
    /// So many calls have come back, or never will.
    fn back(&self) -> i64 {
        let is_back = |what: &Sleeps| ![Sleeps::NOT_YET, Sleeps::STILL].contains(&what.said.get());
        let each = self.all.iter();
        each.filter(|one| one.as_ref().is_none_or(|(_, what)| is_back(what)))
            .count() as i64
    }
    /// Waits until each one sleeps at one of these or has come back, and says how many sleep at which. If more do than there are, it says so
    /// too.
    #[track_caller]
    pub fn places<const P: usize>(&self, at: [u64; P]) -> [i64; P] {
        until_some(|| {
            for (who, what) in self.all.iter().flatten() {
                Sleeps::goes_on(who, what)
            }
            let back = self.back();
            let each = at.map(|at| must(sleep_at(at, self.private)) as i64);
            (each.iter().sum::<i64>() + back >= N as i64).then_some(each)
        })
    }
    /// Makes this call once all are asleep or back, until it has woken somebody. Each answer is said, so a call that finds nobody shows.
    #[track_caller]
    pub fn wakes<const P: usize>(&self, words: &[u8], at: [u64; P], wakes: impl Fn() -> i64) {
        for _ in 0..10 {
            self.places(at);
            let woken = wakes();
            say(words, woken);
            if woken != 0 {
                return;
            }
        }
        stop(b"  somebody sleeps there, and no wake finds it ", 0)
    }
    /// Wakes the last ones, wherever they are, and each says what its call has answered.
    #[track_caller]
    pub fn end(self, at: &[u64]) {
        until(|| {
            for at in at {
                must(wake(*at, self.private, ALL));
            }
            self.back() == N as i64
        });
        self.answers()
    }
    /// Somebody has woken the last ones. Waits until each has come back, and says what its call has answered.
    #[track_caller]
    pub fn answers(self) {
        for (who, what) in self.all.into_iter().flatten() {
            match who {
                Who::Thread(thread) => thread.join(),
                Who::Child(child) => ended(child, 0),
            }
            say(b"    a sleeper's answer ", what.said.get() as i64)
        }
    }
}
impl Sleeps {
    /// If its call has failed, or its process is gone, nobody will ever sleep there, and this program can't go on.
    #[track_caller]
    fn goes_on(who: &Who, what: &Sleeps) {
        if (what.said.get() as i64) < 0 {
            stop(
                b"  it should sleep, and its call has said ",
                what.said.get() as i64,
            )
        }
        if let Who::Child(child) = who {
            still_runs(*child)
        }
    }
}
