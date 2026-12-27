//! Who asks for memory for a program, and what a refusal means for it.
//!
//! **One program has at most one thread in the line for memory** ([`Line`](crate::Memory)). A second one could stand there behind somebody
//! else, and still have all that its program has. So if the first one was refused, and its program ends of it, then that somebody would be
//! refused too, although a program's memory is on its way back.
//!
//! So each program has a turn to ask. Whoever finds no memory at once takes it, looks for pages that nobody has used, stands in line, and
//! gives the turn back only with its final answer. If that is a refusal that ends the program, the turn says so from then on. Each sibling
//! that gets it later hears that there is no memory, and doesn't stand in line.
//!
//! **Why nobody waits for ever.** Whoever has the turn waits only for the line, and that always goes on. It isn't `MayAllocate` then
//! ([`AskL`](carrick_sync::AskL)), so it can't want the turn a second time. Nobody can wait for the turn with a space's list, because
//! nobody with one may ask for memory. And nobody waits for it while others wait for its look (`looking`): that begins only behind it.
//!
//! Who has been refused stays refused, because a process that ends never goes on. A program that did go on would hold up everybody for
//! ever.
//!
//! Two rules for whoever comes later. Whoever stands in line holds nothing for which a thread of another program waits in a way that a kill
//! doesn't end, because all threads of a refused program have to go. And once there is a wait for the host that a kill doesn't end, such a
//! program must not hold up the line: whoever brings that wait says who takes the notes back.
use crate::{Sys, frames::a_refused_program_is_gone};
use carrick_sync::{AskL, At, AtomU64, Current, Gate, Level, MayAllocate, ObjectL, Prompt, State};
use carrick_wire::{check, wrong};
use core::sync::atomic::Ordering::{AcqRel, Relaxed};

/// One for each program: the turn of its threads, and how many of them there are.
pub struct Asks<S: Sys> {
    turn: Gate<Turn, ObjectL, S>,
    /// So many threads have a stack that isn't on a CPU's list yet.
    ///
    /// Bare: a count of threads.
    threads: S::U64,
}
struct Turn {
    is_taken: bool,
    /// A thread of this program was refused a page, and the program ends of it. Only whoever has the turn says so.
    then: Then,
}
/// What whoever gets the turn hears with it.
enum Now {
    ItMayAsk,
    /// Its program ends already, because there was no memory.
    ItEnds,
}
impl State for Turn {
    type Shared = ();
    type Want = ();
    type Got = Now;
    const NAME: &'static str = "its program's turn to ask for memory";
    const FIFO: bool = true;
    fn ready(&self, _: &(), _: &()) -> bool {
        !self.is_taken
    }
    fn take(&mut self, _: &(), _: &()) -> Now {
        self.is_taken = true;
        match self.then {
            Then::GoesOn => Now::ItMayAsk,
            Then::Ends => Now::ItEnds,
        }
    }
}
impl Prompt for Turn {}

/// What a refusal has made of a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Then {
    /// It was refused nothing that it can't do without.
    GoesOn,
    /// It ends, because there was no memory for a page of it.
    Ends,
}
impl<S: Sys> Default for Asks<S> {
    /// Of a program without a thread.
    fn default() -> Self {
        Asks {
            turn: Gate::new(Turn {
                is_taken: false,
                then: Then::GoesOn,
            }),
            threads: S::U64::new(0),
        }
    }
}
impl<S: Sys> Asks<S> {
    /// A thread that is about to run. Whoever makes it still counts at that moment.
    pub fn has_one_more(&self) {
        self.threads.add(1, Relaxed);
    }
    /// All that a thread had is on this CPU's list, and its stack too. If it was the last one of a program that ends for want of memory,
    /// the first in line for memory hears of it once this CPU's list is empty.
    pub fn has_one_less<H: Level>(&self, at: &mut At<'_, H>) {
        // Its CPU said that it gives something before this, and the last one sees that.
        let before = self.threads.sub(1, AcqRel);
        check(
            before > 0,
            "PAGE: a stack comes back that its program doesn't know",
        );
        if before == 1 && self.then(at) == Then::Ends {
            a_refused_program_is_gone::<S>()
        }
    }
    /// Once it ends, that stays so.
    pub fn then<H: Level>(&self, at: &mut At<'_, H>) -> Then {
        self.turn.with(at, |turn, _| turn.then)
    }
    /// Does it for the whole program, once no other thread of it does. `None` if the program ends already.
    pub(crate) fn in_turn<H: MayAllocate, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        asks: impl FnOnce(&mut At<'_, AskL>) -> (R, Then),
    ) -> Option<R> {
        let (done, then) = if self.takes(at, me) {
            let (done, then) = asks(&mut at.lend());
            (Some(done), then)
        } else {
            (None, Then::GoesOn)
        };
        self.gives_back(at, then);
        done
    }
    /// Whether it may ask.
    pub(crate) fn takes<H: carrick_sync::MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
    ) -> bool {
        match self.turn.wait_prompt(at, me, ()) {
            Now::ItMayAsk => true,
            Now::ItEnds => {
                check(
                    !wrong!(NoSiblingMayAsk),
                    "PAGE: a program that ends for want of memory asks for more",
                );
                wrong!(ASiblingAsksAgain)
            }
        }
    }
    pub(crate) fn gives_back<H: Level>(&self, at: &mut At<'_, H>, then: Then) {
        self.turn.with(at, |turn, _| {
            turn.is_taken = false;
            if then == Then::Ends {
                turn.then = then
            }
        })
    }
}

/// Whether this one thread was refused a page, and its program ends of that. Then the thread asks for no more, and never goes back to the
/// program. Its siblings may do either until they hear of the end.
pub struct WasRefused<S: Sys>(S::U64);
impl<S: Sys> Default for WasRefused<S> {
    fn default() -> Self {
        WasRefused(S::U64::new(0))
    }
}
impl<S: Sys> WasRefused<S> {
    pub fn is_so(&self) -> bool {
        self.0.load(Relaxed) != 0
    }
    pub(crate) fn is_so_now(&self) {
        self.0.store(1, Relaxed)
    }
}

/// On whose behalf the running thread asks for memory.
pub struct Asker<'a, S: Sys> {
    /// `None` for the kernel's own threads. They have no turn.
    pub program: Option<&'a Asks<S>>,
    /// The thread's own, if its program ends unless there is memory.
    pub or_ends: Option<&'a WasRefused<S>>,
}
impl<S: Sys> Clone for Asker<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Sys> Copy for Asker<'_, S> {}
impl<S: Sys> Asker<'_, S> {
    pub const NOBODY: Self = Asker {
        program: None,
        or_ends: None,
    };
}
