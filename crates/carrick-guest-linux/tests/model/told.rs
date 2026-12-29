//! Who is told of a signal that has come for the process (`SLICE5.md` 5.4). **This is the only place that says so.** Whoever sends a signal
//! asks it, whoever passes one on, and whoever goes to sleep or comes back. It has no lock and does nothing by itself.
//!
//! For one signal and one thread, as real Linux has it *(records: `waits_for_signals-rows`, `waits_for_signals`)*:
//!
//! | The thread | The signal does something: a handler, a stop or an end | It does nothing |
//! |---|---|---|
//! | waits for it, whether it blocks it or not | hears of it | **hears of it** |
//! | blocks it, and doesn't wait for it | it goes by | it goes by |
//! | lets it through | hears of it | **it's gone,** and nobody behind this thread is asked |
//! | lets it through, and sleeps where no handler can run | hears only of an end | it's gone |
use super::wrong;
use carrick_linux_abi::SignalSet;

/// What a thread is like just now.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ear {
    pub(crate) blocks: SignalSet,
    pub(crate) waits_for: SignalSet,
    /// It sleeps where no handler can run.
    pub(crate) hears_only_an_end: bool,
}
/// What signals do in this process. What is in neither set stops it or ends it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Does {
    pub(crate) runs_a_handler: SignalSet,
    pub(crate) nothing: SignalSet,
}
/// What is in neither set goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) hears: SignalSet,
    pub(crate) gone: SignalSet,
}
impl Ear {
    /// Each of `these` waits for the process.
    pub(crate) fn asks(self, these: SignalSet, does: Does) -> Answer {
        let let_through = these.without(self.blocks);
        let mut waits_for = these.and(self.waits_for);
        if wrong!(WhatDoesNothingIsPassedToNobody) {
            waits_for = waits_for.without(does.nothing)
        }
        if wrong!(WaitingIsForThoseWhoBlock) {
            waits_for = waits_for.without(let_through)
        }
        let mut does_something = let_through.without(does.nothing);
        if self.hears_only_an_end {
            does_something = does_something.without(does.runs_a_handler)
        }
        let hears = waits_for.with(does_something);
        let gone = if wrong!(WhatGoesByIsGoneToo) {
            these.and(does.nothing)
        } else if wrong!(WhatNobodyWantsStays) {
            SignalSet::EMPTY
        } else {
            let_through.and(does.nothing)
        };
        Answer {
            hears,
            gone: gone.without(hears),
        }
    }
}
