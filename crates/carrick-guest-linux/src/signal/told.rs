//! Who is told of a signal that has come for the process (`SLICE5.md` 5.4). **This is the only place that says so.** Whoever sends a signal
//! asks it, whoever passes one on, and whoever goes to sleep or comes back. It has no lock and does nothing by itself. It has three questions:
//!
//! 1. *At the door,* before the signal waits: [`Ear::has_no_use`] asks the first thread alone, or the one that it's for. If that lets it
//!    through and it does nothing, it never waits, whoever else would like to have it.
//! 2. *Who hears of it:* [`Ear::asks`] is the table.
//! 3. *Who ends the process:* [`Ear::ends`]. The sender does it if this thread lets the signal through. A core or a stop is the thread's own work.
//!
//! For one signal and one thread, as real Linux has it *(records: `waits_for_signals-rows`, `waits_for_signals`)*:
//!
//! | The thread | The signal does something: a handler, a stop or an end | It does nothing |
//! |---|---|---|
//! | waits for it, whether it blocks it or not | hears of it | **hears of it** |
//! | blocks it, and doesn't wait for it | it goes by | it goes by |
//! | lets it through | hears of it | **it's gone,** and nobody behind this thread is asked |
//! | lets it through, and sleeps where no handler can run | hears of a stop and an end. **A handler goes by** | it's gone |
use super::{tests_beside, wrong};
use carrick_linux_abi::{Signal, SignalSet};

/// What a thread is like just now.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ear {
    pub(crate) blocks: SignalSet,
    pub(crate) waits_for: SignalSet,
    /// It sleeps where no handler can run.
    pub(crate) runs_no_handler: bool,
}
/// What signals do in this process. What is in no set stops it, or ends it and leaves a core.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Does {
    pub(crate) runs_a_handler: SignalSet,
    pub(crate) nothing: SignalSet,
    /// It ends the process, and leaves no core.
    pub(crate) ends: SignalSet,
}
/// What is in neither set goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) hears: SignalSet,
    pub(crate) gone: SignalSet,
}
impl Ear {
    /// Nobody will ever want this signal, so it doesn't begin to wait. Only the first thread is asked, or the one that it's for.
    pub(crate) fn has_no_use(self, signal: Signal, does: Does) -> bool {
        does.nothing.has(signal) && !self.blocks.has(signal) && !wrong!(NobodyIsAtTheDoor)
    }
    /// Somebody sends these, and this thread is the one that hears of them. Which of them end the process at once, by the sender's hand?
    pub(crate) fn ends(self, these: SignalSet, does: Does) -> SignalSet {
        let let_through = these.without(self.blocks);
        let mut ends = does.ends;
        if wrong!(WhateverIsWaitedForEnds) {
            ends = ends.with(does.nothing)
        }
        if wrong!(TheSenderLeavesTheCore) {
            return let_through
                .without(does.nothing)
                .without(does.runs_a_handler);
        }
        let_through.and(ends)
    }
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
        if self.runs_no_handler && !wrong!(RowFourIsForgotten) {
            does_something = does_something.without(does.runs_a_handler)
        }
        if self.runs_no_handler && wrong!(AStopGoesByWhoeverRunsNoHandler) {
            does_something = does_something.and(does.ends)
        }
        let hears = waits_for.with(does_something);
        let mut gone = let_through.and(does.nothing);
        if wrong!(WhatGoesByIsGoneToo) {
            gone = these.and(does.nothing)
        }
        if wrong!(WhatNobodyWantsStays) {
            gone = SignalSet::EMPTY
        }
        Answer {
            hears,
            gone: gone.without(hears),
        }
    }
}

tests_beside!();
