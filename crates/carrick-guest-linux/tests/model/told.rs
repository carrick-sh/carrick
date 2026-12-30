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
use super::wrong;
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

/// Each row by itself, as real Linux has it, in words of its own: a signal with a handler, one that does nothing, an end, a core and a stop.
#[test]
fn each_row_of_the_table() {
    const HANDLER: Signal = Signal::SIGUSR1;
    const NOTHING: Signal = Signal::SIGCHLD;
    const END: Signal = Signal::SIGTERM;
    const CORE: Signal = Signal::SIGQUIT;
    const STOP: Signal = Signal::SIGTSTP;
    let set = |these: &[Signal]| {
        let sets = these.iter().map(|&one| SignalSet::from(one));
        sets.fold(SignalSet::EMPTY, SignalSet::with)
    };
    let does = Does {
        runs_a_handler: HANDLER.into(),
        nothing: NOTHING.into(),
        ends: END.into(),
    };
    let all = set(&[HANDLER, NOTHING, END, CORE, STOP]);
    let none = SignalSet::EMPTY;
    // Its name, what it blocks, what it waits for, whether it runs no handler. Then what it hears of, what is gone, and what ends the process.
    let rows = [
        ("waits and blocks", all, all, false, all, none, none),
        (
            "waits, lets through",
            none,
            all,
            false,
            all,
            none,
            set(&[END]),
        ),
        ("blocks", all, none, false, none, none, none),
        (
            "lets through",
            none,
            none,
            false,
            set(&[HANDLER, END, CORE, STOP]),
            set(&[NOTHING]),
            set(&[END]),
        ),
        (
            "runs no handler",
            none,
            none,
            true,
            set(&[END, CORE, STOP]),
            set(&[NOTHING]),
            set(&[END]),
        ),
        ("blocks, runs no handler", all, none, true, none, none, none),
    ];
    for (name, blocks, waits_for, runs_no_handler, hears, gone, ends) in rows {
        let ear = Ear {
            blocks,
            waits_for,
            runs_no_handler,
        };
        assert_eq!(
            ear.asks(all, does),
            Answer { hears, gone },
            "{name}: who hears"
        );
        assert_eq!(ear.ends(hears, does), ends, "{name}: what ends the process");
        let no_use = |signal| ear.has_no_use(signal, does);
        let at_the_door = [HANDLER, NOTHING, END, CORE, STOP].map(no_use);
        let nothing_is_let_through = !blocks.has(NOTHING);
        assert_eq!(
            at_the_door,
            [false, nothing_is_let_through, false, false, false],
            "{name}: at the door"
        )
    }
}
