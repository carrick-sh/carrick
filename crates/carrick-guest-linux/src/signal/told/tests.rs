//! The table by itself.
use super::*;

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
