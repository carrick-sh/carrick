use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "several_signals",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some(
                "it waits until a handler has run for each of two signals 40. Without memory `kill` answers 0, and the second one is lost in the first one, also on Linux",
            ),
            ..Facts::of(Case::plain("several_signals"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some(
                "it looks until the second thread of its child sleeps, or has said something",
            ),
            ..Facts::of(Case {
                name: "several_signals-threads",
                args: &["threads"],
                ..Case::plain("several_signals")
            })
        },
    ],
);
