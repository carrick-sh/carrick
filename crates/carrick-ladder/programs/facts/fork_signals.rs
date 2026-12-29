use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fork_signals",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "in `many_ends` it says how each of the three children has ended, and goes on",
            ),
            ..Facts::of(Case::plain("fork_signals"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts how many children have ended otherwise, and goes on",
            ),
            may_never_end: Some("it waits for a signal from a child"),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "fork_signals-often",
                args: &["often"],
                ..Case::plain("fork_signals")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and what has come, and goes on",
            ),
            ..Facts::of(Case {
                name: "fork_signals-queued",
                args: &["queued"],
                ..Case::plain("fork_signals")
            })
        },
    ],
);
