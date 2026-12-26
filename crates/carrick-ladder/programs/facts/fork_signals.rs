use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fork_signals",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("fork_signals"))
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts the children that have ended otherwise, and goes on",
            ),
            may_never_end: Some("it waits until a child has sent it a signal"),
            ..Facts::of(Case {
                name: "fork_signals-often",
                args: &["often"],
                ..Case::plain("fork_signals")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "fork_signals-queued",
                args: &["queued"],
                ..Case::plain("fork_signals")
            })
        },
    ],
);
