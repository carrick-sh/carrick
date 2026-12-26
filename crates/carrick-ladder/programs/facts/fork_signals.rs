use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fork_signals",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("fork_signals"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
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
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "fork_signals-queued",
                args: &["queued"],
                ..Case::plain("fork_signals")
            })
        },
    ],
);
