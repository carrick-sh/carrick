use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "whoever is refused memory says so and ends with 1. But if a process is killed as it runs a new program, it may have been refused that",
);

/// The cases are short. `tests/stress.rs` plays many rounds.
pub const PROGRAM: Program = Program::manual(
    "stress",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: AFTER,
            ..Facts::of(Case {
                args: &["1", "16", "8", "heard"],
                brings: &["stress"],
                ..Case::plain("stress")
            })
        },
        // Every kind of S3 twice, with `rt_sigtimedwait` too.
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: AFTER,
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "stress-signals",
                args: &["1", "40", "4", "S3"],
                brings: &["stress"],
                ..Case::plain("stress")
            })
        },
    ],
);
