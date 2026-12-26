use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "nanosleep",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("nanosleep"))
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            may_never_end: Some("it waits for a signal that a child would have sent"),
            ..Facts::of(Case {
                name: "nanosleep-signals",
                args: &["signals"],
                ..Case::plain("nanosleep")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "nanosleep-stopped",
                args: &["stopped"],
                ..Case::plain("nanosleep")
            })
        },
    ],
);
