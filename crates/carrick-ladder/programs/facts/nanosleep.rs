use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "nanosleep",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("nanosleep"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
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
            ..Facts::of(Case {
                name: "nanosleep-stopped",
                args: &["stopped"],
                ..Case::plain("nanosleep")
            })
        },
    ],
);
