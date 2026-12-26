use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clock_nanosleep",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("clock_nanosleep"))
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            may_never_end: Some("it sleeps 1,000 seconds, until a child has sent it a signal"),
            ..Facts::of(Case {
                name: "clock_nanosleep-signals",
                args: &["signals"],
                ..Case::plain("clock_nanosleep")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "clock_nanosleep-threads",
                args: &["threads"],
                ..Case::plain("clock_nanosleep")
            })
        },
    ],
);
