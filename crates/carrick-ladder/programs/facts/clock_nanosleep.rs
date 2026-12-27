use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clock_nanosleep",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("clock_nanosleep"))
        },
        Facts {
            due: Due::With(Slice(5)),
            unheard: Some(NotYetHeard {
                until: Slice(5),
                why: SIGNALS,
            }),
            ..Facts::of(Case {
                name: "clock_nanosleep-signals",
                args: &["signals"],
                ..Case::plain("clock_nanosleep")
            })
        },
        // Something has to ring when a process has used its time. The timers of slice 5 need that too.
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "clock_nanosleep-threads",
                args: &["threads"],
                ..Case::plain("clock_nanosleep")
            })
        },
    ],
);
