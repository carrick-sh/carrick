use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clock_nanosleep",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("clock_nanosleep"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "one of the clocks that it sleeps on is a CPU clock (#5692). What it says of the other four agrees",
            },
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
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it sleeps on a CPU clock (#5692)",
            },
            ..Facts::of(Case {
                name: "clock_nanosleep-threads",
                args: &["threads"],
                ..Case::plain("clock_nanosleep")
            })
        },
    ],
);
