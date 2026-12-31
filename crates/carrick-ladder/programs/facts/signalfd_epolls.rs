use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_epolls",
    &[
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it puts a signalfd into a set. No program that the step has to run does that (#5693)",
            },
            ..Facts::of(Case::plain("signalfd_epolls"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "it puts a signalfd into a set. No program that the step has to run does that (#5693)",
            },
            ..Facts::of(Case {
                name: "signalfd_epolls-callers",
                args: &["callers"],
                ..Case::plain("signalfd_epolls")
            })
        },
    ],
);
