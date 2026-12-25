use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mprotect",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            may_miss: &[PRCTL],
            ..Facts::of(Case::plain("mprotect"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            may_miss: &[PRCTL],
            ..Facts::of(Case {
                name: "mprotect-file",
                args: &["file"],
                ..Case::plain("mprotect")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(3),
                until: Until::AProgramNeedsIt,
                why: "it maps memory with `MAP_GROWSDOWN`. We know of no program that does",
            },
            may_miss: &[PRCTL],
            ..Facts::of(Case {
                name: "mprotect-kinds",
                args: &["kinds"],
                ..Case::plain("mprotect")
            })
        },
    ],
);
