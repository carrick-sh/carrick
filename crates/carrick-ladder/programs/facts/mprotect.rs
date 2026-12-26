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
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            may_miss: &[PRCTL],
            ..Facts::of(Case {
                name: "mprotect-file",
                args: &["file"],
                files: Files::Image,
                ..Case::plain("mprotect")
            })
        },
        Facts {
            due: Due::Later {
                slice: Slice(4),
                until: Until::AProgramNeedsIt,
                why: "it asks for memory that grows down (`MAP_GROWSDOWN`)",
            },
            may_miss: &[PRCTL],
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "mprotect-kinds",
                args: &["kinds"],
                ..Case::plain("mprotect")
            })
        },
    ],
);
