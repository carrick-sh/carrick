use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "tkill",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("tkill"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how the child has ended that SIGTERM was for, and goes on",
            ),
            ..Facts::of(Case {
                name: "tkill-threads",
                args: &["threads"],
                ..Case::plain("tkill")
            })
        },
    ],
);
