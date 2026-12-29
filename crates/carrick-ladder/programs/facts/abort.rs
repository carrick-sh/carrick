use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "abort",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("abort"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how its child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "abort-threads",
                args: &["threads"],
                ..Case::plain("abort")
            })
        },
    ],
);
