use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "vforks",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("vforks"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "vforks-others",
                args: &["others"],
                ..Case::plain("vforks")
            })
        },
    ],
);
