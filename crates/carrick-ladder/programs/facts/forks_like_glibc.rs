use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "forks_like_glibc",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("forks_like_glibc"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "forks_like_glibc-shared",
                args: &["shared"],
                ..Case::plain("forks_like_glibc")
            })
        },
    ],
);
