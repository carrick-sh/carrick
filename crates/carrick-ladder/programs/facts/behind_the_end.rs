use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "behind_the_end",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("behind_the_end"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "behind_the_end-handlers",
                args: &["handlers"],
                ..Case::plain("behind_the_end")
            })
        },
    ],
);
