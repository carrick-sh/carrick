use crate::facts::*;

const ENDS: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says how each child has ended, or what a call has answered, and goes on",
);
pub const PROGRAM: Program = Program::manual(
    "polls_one",
    &[
        Facts {
            after: ENDS,
            ..Facts::of(Case::plain("polls_one"))
        },
        Facts {
            otherwise_on_arm64: Some("it asks for `poll`, which only x86-64 has"),
            after: ENDS,
            ..Facts::of(Case {
                name: "polls_one-old",
                args: &["old"],
                ..Case::plain("polls_one")
            })
        },
    ],
);
