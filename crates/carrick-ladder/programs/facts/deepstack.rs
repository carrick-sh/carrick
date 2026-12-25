use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "deepstack",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it ends with 1 if it doesn't get what it needs for its questions, and goes on after any other answer",
        ),
        ..Facts::of(Case::plain("deepstack"))
    }],
);
