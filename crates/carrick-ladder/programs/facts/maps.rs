use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "maps",
    &[Facts {
        otherwise_on_arm64: Some("only arm64 looks away from an address's top byte"),
        after: After::ends(
            &[exits(0), exits(1)],
            "it ends with 1 if it doesn't get what it needs for its questions, and goes on after any other answer",
        ),
        ..Facts::of(Case::plain("maps"))
    }],
);
