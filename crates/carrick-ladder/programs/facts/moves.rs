use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "moves",
    &[Facts {
        after: After::ends(&[exits(0), exits(1)], "it says what each call has answered"),
        ..Facts::of(Case::plain("moves"))
    }],
);
