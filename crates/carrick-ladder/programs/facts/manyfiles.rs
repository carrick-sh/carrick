use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "manyfiles",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("manyfiles"))
    }],
);
