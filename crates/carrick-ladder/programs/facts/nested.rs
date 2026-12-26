use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "nested",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        ..Facts::of(Case::plain("nested"))
    }],
);
