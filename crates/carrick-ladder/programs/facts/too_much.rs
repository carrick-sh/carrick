use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "too_much",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how its child has ended, and goes on. Without a child or a mapping it gives up",
        ),
        ..Facts::of(Case::plain("too_much"))
    }],
);
