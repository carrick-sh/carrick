use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "refusedforks",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it wants to be refused, and tries half as much then. How its children have ended, it doesn't ask",
        ),
        ..Facts::of(Case::plain("refusedforks"))
    }],
);
