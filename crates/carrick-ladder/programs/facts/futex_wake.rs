use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_wake",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, or what a call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("futex_wake"))
    }],
);
