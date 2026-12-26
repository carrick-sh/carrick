use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "first_wait",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        ..Facts::of(Case::plain("first_wait"))
    }],
);
