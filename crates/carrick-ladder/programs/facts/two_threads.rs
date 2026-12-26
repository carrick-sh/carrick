use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "two_threads",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        ..Facts::of(Case::plain("two_threads"))
    }],
);
