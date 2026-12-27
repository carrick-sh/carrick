use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "long_calls",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it only says how its child has ended",
        ),
        ..Facts::of(Case::plain("long_calls"))
    }],
);
