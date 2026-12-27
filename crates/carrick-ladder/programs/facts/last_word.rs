use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "last_word",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how its child has ended, and goes on. Without a child it gives up",
        ),
        ..Facts::of(Case::plain("last_word"))
    }],
);
