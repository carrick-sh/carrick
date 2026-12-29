use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "no_zombies",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on. Without a child it gives up",
        ),
        ..Facts::of(Case::plain("no_zombies"))
    }],
);
