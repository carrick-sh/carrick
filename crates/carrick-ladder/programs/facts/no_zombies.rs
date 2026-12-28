use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "no_zombies",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("no_zombies"))
    }],
);
