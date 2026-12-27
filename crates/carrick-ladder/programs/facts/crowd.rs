use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "crowd",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("crowd"))
    }],
);
