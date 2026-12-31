use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "asked",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("asked"))
    }],
);
