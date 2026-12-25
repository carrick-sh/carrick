use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fchdir",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case::plain("fchdir"))
    }],
);
