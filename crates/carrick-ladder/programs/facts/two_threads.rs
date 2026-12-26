use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "two_threads",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("two_threads"))
    }],
);
