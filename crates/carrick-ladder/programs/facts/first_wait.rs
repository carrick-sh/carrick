use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "first_wait",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("first_wait"))
    }],
);
