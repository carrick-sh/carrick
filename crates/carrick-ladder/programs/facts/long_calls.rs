use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "long_calls",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("long_calls"))
    }],
);
