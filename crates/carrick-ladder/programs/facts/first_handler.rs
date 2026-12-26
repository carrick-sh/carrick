use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "first_handler",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("first_handler"))
    }],
);
