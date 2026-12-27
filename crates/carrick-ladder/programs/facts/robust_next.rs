use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_next",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("robust_next"))
    }],
);
