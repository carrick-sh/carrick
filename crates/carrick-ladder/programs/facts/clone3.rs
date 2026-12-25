use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clone3",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("clone3"))
    }],
);
