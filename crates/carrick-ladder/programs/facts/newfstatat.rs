use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "newfstatat",
    &[Facts {
        due: Due::With(Slice(3)),
        ..Facts::of(Case::plain("newfstatat"))
    }],
);
