use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "behind_the_end",
    &[Facts {
        due: Due::With(Slice(3)),
        ..Facts::of(Case::plain("behind_the_end"))
    }],
);
