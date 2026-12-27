use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_killed",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("robust_killed"))
    }],
);
