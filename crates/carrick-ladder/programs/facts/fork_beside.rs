use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fork_beside",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("fork_beside"))
    }],
);
