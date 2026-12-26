use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "moved_late",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("moved_late"))
    }],
);
