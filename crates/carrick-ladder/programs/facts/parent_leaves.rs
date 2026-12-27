use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "parent_leaves",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("parent_leaves"))
    }],
);
