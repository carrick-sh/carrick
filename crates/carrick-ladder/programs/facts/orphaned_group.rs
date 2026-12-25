use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "orphaned_group",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("orphaned_group"))
    }],
);
