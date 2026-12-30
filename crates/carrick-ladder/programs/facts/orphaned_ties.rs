use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "orphaned_ties",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("orphaned_ties"))
    }],
);
