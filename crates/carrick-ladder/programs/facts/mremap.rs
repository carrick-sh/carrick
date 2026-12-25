use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mremap",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case::plain("mremap"))
    }],
);
