use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_wakes",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("pidfd_wakes"))
    }],
);
