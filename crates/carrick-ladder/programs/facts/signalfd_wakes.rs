use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_wakes",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("signalfd_wakes"))
    }],
);
