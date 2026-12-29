use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "ppoll_zero_signal",
    &[Facts {
        ..Facts::of(Case::plain("ppoll_zero_signal"))
    }],
);
