use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "rlimitroundtrip",
    &[Facts {
        may_miss: &[PRLIMIT64],
        ..Facts::of(Case::plain("rlimitroundtrip"))
    }],
);
