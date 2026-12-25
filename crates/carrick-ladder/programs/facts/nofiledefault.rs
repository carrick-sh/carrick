use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "nofiledefault",
    &[Facts {
        may_miss: &[PRLIMIT64],
        ..Facts::of(Case::plain("nofiledefault"))
    }],
);
