use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "nofiledefault",
    &[Facts {
        may_miss: &[PRLIMIT64],
        asks_at_its_start: Some("how many files it may open"),
        ..Facts::of(Case::plain("nofiledefault"))
    }],
);
