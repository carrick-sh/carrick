use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "recursionguard",
    &[Facts {
        may_miss: &[PRLIMIT64],
        asks_at_its_start: Some("how large its stack may be"),
        ..Facts::of(Case::plain("recursionguard"))
    }],
);
