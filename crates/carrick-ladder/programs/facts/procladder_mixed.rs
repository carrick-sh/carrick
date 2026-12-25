use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "procladder_mixed",
    &[Facts {
        due: Due::With(Slice(4)),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("procladder_mixed"))
    }],
);
