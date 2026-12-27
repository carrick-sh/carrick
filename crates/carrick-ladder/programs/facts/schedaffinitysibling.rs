use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "schedaffinitysibling",
    // To choose the CPUs of another thread comes in slice 5 (owner, 2026-12-27).
    &[Facts {
        due: Due::With(Slice(5)),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("schedaffinitysibling"))
    }],
);
