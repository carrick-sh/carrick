use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "schedaffinitysibling",
    &[Facts {
        due: Due::With(Slice(4)),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("schedaffinitysibling"))
    }],
);
