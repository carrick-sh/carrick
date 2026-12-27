use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "threadrecycle",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("threadrecycle"))
    }],
);
