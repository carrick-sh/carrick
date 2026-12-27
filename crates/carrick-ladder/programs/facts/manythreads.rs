use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "manythreads",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("manythreads"))
    }],
);
