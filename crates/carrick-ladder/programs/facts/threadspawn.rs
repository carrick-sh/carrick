use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "threadspawn",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX, NANOSLEEP],
        ..Facts::of(Case::plain("threadspawn"))
    }],
);
