use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "tlsswitch",
    &[Facts {
        due: Due::With(Slice(4)),
        may_miss: &[FUTEX, SCHED_YIELD],
        ..Facts::of(Case::plain("tlsswitch"))
    }],
);
