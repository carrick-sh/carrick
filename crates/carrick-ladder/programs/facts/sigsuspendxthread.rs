use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "sigsuspendxthread",
    &[Facts {
        due: Due::With(Slice(5)),
        may_miss: &[FUTEX, SCHED_YIELD],
        ..Facts::of(Case::plain("sigsuspendxthread"))
    }],
);
