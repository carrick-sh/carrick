use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkfpreclaim",
    &[Facts {
        due: Due::With(Slice(4)),
        may_miss: &[GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("forkfpreclaim"))
    }],
);
