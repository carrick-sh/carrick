use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkfpreclaim",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("forkfpreclaim"))
    }],
);
