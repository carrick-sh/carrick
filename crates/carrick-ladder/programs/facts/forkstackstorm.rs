use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkstackstorm",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX, GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("forkstackstorm"))
    }],
);
