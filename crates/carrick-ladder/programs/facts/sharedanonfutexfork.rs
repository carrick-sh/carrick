use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "sharedanonfutexfork",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("sharedanonfutexfork"))
    }],
);
