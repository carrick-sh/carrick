use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkstackstorm",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a child or a thread it panics, and else it says what it has counted",
        ),
        may_miss: &[FUTEX, GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("forkstackstorm"))
    }],
);
