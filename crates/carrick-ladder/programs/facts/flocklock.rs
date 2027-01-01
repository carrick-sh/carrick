use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-6",
    "flocklock",
    &[Facts {
        due: Due::With(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a thread it says so and ends, and else it prints what happened",
        ),
        may_never_end: Some(
            "the threads sleep until the first one unlocks, and it may have given up",
        ),
        may_miss: &[FUTEX, SCHED_YIELD],
        ..Facts::of(Case::plain("flocklock"))
    }],
);
