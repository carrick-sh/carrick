use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-6",
    "fifoopenmatrix",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory or a child it says so and ends, and else it prints what happened",
        ),
        may_never_end: Some(
            "a child opens one end of a pipe and sleeps until its parent opens the other one, and the parent may have ended",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("fifoopenmatrix"))
    }],
);
