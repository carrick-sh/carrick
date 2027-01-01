use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-3",
    "futexsharedalias",
    &[Facts {
        due: Due::With(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory, a child or a thread it says so and ends, and else it prints what happened",
        ),
        may_never_end: Some(
            "a child sleeps until its parent wakes it, and the parent may have ended",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("futexsharedalias"))
    }],
);
