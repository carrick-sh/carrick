use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkfpreclaim",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a child or a thread it panics, and else it says what it has seen",
        ),
        stumbles: Stumbles::InParts(
            "with slow waits its 2,594 places took 1,061 s on two CPUs, and a test alone may take 960 s",
        ),
        may_miss: &[GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("forkfpreclaim"))
    }],
);
