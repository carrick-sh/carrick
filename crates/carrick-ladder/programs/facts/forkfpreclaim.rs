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
            "with slow waits all places took 1,061 s on two CPUs, and without memory a quarter took 893 s. A test has 960 s",
        ),
        may_miss: &[GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("forkfpreclaim"))
    }],
);
