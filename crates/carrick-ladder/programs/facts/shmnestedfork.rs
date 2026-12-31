use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-rest",
    "shmnestedfork",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some(
            "grandchild polls /proc until the test process sleeps in rt_sigtimedwait",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("shmnestedfork"))
    }],
);
