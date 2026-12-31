use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-rest",
    "waitidspec",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some("polls /proc until the second child sleeps in read before SIGKILL"),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("waitidspec"))
    }],
);
