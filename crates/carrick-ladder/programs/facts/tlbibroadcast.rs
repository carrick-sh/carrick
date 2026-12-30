use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "tlbibroadcast",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child or memory it panics or aborts, and else it prints what happened",
        ),
        may_miss: &[FUTEX, GETTID, SCHED_YIELD],
        ..Facts::of(Case::plain("tlbibroadcast"))
    }],
);
