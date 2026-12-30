use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "xthreadsig",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its thread or memory it panics or aborts, and else it says whether the handler ran",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("xthreadsig"))
    }],
);
