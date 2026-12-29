use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "mtforkcorrupt",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its thread, its children or memory it panics or aborts, and else it says whether its memory stayed whole",
        ),
        may_miss: &[FUTEX, SCHED_YIELD],
        ..Facts::of(Case::plain("mtforkcorrupt"))
    }],
);
