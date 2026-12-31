use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-more",
    "futexforkrequeue",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1), exits(101), ABORTS],
            "without its children or memory it cleans up and exits 1, panics, or aborts, and else it prints what happened",
        ),
        may_never_end: Some("waits for all 6 children to enter futex sleep and wake"),
        may_miss: &[SCHED_YIELD, FSTAT],
        ..Facts::of(Case::plain("futexforkrequeue"))
    }],
);
