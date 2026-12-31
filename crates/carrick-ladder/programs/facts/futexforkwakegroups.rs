use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-rest",
    "futexforkwakegroups",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child, thread, or memory it panics or aborts, and else it prints what happened",
        ),
        may_never_end: Some(
            "waits for all 55 waiter threads in the grandchild to enter futex sleep",
        ),
        may_miss: &[SCHED_YIELD, FSTAT],
        ..Facts::of(Case::plain("futexforkwakegroups"))
    }],
);
