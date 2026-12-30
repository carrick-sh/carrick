use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "times_call",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1), exits(3)],
            "without its child or /proc it exits 1 or 3, and else it prints what times(2) answered",
        ),
        may_miss: &[SCHED_YIELD],
        ..Facts::of(Case::plain("times_call"))
    }],
);
