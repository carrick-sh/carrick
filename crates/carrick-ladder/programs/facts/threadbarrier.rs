use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "threadbarrier",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a thread it panics, or if it can't write",
        ),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("threadbarrier"))
    }],
);
