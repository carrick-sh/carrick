use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkexecpthread",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child it panics, and else it says how that has ended",
        ),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("forkexecpthread"))
    }],
);
