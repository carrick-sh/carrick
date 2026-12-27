use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "threadrecycle",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(70), ABORTS],
            "without a thread it ends with a code of its own, and else it says what it has counted",
        ),
        may_miss: &[FUTEX],
        ..Facts::of(Case::plain("threadrecycle"))
    }],
);
