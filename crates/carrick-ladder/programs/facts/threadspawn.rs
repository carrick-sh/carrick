use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "threadspawn",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a thread it panics, and else it says what it has counted",
        ),
        may_miss: &[FUTEX, NANOSLEEP],
        ..Facts::of(Case::plain("threadspawn"))
    }],
);
