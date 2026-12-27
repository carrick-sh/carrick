use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "threadspawn",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a thread it says so and leaves with a code of its own, and else it says how many there were",
        ),
        may_miss: &[FUTEX, NANOSLEEP],
        ..Facts::of(Case::plain("threadspawn"))
    }],
);
