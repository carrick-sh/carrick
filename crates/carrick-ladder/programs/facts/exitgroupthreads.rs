use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "exitgroupthreads",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child it panics, and else it says how that has ended",
        ),
        may_miss: &[FUTEX, GETTID, CLOCK_NANOSLEEP],
        ..Facts::of(Case::plain("exitgroupthreads"))
    }],
);
