use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "exitgroupmainthreads",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(37), exits(101), ABORTS],
            "it ends with 37 anyway, and without its thread it panics",
        ),
        may_miss: &[FUTEX, GETTID, CLOCK_NANOSLEEP],
        ..Facts::of(Case::plain("exitgroupmainthreads"))
    }],
);
