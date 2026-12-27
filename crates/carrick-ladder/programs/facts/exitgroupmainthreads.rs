use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "exitgroupmainthreads",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX, GETTID, CLOCK_NANOSLEEP],
        ..Facts::of(Case::plain("exitgroupmainthreads"))
    }],
);
