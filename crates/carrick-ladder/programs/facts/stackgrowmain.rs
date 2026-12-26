use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "stackgrowmain",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[FUTEX, GETTID, PRLIMIT64],
        ..Facts::of(Case::plain("stackgrowmain"))
    }],
);
