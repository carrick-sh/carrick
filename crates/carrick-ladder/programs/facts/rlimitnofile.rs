use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "rlimitnofile",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        may_miss: &[PRLIMIT64],
        ..Facts::of(Case::plain("rlimitnofile"))
    }],
);
