use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5",
    "sigstopjobcontrol",
    &[Facts {
        due: Due::With(Slice(5)),
        may_miss: &[NANOSLEEP],
        ..Facts::of(Case::plain("sigstopjobcontrol"))
    }],
);
