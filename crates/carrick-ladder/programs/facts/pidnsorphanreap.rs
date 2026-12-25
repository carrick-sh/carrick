use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "pidnsorphanreap",
    &[Facts {
        due: Due::With(Slice(4)),
        may_miss: &[NANOSLEEP],
        ..Facts::of(Case::plain("pidnsorphanreap"))
    }],
);
