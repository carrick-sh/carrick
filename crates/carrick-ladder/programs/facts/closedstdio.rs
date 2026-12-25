use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "closedstdio",
    &[Facts {
        due: Due::With(Slice(3)),
        ..Facts::of(Case::plain("closedstdio"))
    }],
);
