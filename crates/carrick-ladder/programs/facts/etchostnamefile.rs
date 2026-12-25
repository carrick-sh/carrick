use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "etchostnamefile",
    &[Facts {
        due: Due::With(Slice(3)),
        may_miss: &[FSTAT],
        ..Facts::of(Case::plain("etchostnamefile"))
    }],
);
