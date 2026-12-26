use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "etchostnamefile",
    &[Facts {
        may_miss: &[FSTAT],
        ..Facts::of(Case {
            files: Files::Image,
            ..Case::plain("etchostnamefile")
        })
    }],
);
