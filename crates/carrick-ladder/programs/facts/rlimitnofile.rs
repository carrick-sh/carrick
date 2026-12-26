use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "rlimitnofile",
    &[Facts {
        may_miss: &[PRLIMIT64],
        ..Facts::of(Case {
            files: Files::Image,
            ..Case::plain("rlimitnofile")
        })
    }],
);
