use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "mmapzerofill",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "it wants `munmap` to work, and else it panics",
        ),
        ..Facts::of(Case::plain("mmapzerofill"))
    }],
);
