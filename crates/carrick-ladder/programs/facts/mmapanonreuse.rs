use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "mmapanonreuse",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(43), ABORTS],
            "it has a code of its own for `mmap` and `munmap`",
        ),
        ..Facts::of(Case::plain("mmapanonreuse"))
    }],
);
