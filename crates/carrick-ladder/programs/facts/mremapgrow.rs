use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "mremapgrow",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "it wants `munmap` and `mprotect` to work, and else it panics. What `mremap` says, it prints",
        ),
        ..Facts::of(Case::plain("mremapgrow"))
    }],
);
