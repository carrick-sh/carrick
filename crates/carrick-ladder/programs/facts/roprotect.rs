use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-faults",
    "roprotect",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(2), exits(3), exits(4), exits(101), ABORTS],
            "without memory it exits 2 or panics/aborts, and else it reports each fault",
        ),
        ..Facts::of(Case::plain("roprotect"))
    }],
);
