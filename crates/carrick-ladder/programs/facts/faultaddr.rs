use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-faults",
    "faultaddr",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints whether the fault address matched",
        ),
        ..Facts::of(Case::plain("faultaddr"))
    }],
);
