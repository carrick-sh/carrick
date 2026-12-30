use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice5-procs",
    "execvereset",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(2), exits(3), exits(101), ABORTS],
            "without its exec or memory it exits 2 or 3, panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("execvereset"))
    }],
);
