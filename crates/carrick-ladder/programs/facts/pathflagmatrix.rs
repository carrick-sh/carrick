use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-prep",
    "pathflagmatrix",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it panics or aborts, and else it prints what happened",
        ),
        ..Facts::of(Case::plain("pathflagmatrix"))
    }],
);
