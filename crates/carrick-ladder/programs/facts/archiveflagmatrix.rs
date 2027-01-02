use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-6",
    "archiveflagmatrix",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory it says so and ends, and else it prints what happened",
        ),
        may_miss: &[UMASK],
        ..Facts::of(Case::plain("archiveflagmatrix"))
    }],
);
