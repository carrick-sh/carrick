use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice6-files-3",
    "clonefileshare",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without memory, a child or a thread it says so and ends, and else it prints what happened",
        ),
        may_never_end: Some(
            "both have one table of files, so neither sees the other one's end, and each waits for what the other one says",
        ),
        ..Facts::of(Case::plain("clonefileshare"))
    }],
);
