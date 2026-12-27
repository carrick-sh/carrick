use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "vforkexecthread",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(1), ABORTS],
            "if one of its children fails, it says so and ends with 1. Otherwise it ends as others with a library do",
        ),
        may_never_end: Some(
            "if its `write` to the child has no memory, it waits for that child all the same, and the child for the `write`",
        ),
        may_miss: &[FUTEX, GETTID],
        ..Facts::of(Case::plain("vforkexecthread"))
    }],
);
