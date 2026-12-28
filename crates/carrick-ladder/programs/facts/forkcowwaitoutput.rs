use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkcowwaitoutput",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without a child it panics, and else it says how each has ended",
        ),
        may_never_end: Some(
            "it keeps a writing end of the pipe through which its first child answers, and waits for that answer",
        ),
        may_miss: &[NANOSLEEP],
        ..Facts::of(Case::plain("forkcowwaitoutput"))
    }],
);
