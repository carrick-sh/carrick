use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "forkcowwaitoutput",
    // It asks `wait4` for the usage, which is ENOSYS until #5316 brings that. All else in it says the same as on Linux already.
    // So #5316 switches it on.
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
