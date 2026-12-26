use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "execpipe",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        after: After::ends(
            &[exits(0), exits(101), ABORTS],
            "without its child it panics, or it says what has come from it",
        ),
        may_miss: &[PIPE2],
        ..Facts::of(Case::plain("execpipe"))
    }],
);
