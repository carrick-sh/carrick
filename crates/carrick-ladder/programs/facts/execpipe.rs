use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "execpipe",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_miss: &[PIPE2],
        ..Facts::of(Case::plain("execpipe"))
    }],
);
