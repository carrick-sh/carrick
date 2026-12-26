use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "pidnsinitreap",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case::plain("pidnsinitreap"))
    }],
);
