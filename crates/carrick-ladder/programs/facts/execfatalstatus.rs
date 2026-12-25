use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "execfatalstatus",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case::plain("execfatalstatus"))
    }],
);
