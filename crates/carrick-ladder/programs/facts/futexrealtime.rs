use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "futexrealtime",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("futexrealtime"))
    }],
);
