use crate::facts::*;

pub const PROGRAM: Program = Program::ours_with_a_library(
    "std-slice4",
    "first_mutex",
    &[Facts {
        due: Due::With(Slice(4)),
        ..Facts::of(Case::plain("first_mutex"))
    }],
);
