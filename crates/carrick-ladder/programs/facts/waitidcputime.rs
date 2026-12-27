use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "waitidcputime",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("waitidcputime"))
    }],
);
