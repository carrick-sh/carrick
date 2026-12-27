use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice4",
    "waitidcputime",
    // What children have used comes in slice 5 (owner, 2026-12-27).
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("waitidcputime"))
    }],
);
