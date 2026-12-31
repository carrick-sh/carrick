use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "no_places",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("no_places"))
    }],
);
