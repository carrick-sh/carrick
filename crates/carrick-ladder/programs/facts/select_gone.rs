use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "select_gone",
    &[Facts {
        due: Due::With(Slice(5)),
        ..Facts::of(Case::plain("select_gone"))
    }],
);
