use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "folder_numbers",
    &[Facts {
        due: Due::With(Slice(3)),
        ..Facts::of(Case::plain("folder_numbers"))
    }],
);
