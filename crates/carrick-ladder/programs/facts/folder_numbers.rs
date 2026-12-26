use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "folder_numbers",
    &[Facts::of(Case::plain("folder_numbers"))],
);
