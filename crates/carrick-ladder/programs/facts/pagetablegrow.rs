use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "pagetablegrow",
    &[Facts::of(Case::plain("pagetablegrow"))],
);
