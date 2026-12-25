use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "dsrconstantpool",
    &[Facts::of(Case::plain("dsrconstantpool"))],
);
