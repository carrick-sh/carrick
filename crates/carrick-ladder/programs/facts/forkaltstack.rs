use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "forkaltstack",
    &[Facts::of(Case::plain("forkaltstack"))],
);
