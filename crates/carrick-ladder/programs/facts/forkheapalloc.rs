use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "forkheapalloc",
    &[Facts::of(Case::plain("forkheapalloc"))],
);
