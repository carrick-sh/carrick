use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "waitexitstorm",
    &[Facts::of(Case::plain("waitexitstorm"))],
);
