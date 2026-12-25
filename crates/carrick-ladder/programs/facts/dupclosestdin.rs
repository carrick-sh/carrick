use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "dupclosestdin",
    &[Facts::of(Case::plain("dupclosestdin"))],
);
