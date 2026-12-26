use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "mapfixed",
    &[Facts::of(Case::plain("mapfixed"))],
);
