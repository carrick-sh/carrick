use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "bigallocfree",
    &[Facts::of(Case::plain("bigallocfree"))],
);
