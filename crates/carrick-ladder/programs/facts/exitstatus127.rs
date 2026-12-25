use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "exitstatus127",
    &[Facts::of(Case::plain("exitstatus127"))],
);
