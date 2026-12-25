use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "budget_two_proc",
    &[Facts::of(Case::plain("budget_two_proc"))],
);
