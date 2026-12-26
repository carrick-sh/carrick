use crate::facts::*;

// A trial: only this line is new.
pub const PROGRAM: Program = Program::manual("getppid", &[Facts::of(Case::plain("getppid"))]);
