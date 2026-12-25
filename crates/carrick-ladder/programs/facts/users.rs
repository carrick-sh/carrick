use crate::facts::*;

pub const PROGRAM: Program = Program::manual("users", &[Facts::of(Case::plain("users"))]);
