use crate::facts::*;

pub const PROGRAM: Program = Program::manual("getppid", &[Facts::of(Case::plain("getppid"))]);
