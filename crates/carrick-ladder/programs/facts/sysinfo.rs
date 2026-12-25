use crate::facts::*;

pub const PROGRAM: Program = Program::manual("sysinfo", &[Facts::of(Case::plain("sysinfo"))]);
