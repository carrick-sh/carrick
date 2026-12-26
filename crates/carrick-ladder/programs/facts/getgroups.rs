use crate::facts::*;

pub const PROGRAM: Program = Program::manual("getgroups", &[Facts::of(Case::plain("getgroups"))]);
