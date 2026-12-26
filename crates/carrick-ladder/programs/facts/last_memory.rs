use crate::facts::*;

pub const PROGRAM: Program =
    Program::manual("last_memory", &[Facts::of(Case::plain("last_memory"))]);
