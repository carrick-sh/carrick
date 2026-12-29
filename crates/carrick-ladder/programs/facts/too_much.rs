use crate::facts::*;

pub const PROGRAM: Program =
    Program::manual("too_much", &[Facts::of(Case::plain("too_much"))]);
