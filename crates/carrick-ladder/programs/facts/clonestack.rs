use crate::facts::*;

pub const PROGRAM: Program =
    Program::old("std", "clonestack", &[Facts::of(Case::plain("clonestack"))]);
