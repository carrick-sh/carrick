use crate::facts::*;

pub const PROGRAM: Program =
    Program::old("std", "forkfpregs", &[Facts::of(Case::plain("forkfpregs"))]);
