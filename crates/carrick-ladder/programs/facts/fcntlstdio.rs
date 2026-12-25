use crate::facts::*;

pub const PROGRAM: Program =
    Program::old("std", "fcntlstdio", &[Facts::of(Case::plain("fcntlstdio"))]);
