use crate::facts::*;

pub const PROGRAM: Program = Program::of_slice_1("hello", &[Facts::of(Case::plain("hello"))]);
