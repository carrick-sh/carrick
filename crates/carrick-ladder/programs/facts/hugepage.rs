use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "hugepage",
    &[Facts::of(Case::plain("hugepage"))],
);
