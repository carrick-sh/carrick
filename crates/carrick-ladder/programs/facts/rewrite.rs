use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "rewrite",
    &[Facts::of(Case {
        args: &["6"],
        ..Case::plain("rewrite")
    })],
);
