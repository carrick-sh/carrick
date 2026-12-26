use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "itself",
    &[Facts::of(Case {
        brings: &["itself"],
        ..Case::plain("itself")
    })],
);
