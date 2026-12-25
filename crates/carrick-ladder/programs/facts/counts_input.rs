use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "counts_input",
    &[Facts::of(Case {
        input: Input::Counted(200_000),
        ..Case::plain("counts_input")
    })],
);
