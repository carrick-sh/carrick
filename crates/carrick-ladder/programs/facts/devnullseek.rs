use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "devnullseek",
    &[Facts::of(Case {
        files: Files::Image,
        ..Case::plain("devnullseek")
    })],
);
