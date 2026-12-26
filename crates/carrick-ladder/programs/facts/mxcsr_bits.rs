use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mxcsr_bits",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        otherwise_on_arm64: Some("only x86-64 has that register"),
        ..Facts::of(Case::plain("mxcsr_bits"))
    }],
);
