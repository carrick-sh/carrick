use crate::facts::*;

pub const PROGRAM: Program = Program::of_slice_1(
    "fault",
    &[Facts {
        needs_nothing: Some("it makes no other"),
        ..Facts::of(Case::plain("fault"))
    }],
);
