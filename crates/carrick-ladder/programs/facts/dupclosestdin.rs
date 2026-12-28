use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "dupclosestdin",
    &[Facts {
        asks_at_its_start: Some("which descriptors are open"),
        ..Facts::of(Case::plain("dupclosestdin"))
    }],
);
