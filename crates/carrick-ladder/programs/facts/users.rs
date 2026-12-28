use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "users",
    &[Facts {
        asks_at_its_start: Some("whose rights it has"),
        ..Facts::of(Case::plain("users"))
    }],
);
