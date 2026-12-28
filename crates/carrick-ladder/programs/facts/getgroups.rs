use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getgroups",
    &[Facts {
        asks_at_its_start: Some("which groups it is in"),
        ..Facts::of(Case::plain("getgroups"))
    }],
);
