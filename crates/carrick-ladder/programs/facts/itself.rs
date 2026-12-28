use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "itself",
    &[Facts {
        asks_at_its_start: Some("what prctl(2) says of it"),
        ..Facts::of(Case {
            brings: &["itself"],
            ..Case::plain("itself")
        })
    }],
);
