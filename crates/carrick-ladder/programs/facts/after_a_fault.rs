use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "after_a_fault",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        otherwise_on_arm64: Some("the context has the CPU's own words for a fault"),
        ..Facts::of(Case::plain("after_a_fault"))
    }],
);
