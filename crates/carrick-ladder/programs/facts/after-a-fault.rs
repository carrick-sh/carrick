use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "after-a-fault",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        otherwise_on_arm64: Some("the context has the CPU's own words for a fault"),
        ..Facts::of(Case::plain("after-a-fault"))
    }],
);
