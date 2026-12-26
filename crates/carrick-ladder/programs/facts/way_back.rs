use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "way_back",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        otherwise_on_arm64: Some(
            "only arm64 has a place of its own for a handler that brings none",
        ),
        ..Facts::of(Case::plain("way_back"))
    }],
);
