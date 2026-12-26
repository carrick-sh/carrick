use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "way_back",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        otherwise_on_arm64: Some(
            "only arm64 has a place of its own for a handler that brings none",
        ),
        ..Facts::of(Case::plain("way_back"))
    }],
);
