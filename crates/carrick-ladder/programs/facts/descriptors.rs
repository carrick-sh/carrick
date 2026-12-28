use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "descriptors",
    &[Facts {
        otherwise_on_arm64: Some(
            "`O_LARGEFILE` has another number on each, and only x86-64 has `dup2` and `poll`",
        ),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        asks_at_its_start: Some("what its three descriptors are"),
        ..Facts::of(Case::plain("descriptors"))
    }],
);
