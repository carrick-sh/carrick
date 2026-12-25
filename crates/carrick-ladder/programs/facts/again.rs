use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "again",
    &[
        // It goes on when there is no memory, for `tests/stumble.rs`.
        Facts {
            stumbles: Stumbles::Everywhere(
                "it goes on when a call says ENOMEM and when it loses a child, so it does what it always does",
            ),
            ..Facts::of(Case::plain("again"))
        },
    ],
);
