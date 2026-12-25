use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "null",
    &[Facts {
        otherwise_on_arm64: Some("`O_LARGEFILE` has another number on each"),
        after: After::ends(
            &[exits(0)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("null"))
    }],
);
