use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "carries",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        stumbles: Stumbles::EachKind(
            "its children become themselves again and again until somebody ends them, so it has 4,000 places or 300,000",
        ),
        ..Facts::of(Case {
            brings: &["carries"],
            ..Case::plain("carries")
        })
    }],
);
