use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "kinds_in_frames",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says how each child has ended, and goes on",
        ),
        otherwise_on_arm64: Some("only x86-64 has these words in its frames"),
        ..Facts::of(Case::plain("kinds_in_frames"))
    }],
);
