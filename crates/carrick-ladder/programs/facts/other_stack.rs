use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "other_stack",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        otherwise_on_arm64: Some(
            "x86-64 refuses a frame that reaches the end of the stack, and arm64 doesn't look",
        ),
        ..Facts::of(Case::plain("other_stack"))
    }],
);
