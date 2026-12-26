use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "frames",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        otherwise_on_arm64: Some(
            "the frame layout, its registers, and its floating point state belong to each CPU",
        ),
        ..Facts::of(Case::plain("frames"))
    }],
);
