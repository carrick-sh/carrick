use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "frame_over_pages",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        ..Facts::of(Case::plain("frame_over_pages"))
    }],
);
