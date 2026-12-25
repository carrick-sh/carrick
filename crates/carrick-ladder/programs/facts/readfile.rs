use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "readfile",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        image: Image::Yardstick,
        ..Facts::of(Case::plain("readfile"))
    }],
);
