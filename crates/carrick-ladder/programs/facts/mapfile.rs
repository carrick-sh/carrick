use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mapfile",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        image: Image::Yardstick,
        ..Facts::of(Case::plain("mapfile"))
    }],
);
