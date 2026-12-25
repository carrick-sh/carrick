use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "first_file",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        image: Image::Yardstick,
        stumbles: Stumbles::Everywhere("it opens a file and reads it, and does nothing else"),
        ..Facts::of(Case::plain("first_file"))
    }],
);
