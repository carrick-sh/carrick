use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "first_file",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        stumbles: Stumbles::Everywhere("it opens a file and reads it, and does nothing else"),
        ..Facts::of(Case {
            files: Files::Of(Image::Yardstick),
            ..Case::plain("first_file")
        })
    }],
);
