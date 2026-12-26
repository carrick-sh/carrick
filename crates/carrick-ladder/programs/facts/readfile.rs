use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "readfile",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case {
            files: Files::Of(Image::Yardstick),
            ..Case::plain("readfile")
        })
    }],
);
