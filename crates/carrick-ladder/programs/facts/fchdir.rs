use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "fchdir",
    &[Facts::of(Case {
        files: Files::Of(Image::Small),
        ..Case::plain("fchdir")
    })],
);
