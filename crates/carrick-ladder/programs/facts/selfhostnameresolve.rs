use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "selfhostnameresolve",
    &[Facts::of(Case {
        files: Files::Of(Image::Small),
        ..Case::plain("selfhostnameresolve")
    })],
);
