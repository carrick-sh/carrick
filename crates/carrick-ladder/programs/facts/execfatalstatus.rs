use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "execfatalstatus",
    &[Facts::of(Case {
        files: Files::Of(Image::Small),
        ..Case::plain("execfatalstatus")
    })],
);
