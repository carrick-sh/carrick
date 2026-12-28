use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "closedstdio",
    &[Facts {
        asks_at_its_start: Some("whether its input is open"),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("closedstdio")
        })
    }],
);
