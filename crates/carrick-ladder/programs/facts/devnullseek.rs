use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "devnullseek",
    &[Facts {
        asks_at_its_start: Some("whether its input is the null device"),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("devnullseek")
        })
    }],
);
