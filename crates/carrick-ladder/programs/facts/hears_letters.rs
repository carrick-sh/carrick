use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "hears_letters",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        ..Facts::of(Case {
            files: Files::Of(Image::Yardstick),
            input: Input::Letters,
            ..Case::plain("hears_letters")
        })
    }],
);
