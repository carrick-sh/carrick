use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "hears_letters",
    &[Facts {
        due: Due::AlreadyIn(Slice(3)),
        image: Image::Yardstick,
        ..Facts::of(Case {
            input: Input::Letters,
            ..Case::plain("hears_letters")
        })
    }],
);
