use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_of",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what a call has answered, and goes on. Without room it ends with 1",
        ),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("signalfd_of")
        })
    }],
);
