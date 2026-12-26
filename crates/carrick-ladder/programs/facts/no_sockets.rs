use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "no_sockets",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on. Without its files it gives up",
        ),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("no_sockets")
        })
    }],
);
