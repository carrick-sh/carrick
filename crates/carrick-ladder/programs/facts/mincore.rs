use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mincore",
    &[Facts {
        otherwise_on_arm64: Some("only arm64 looks away from an address's top byte"),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on. Without its files it gives up",
        ),
        ..Facts::of(Case {
            files: Files::Of(Image::Small),
            ..Case::plain("mincore")
        })
    }],
);
