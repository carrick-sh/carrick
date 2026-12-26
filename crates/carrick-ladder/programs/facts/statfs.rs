use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "statfs",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on. Without its files it gives up",
            ),
            ..Facts::of(Case {
                files: Files::Of(Image::Small),
                ..Case::plain("statfs")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "statfs-links",
                args: &["links"],
                ..Case::plain("statfs")
            })
        },
    ],
);
