use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "paths",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                ..Case::plain("paths")
            })
        },
        // Every path of up to four parts from nine names.
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "paths-all",
                args: &["all"],
                ..Case::plain("paths")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "paths-older",
                args: &["older"],
                ..Case::plain("paths")
            })
        },
    ],
);
