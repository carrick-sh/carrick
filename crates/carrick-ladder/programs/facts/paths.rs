use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "paths",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("paths"))
        },
        // Every path of up to four parts from nine names.
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "paths-all",
                args: &["all"],
                ..Case::plain("paths")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "paths-older",
                args: &["older"],
                ..Case::plain("paths")
            })
        },
    ],
);
