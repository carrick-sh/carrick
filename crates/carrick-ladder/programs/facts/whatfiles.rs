use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "whatfiles",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                ..Case::plain("whatfiles")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "whatfiles-lists",
                args: &["lists"],
                ..Case::plain("whatfiles")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                files: Files::Of(Image::Yardstick),
                name: "whatfiles-others",
                args: &["others"],
                ..Case::plain("whatfiles")
            })
        },
    ],
);
