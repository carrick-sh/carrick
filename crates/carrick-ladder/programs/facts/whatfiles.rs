use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "whatfiles",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case::plain("whatfiles"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "whatfiles-lists",
                args: &["lists"],
                ..Case::plain("whatfiles")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "whatfiles-others",
                args: &["others"],
                ..Case::plain("whatfiles")
            })
        },
    ],
);
