use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "starts",
    &[
        // For timing: about 2 s in Docker.
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "starts",
                args: &["4000", "/nothing"],
                ..Case::plain("starts")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            image: Image::Yardstick,
            ..Facts::of(Case {
                name: "starts-few",
                args: &["20", "/nothing"],
                ..Case::plain("starts")
            })
        },
    ],
);
