use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "worked",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("worked"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "worked-becomes",
                args: &["becomes"],
                brings: &["worked"],
                ..Case::plain("worked")
            })
        },
    ],
);
