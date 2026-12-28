use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "who_sent",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("who_sent"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "who_sent-ends",
                args: &["ends"],
                ..Case::plain("who_sent")
            })
        },
    ],
);
