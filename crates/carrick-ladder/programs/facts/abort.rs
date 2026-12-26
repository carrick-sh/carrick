use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "abort",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("abort"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "abort-threads",
                args: &["threads"],
                ..Case::plain("abort")
            })
        },
    ],
);
