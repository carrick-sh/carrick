use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "thread_own",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("thread_own"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "thread_own-family",
                args: &["family"],
                ..Case::plain("thread_own")
            })
        },
    ],
);
