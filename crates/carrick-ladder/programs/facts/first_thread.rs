use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "first_thread",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("first_thread"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "first_thread-pidfd",
                args: &["pidfd"],
                ..Case::plain("first_thread")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "first_thread-signals",
                args: &["signals"],
                ..Case::plain("first_thread")
            })
        },
    ],
);
