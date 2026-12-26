use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "thread_own",
    &[
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("thread_own"))
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a child has heard, and a lost one is no error",
            ),
            ..Facts::of(Case {
                name: "thread_own-family",
                args: &["family"],
                ..Case::plain("thread_own")
            })
        },
    ],
);
