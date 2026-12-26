use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_ends",
    &[
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each owner has ended, and goes on",
            ),
            may_never_end: Some("somebody sleeps at the lock of an owner that never had it"),
            ..Facts::of(Case::plain("robust_ends"))
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each owner has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "robust_ends-lists",
                args: &["lists"],
                ..Case::plain("robust_ends")
            })
        },
    ],
);
