use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "robust_ends",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("robust_ends"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "robust_ends-lists",
                args: &["lists"],
                ..Case::plain("robust_ends")
            })
        },
    ],
);
