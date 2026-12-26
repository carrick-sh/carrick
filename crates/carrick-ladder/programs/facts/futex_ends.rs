use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_ends",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("futex_ends"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "futex_ends-stopped",
                args: &["stopped"],
                ..Case::plain("futex_ends")
            })
        },
    ],
);
