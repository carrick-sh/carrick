use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_ends",
    &[
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, or how a child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("futex_ends"))
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("it waits until its child sleeps, or is awake"),
            ..Facts::of(Case {
                name: "futex_ends-stopped",
                args: &["stopped"],
                ..Case::plain("futex_ends")
            })
        },
    ],
);
