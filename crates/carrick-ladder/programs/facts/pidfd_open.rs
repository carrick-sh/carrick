use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_open",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered and how a child has ended, and goes on",
            ),
            may_never_end: Some(
                "it waits for what a lost child would have done",
            ),
            ..Facts::of(Case::plain("pidfd_open"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "pidfd_open-signals",
                args: &["signals"],
                ..Case::plain("pidfd_open")
            })
        },
    ],
);
