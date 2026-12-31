use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_open",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            may_never_end: Some("it waits for the end of a child that another child is to kill"),
            ..Facts::of(Case::plain("pidfd_open"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "pidfd_open-signals",
                args: &["signals"],
                ..Case::plain("pidfd_open")
            })
        },
    ],
);
