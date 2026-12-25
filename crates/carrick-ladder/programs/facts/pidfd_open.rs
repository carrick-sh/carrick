use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_open",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("pidfd_open"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "pidfd_open-signals",
                args: &["signals"],
                ..Case::plain("pidfd_open")
            })
        },
    ],
);
