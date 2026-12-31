use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_says",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("signalfd_says"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "signalfd_says-sleeps",
                args: &["sleeps"],
                ..Case::plain("signalfd_says")
            })
        },
    ],
);
