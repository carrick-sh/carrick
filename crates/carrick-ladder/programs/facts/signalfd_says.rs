use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd_says",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("signalfd_says"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "signalfd_says-sleeps",
                args: &["sleeps"],
                ..Case::plain("signalfd_says")
            })
        },
    ],
);
