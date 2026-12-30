use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "signalfd4",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case::plain("signalfd4"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "signalfd4-others",
                args: &["others"],
                ..Case::plain("signalfd4")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "signalfd4-read",
                args: &["read"],
                ..Case::plain("signalfd4")
            })
        },
    ],
);
