use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigaltstack",
    &[
        Facts {
            asks_at_its_start: Some("whether it has a second stack"),
            ..Facts::of(Case::plain("sigaltstack"))
        },
        Facts::of(Case {
            name: "sigaltstack-exec",
            args: &["exec"],
            ..Case::plain("sigaltstack")
        }),
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "sigaltstack-handler",
                args: &["handler"],
                ..Case::plain("sigaltstack")
            })
        },
    ],
);
