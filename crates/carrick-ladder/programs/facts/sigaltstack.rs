use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigaltstack",
    &[
        Facts::of(Case::plain("sigaltstack")),
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                name: "sigaltstack-exec",
                args: &["exec"],
                ..Case::plain("sigaltstack")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "sigaltstack-handler",
                args: &["handler"],
                ..Case::plain("sigaltstack")
            })
        },
    ],
);
