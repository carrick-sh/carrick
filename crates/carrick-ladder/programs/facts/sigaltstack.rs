use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "sigaltstack",
    &[
        Facts::of(Case::plain("sigaltstack")),
        Facts::of(Case {
            name: "sigaltstack-exec",
            args: &["exec"],
            ..Case::plain("sigaltstack")
        }),
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "sigaltstack-handler",
                args: &["handler"],
                ..Case::plain("sigaltstack")
            })
        },
    ],
);
