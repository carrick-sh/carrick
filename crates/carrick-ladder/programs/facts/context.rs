use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "context",
    &[
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some(
                "a handler on the stack for handlers puts another one into its context: on arm64 that holds, and on x86-64 the old one stays",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, or how a child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("context"))
        },
        Facts {
            due: Due::With(Slice(5)),
            may_never_end: Some("it waits in a call until its child has sent it a signal"),
            ..Facts::of(Case {
                name: "context-calls",
                args: &["calls"],
                ..Case::plain("context")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks about the registers of its own CPU that hold rights"),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered, or how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "context-rights",
                args: &["rights"],
                ..Case::plain("context")
            })
        },
    ],
);
