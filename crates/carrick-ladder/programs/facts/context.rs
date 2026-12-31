use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "context",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            otherwise_on_arm64: Some(
                "a handler on the stack for handlers puts another one into its context: on arm64 that holds, and on x86-64 the old one stays",
            ),
            ..Facts::of(Case::plain("context"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some("it waits in `read` or `nanosleep` for a signal from a child"),
            ..Facts::of(Case {
                name: "context-calls",
                args: &["calls"],
                ..Case::plain("context")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            otherwise_on_arm64: Some("it asks about the registers of its own CPU that hold rights"),
            ..Facts::of(Case {
                name: "context-rights",
                args: &["rights"],
                ..Case::plain("context")
            })
        },
    ],
);
