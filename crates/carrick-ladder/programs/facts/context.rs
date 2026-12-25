use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "context",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("context"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "context-calls",
                args: &["calls"],
                ..Case::plain("context")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks about the registers of its own CPU that hold rights"),
            ..Facts::of(Case {
                name: "context-rights",
                args: &["rights"],
                ..Case::plain("context")
            })
        },
    ],
);
