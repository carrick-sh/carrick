use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "getitimer",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("getitimer"))
        },
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            ..Facts::of(Case {
                name: "getitimer-alarm",
                args: &["alarm"],
                ..Case::plain("getitimer")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "getitimer-ends",
                args: &["ends"],
                ..Case::plain("getitimer")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "getitimer-exec",
                args: &["exec"],
                ..Case::plain("getitimer")
            })
        },
    ],
);
