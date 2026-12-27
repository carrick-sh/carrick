use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "lent",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("lent"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "lent-numbers",
                args: &["numbers"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            otherwise_on_arm64: Some(
                "a thread pointer may be any number there, and on x86-64 it has to be an address that a program can have",
            ),
            ..Facts::of(Case {
                name: "lent-register",
                args: &["register"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "lent-stops",
                args: &["stops"],
                ..Case::plain("lent")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "lent-zero",
                args: &["zero"],
                ..Case::plain("lent")
            })
        },
    ],
);
