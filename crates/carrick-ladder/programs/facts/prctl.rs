use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "prctl",
    &[
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case::plain("prctl"))
        },
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case {
                name: "prctl-capabilities",
                args: &["capabilities"],
                ..Case::plain("prctl")
            })
        },
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case {
                name: "prctl-family",
                args: &["family"],
                ..Case::plain("prctl")
            })
        },
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case {
                name: "prctl-memory",
                args: &["memory"],
                ..Case::plain("prctl")
            })
        },
    ],
);
