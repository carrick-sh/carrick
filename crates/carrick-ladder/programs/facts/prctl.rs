use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "prctl",
    &[
        Facts {
            due: Due::With(Slice(3)),
            ..Facts::of(Case::plain("prctl"))
        },
        Facts::of(Case {
            name: "prctl-capabilities",
            args: &["capabilities"],
            ..Case::plain("prctl")
        }),
        Facts::of(Case {
            name: "prctl-family",
            args: &["family"],
            ..Case::plain("prctl")
        }),
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what `mmap` has answered, so ENOMEM shows there, and goes on. Without a child it gives up",
            ),
            ..Facts::of(Case {
                name: "prctl-memory",
                args: &["memory"],
                ..Case::plain("prctl")
            })
        },
    ],
);
