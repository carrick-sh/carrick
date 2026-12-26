use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "half_there",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("half_there"))
        },
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            otherwise_on_arm64: Some(
                "it asks for calls that only x86-64 has, and for records that arm64 doesn't copy byte by byte",
            ),
            ..Facts::of(Case {
                name: "half_there-x86",
                args: &["x86"],
                ..Case::plain("half_there")
            })
        },
    ],
);
