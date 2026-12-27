use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "clocks",
    &[
        Facts {
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case::plain("clocks"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, or what a call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "clocks-cpu-time",
                args: &["cpu-time"],
                ..Case::plain("clocks")
            })
        },
        Facts {
            otherwise_on_arm64: Some("it asks for calls that only x86-64 has"),
            ..Facts::of(Case {
                name: "clocks-older",
                args: &["older"],
                ..Case::plain("clocks")
            })
        },
    ],
);
