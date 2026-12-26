use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mprotect_exec",
    &[
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some(
                "it says where an instruction is, and those of the two CPUs aren't equally long",
            ),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what a call has answered or how a child has ended, and goes on",
            ),
            ..Facts::of(Case::plain("mprotect_exec"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "mprotect_exec-others",
                args: &["others"],
                ..Case::plain("mprotect_exec")
            })
        },
    ],
);
