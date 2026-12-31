use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "mprotect_exec",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            otherwise_on_arm64: Some(
                "it says where an instruction is, and those of the two CPUs aren't equally long",
            ),
            ..Facts::of(Case::plain("mprotect_exec"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "mprotect_exec-others",
                args: &["others"],
                ..Case::plain("mprotect_exec")
            })
        },
    ],
);
