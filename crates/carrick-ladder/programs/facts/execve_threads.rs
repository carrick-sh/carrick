use crate::facts::*;

/// Two of the cases have a thread that computes for ever. So with one CPU nobody else gets a turn before time slices are there (4.7).
pub const PROGRAM: Program = Program::manual(
    "execve_threads",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("execve_threads"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "execve_threads-fails",
                args: &["fails"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts how its children have ended, and goes on. Without a pipe or a child it gives up",
            ),
            ..Facts::of(Case {
                name: "execve_threads-together",
                args: &["together"],
                ..Case::plain("execve_threads")
            })
        },
    ],
);
