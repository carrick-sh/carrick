use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says how its children have ended, and goes on. Without a pipe or a child it gives up",
);
pub const PROGRAM: Program = Program::manual(
    "execve_threads",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case::plain("execve_threads"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case {
                name: "execve_threads-fails",
                args: &["fails"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            ..Facts::of(Case {
                name: "execve_threads-together",
                args: &["together"],
                ..Case::plain("execve_threads")
            })
        },
    ],
);
