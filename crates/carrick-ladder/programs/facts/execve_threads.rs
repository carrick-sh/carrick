use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "execve_threads",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("execve_threads"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "execve_threads-fails",
                args: &["fails"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "execve_threads-together",
                args: &["together"],
                ..Case::plain("execve_threads")
            })
        },
    ],
);
