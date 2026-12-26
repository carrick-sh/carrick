use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "execve_threads",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("execve_threads"))
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "execve_threads-fails",
                args: &["fails"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::With(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it counts what comes of each round, and goes on",
            ),
            ..Facts::of(Case {
                name: "execve_threads-together",
                args: &["together"],
                ..Case::plain("execve_threads")
            })
        },
    ],
);
