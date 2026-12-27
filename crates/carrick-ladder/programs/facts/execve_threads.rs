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
            stumbles: OF_THREADS,
            after: AFTER,
            ..Facts::of(Case::plain("execve_threads"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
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
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-execs",
                args: &["pair-execs"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-ends",
                args: &["pair-ends"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-threads",
                args: &["pair-threads"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-ends-all",
                args: &["pair-ends-all"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-kills",
                args: &["pair-kills"],
                ..Case::plain("execve_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: AFTER,
            stumbles: OF_THREADS,
            ..Facts::of(Case {
                name: "execve_threads-pair-processes",
                args: &["pair-processes"],
                ..Case::plain("execve_threads")
            })
        },
    ],
);
