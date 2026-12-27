use crate::facts::*;

/// How each case ends. Its number says how many threads ended as they should, and nobody asked it to count anything else.
const COUNTS: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it counts the threads that have ended as they should",
);

pub const PROGRAM: Program = Program::ours(
    "thread_ends",
    &[
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-return",
                args: &["return", "2000"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-exit",
                args: &["exit", "2000"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-exit_group",
                args: &["exit_group", "2000"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-kill",
                args: &["kill", "2000"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-execve",
                args: &["execve", "2000"],
                brings: &["thread_ends"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-execve_other",
                args: &["execve_other", "2000"],
                brings: &["thread_ends"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: After::ends(
                &[exits(1), exits(7)],
                "it ends with 7 when its input ends, and with 1 when a call says what it shouldn't",
            ),
            ..Facts::of(Case {
                name: "thread_ends-waits",
                args: &["waits", "0"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: After::ends(
                &[exits(1), exits(7)],
                "it ends with 7 when its input ends, and with 1 when a call says what it shouldn't",
            ),
            ..Facts::of(Case {
                name: "thread_ends-sleeps",
                args: &["sleeps", "0"],
                ..Case::plain("thread_ends")
            })
        },
    ],
);
