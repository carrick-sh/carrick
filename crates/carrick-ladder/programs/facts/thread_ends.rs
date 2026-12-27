use crate::facts::*;

/// How each case ends. Its number says how many threads ended as they should, and nobody asked it to count anything else.
const COUNTS: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it counts the threads that have ended as they should",
);

/// Enough for each kind of end, and for each kind of place on the way there. `stumble` stops at every single place, and these are
/// up to 3,600 a case. With 2,000 threads they were 36,000, of the same kinds, and six cases took a Mac over 200 s. `tests/children.rs`
/// has its own numbers: two thousand, and each night ten thousand.
const THREADS: &str = "200";

pub const PROGRAM: Program = Program::ours(
    "thread_ends",
    &[
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-return",
                args: &["return", THREADS],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-exit",
                args: &["exit", THREADS],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-exit_group",
                args: &["exit_group", THREADS],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-kill",
                args: &["kill", THREADS],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-execve",
                args: &["execve", THREADS],
                brings: &["thread_ends"],
                ..Case::plain("thread_ends")
            })
        },
        Facts {
            after: COUNTS,
            ..Facts::of(Case {
                name: "thread_ends-execve_other",
                args: &["execve_other", THREADS],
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
