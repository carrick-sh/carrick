use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "rt_sigprocmask",
    &[
        Facts {
            asks_at_its_start: Some("which signals are held back"),
            ..Facts::of(Case::plain("rt_sigprocmask"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "rt_sigprocmask-fork",
                args: &["fork"],
                ..Case::plain("rt_sigprocmask")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "rt_sigprocmask-threads",
                args: &["threads"],
                ..Case::plain("rt_sigprocmask")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0)],
                "without memory the kernel answers kill all the same and the signal carries less info, so the program still finishes with 0",
            ),
            ..Facts::of(Case {
                name: "rt_sigprocmask-waits",
                args: &["waits"],
                ..Case::plain("rt_sigprocmask")
            })
        },
    ],
);
