use crate::facts::*;

pub const PROGRAM: Program = Program::ours(
    "costs",
    &[
        Facts::of(Case {
            name: "costs-fork",
            args: &["fork", "100", "3", "2", "4", "1"],
            ..Case::plain("costs")
        }),
        Facts {
            may_never_end: Some(
                "it waits for a byte from its child, and has the pipe's other end itself",
            ),
            ..Facts::of(Case {
                name: "costs-pipe",
                args: &["pipe", "100"],
                ..Case::plain("costs")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            may_never_end: Some(
                "it waits for a byte from its child, and has the pipe's other end itself",
            ),
            ..Facts::of(Case {
                name: "costs-epoll",
                args: &["epoll", "100", "10"],
                ..Case::plain("costs")
            })
        },
        Facts::of(Case {
            name: "costs-yield",
            args: &["yield", "100"],
            ..Case::plain("costs")
        }),
        Facts::of(Case {
            name: "costs-exec",
            args: &["exec", "100"],
            ..Case::plain("costs")
        }),
        Facts::of(Case {
            name: "costs-vfork",
            args: &["vfork", "100"],
            ..Case::plain("costs")
        }),
        Facts::of(Case {
            name: "costs-clone3",
            args: &["clone3", "100"],
            ..Case::plain("costs")
        }),
    ],
);
