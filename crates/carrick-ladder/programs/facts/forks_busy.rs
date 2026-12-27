use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "forks_busy",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "forks_busy",
                args: &["20 fork maps 1"],
                ..Case::plain("forks_busy")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "forks_busy-writes",
                args: &["20 fork writes 1"],
                ..Case::plain("forks_busy")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "forks_busy-vfork",
                args: &["20 vfork maps 1"],
                ..Case::plain("forks_busy")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "forks_busy-vfork-writes",
                args: &["20 vfork writes 1"],
                ..Case::plain("forks_busy")
            })
        },
        // The number is the thread's rounds here.
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "forks_busy-rounds",
                args: &["200 fork writes 1 rounds"],
                ..Case::plain("forks_busy")
            })
        },
    ],
);
