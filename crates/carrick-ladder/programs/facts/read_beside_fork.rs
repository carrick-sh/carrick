use crate::facts::*;

// A round counts if the call was on its way when the fork began. With only one CPU it asks a few times, says the same and ends the same.
pub const PROGRAM: Program = Program::manual(
    "read_beside_fork",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("read_beside_fork"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "read_beside_fork-epoll",
                args: &["epoll"],
                ..Case::plain("read_beside_fork")
            })
        },
    ],
);
