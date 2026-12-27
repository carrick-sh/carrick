use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_locks",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("futex_locks"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            may_never_end: Some(
                "20 seconds pass before anybody says that a lost child still has the lock",
            ),
            ..Facts::of(Case {
                name: "futex_locks-processes",
                args: &["processes"],
                ..Case::plain("futex_locks")
            })
        },
    ],
);
