use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_requeue",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("futex_requeue"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "futex_requeue-processes",
                args: &["processes"],
                ..Case::plain("futex_requeue")
            })
        },
        Facts {
            // A stop and what comes after it belong to that slice.
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "futex_requeue-stopped",
                args: &["stopped"],
                ..Case::plain("futex_requeue")
            })
        },
    ],
);
