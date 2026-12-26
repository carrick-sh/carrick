use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_locks",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("futex_locks"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "futex_locks-processes",
                args: &["processes"],
                ..Case::plain("futex_locks")
            })
        },
    ],
);
