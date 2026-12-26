use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "threads_fork",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("threads_fork"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "threads_fork-vfork",
                args: &["vfork"],
                ..Case::plain("threads_fork")
            })
        },
    ],
);
