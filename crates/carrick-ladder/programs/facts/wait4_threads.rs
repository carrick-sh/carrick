use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "wait4_threads",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("wait4_threads"))
        },
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case {
                name: "wait4_threads-crowd",
                args: &["crowd"],
                ..Case::plain("wait4_threads")
            })
        },
    ],
);
