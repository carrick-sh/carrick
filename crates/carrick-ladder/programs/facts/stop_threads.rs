use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "stop_threads",
    &[
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case::plain("stop_threads"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "stop_threads-waits",
                args: &["waits"],
                ..Case::plain("stop_threads")
            })
        },
    ],
);
