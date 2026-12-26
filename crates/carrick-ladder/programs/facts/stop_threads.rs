use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "stop_threads",
    &[
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some("it waits until a child has stopped, or goes on, and it has gone"),
            ..Facts::of(Case::plain("stop_threads"))
        },
        Facts {
            due: Due::With(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how a child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "stop_threads-waits",
                args: &["waits"],
                ..Case::plain("stop_threads")
            })
        },
    ],
);
