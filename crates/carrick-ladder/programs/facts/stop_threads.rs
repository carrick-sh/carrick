use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "stop_threads",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            may_never_end: Some(
                "it waits until the threads of its child have read, slept and counted",
            ),
            ..Facts::of(Case::plain("stop_threads"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each wait hears of its child, and goes on",
            ),
            ..Facts::of(Case {
                name: "stop_threads-waits",
                args: &["waits"],
                ..Case::plain("stop_threads")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on",
            ),
            ..Facts::of(Case {
                name: "stop_threads-vfork",
                args: &["vfork"],
                ..Case::plain("stop_threads")
            })
        },
    ],
);
