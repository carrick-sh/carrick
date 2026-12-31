use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "first_thread",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            stumbles: OF_THREADS,
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how its children have ended, and goes on. Without a pipe or a child it gives up",
            ),
            ..Facts::of(Case::plain("first_thread"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what each call has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "first_thread-pidfd",
                args: &["pidfd"],
                ..Case::plain("first_thread")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says how each child has ended, and goes on. Without a pipe or a child it gives up",
            ),
            may_never_end: Some("it looks until a thread of its child has begun to count"),
            ..Facts::of(Case {
                name: "first_thread-signals",
                args: &["signals"],
                ..Case::plain("first_thread")
            })
        },
    ],
);
