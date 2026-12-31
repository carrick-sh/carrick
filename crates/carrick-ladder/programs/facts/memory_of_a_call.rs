use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "memory_of_a_call",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what the thread's `write` has answered, and what has come",
            ),
            may_never_end: Some("it waits until half of the thread's `write` has come"),
            ..Facts::of(Case::plain("memory_of_a_call"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what `wait4` has answered, and goes on",
            ),
            ..Facts::of(Case {
                name: "memory_of_a_call-read",
                args: &["read"],
                ..Case::plain("memory_of_a_call")
            })
        },
    ],
);
