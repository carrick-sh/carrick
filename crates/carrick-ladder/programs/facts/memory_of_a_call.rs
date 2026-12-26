use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "memory_of_a_call",
    &[
        Facts {
            due: Due::With(Slice(4)),
            ..Facts::of(Case::plain("memory_of_a_call"))
        },
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "memory_of_a_call-read",
                args: &["read"],
                ..Case::plain("memory_of_a_call")
            })
        },
    ],
);
