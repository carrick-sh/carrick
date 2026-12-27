use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "futex_times",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("futex_times"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "futex_times-race",
                args: &["race"],
                ..Case::plain("futex_times")
            })
        },
    ],
);
