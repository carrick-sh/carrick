use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpuclocks",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("cpuclocks"))
        },
        // What a child that has ended has used comes in slice 5, with all the times of children (owner, 2026-12-27).
        Facts {
            due: Due::With(Slice(5)),
            ..Facts::of(Case {
                name: "cpuclocks-ended",
                args: &["ended"],
                ..Case::plain("cpuclocks")
            })
        },
    ],
);
