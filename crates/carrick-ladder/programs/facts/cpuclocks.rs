use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "cpuclocks",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case::plain("cpuclocks"))
        },
        Facts {
            due: Due::AlreadyIn(Slice(5)),
            ..Facts::of(Case {
                name: "cpuclocks-ended",
                args: &["ended"],
                ..Case::plain("cpuclocks")
            })
        },
    ],
);
