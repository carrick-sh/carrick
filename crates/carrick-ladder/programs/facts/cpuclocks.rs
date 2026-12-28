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
            after: After::ends(
                &[exits(0), exits(1)],
                "it says what its child has used, also if that has come to nothing, and goes on",
            ),
            ..Facts::of(Case {
                name: "cpuclocks-ended",
                args: &["ended"],
                ..Case::plain("cpuclocks")
            })
        },
    ],
);
