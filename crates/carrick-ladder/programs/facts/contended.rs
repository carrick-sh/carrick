use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "contended",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                args: &["1000 4 short"],
                ..Case::plain("contended")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(4)),
            ..Facts::of(Case {
                name: "contended-long",
                args: &["1000 4 long"],
                ..Case::plain("contended")
            })
        },
    ],
);
