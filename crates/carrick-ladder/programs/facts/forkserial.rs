use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "forkserial",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case::plain("forkserial"))
        },
        // Only so does the parent write between two forks.
        Facts {
            due: Due::AlreadyIn(Slice(3)),
            ..Facts::of(Case {
                name: "forkserial-dirty",
                args: &["dirty"],
                ..Case::plain("forkserial")
            })
        },
    ],
);
