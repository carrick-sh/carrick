use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std-slice3",
    "forkserial",
    &[
        Facts::of(Case::plain("forkserial")),
        // Only so does the parent write between two forks.
        Facts::of(Case {
            name: "forkserial-dirty",
            args: &["dirty"],
            ..Case::plain("forkserial")
        }),
    ],
);
