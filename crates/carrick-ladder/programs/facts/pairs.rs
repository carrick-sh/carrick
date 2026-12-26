use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pairs",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        ..Facts::of(Case {
            args: &["1000 4"],
            ..Case::plain("pairs")
        })
    }],
);
