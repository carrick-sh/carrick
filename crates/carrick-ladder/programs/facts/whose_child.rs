use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "whose_child",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "without a child it says so, and ends",
        ),
        ..Facts::of(Case::plain("whose_child"))
    }],
);
