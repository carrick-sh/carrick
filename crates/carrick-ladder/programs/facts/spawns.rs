use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "spawns",
    &[Facts {
        due: Due::AlreadyIn(Slice(4)),
        may_never_end: Some("its threads wait until all of them are there"),
        ..Facts::of(Case::plain("spawns"))
    }],
);
